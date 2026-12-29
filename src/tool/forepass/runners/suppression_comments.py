# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ea10980d-b9f9-4f64-bfa1-764bf6daf32b
# Created: 2026

# COMPONENT: ForePassSuppressionComments
# PURPOSE: Finds each suppression comment in a target and reports it as a finding, row T12-03.
# RELATES: [[ForePassRunner]] [[ForePassCategories]]
# FLOW: Code track -> SuppressionCommentRunner.run -> scan each text file -> SARIF findings
# SECURITY: Reads the target without changing it. A finding names the marker and the place,
#           never the comment text, because a suppressed line can hold a secret.

"""The suppression comment finder.

A suppression comment in the target is itself a finding, because an agent can
hide a defect that way. This runner reads each text file in the target and
reports each comment that silences a tool that ForePass runs, and each ForePass
comment. A comment without a reason is a warning. A comment with a reason is a
note. Neither fails a run.

A reason follows the syntax of each tool where the tool has one: the text after
`--` for ESLint and for a ForePass comment, the `Justification` of a .NET
`SuppressMessage` attribute, and a trailing `//` comment on a .NET pragma. A tool
with no reason syntax counts any further text in the comment as a reason, after
its rule list.

XML does not allow `--` inside a comment. So in an XML file, the words after the
rule of a ForePass comment are its reason, as the user decided on 19 December
2026. A `--` there still marks the reason.
"""

import functools
import hashlib
import os
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from forepass.core import sarif
from forepass.runners import base, exclusions, tool_settings
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners.code_security import errorprone, java_build
from forepass.runners.scan_scope import ScanScope

RULE_ID = "forepass.suppression-comment"
FILE_RULE_ID = "forepass.suppression-file"
_TOOL_ID = "forepass"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_BINARY_PROBE_BYTES = 8192

# Documents quote the markers, so the finder skips them.
_DOCUMENT_SUFFIXES = (".md", ".markdown", ".rst", ".txt", ".adoc")

# The lines after a SuppressMessage attribute that may hold its Justification.
_ATTRIBUTE_LOOKAHEAD = 4

# The longest rule identifier that a ForePass comment may name.
_MAX_RULE_CHARS = 200

_TOOL_LABELS = {
    "bandit": "Bandit",
    "opengrep": "Opengrep",
    "eslint": "ESLint",
    "trufflehog": "TruffleHog",
    "gitleaks": "gitleaks",
    "detect-secrets": "detect-secrets",
    "dotnet": ".NET",
    "ruff": "Ruff",
    "shellcheck": "ShellCheck",
    "actionlint": "actionlint",
    "hadolint": "hadolint",
    "sqlfluff": "SQLFluff",
    "plpgsql_check": "plpgsql_check",
    "dclint": "dclint",
    "kics": "KICS",
    "djlint": "djLint",
    "osv-scanner": "osv-scanner",
    "dependency-check": "Dependency-Check",
    "pmd": "PMD",
    "spotbugs": "SpotBugs",
    "infer": "Infer",
    "pit": "PIT",
    "java": "Java",
    "forepass": "ForePass",
}

# The ignore files of each tool. Each one only hides findings, so ForePass
# applies none of them, per decision D35, and reports each one, so a user can
# move its entries to the accepted-risk register.
_SUPPRESSION_FILES = {
    ".gitleaksignore": "gitleaks",
    ".semgrepignore": "opengrep",
    ".bandit": "bandit",
    ".eslintignore": "eslint",
    ".secrets.baseline": "detect-secrets",
    ".sqlfluffignore": "sqlfluff",
}

# A hadolint pragma that ignores rules on the next line, in a stage, or in the
# whole file, such as `# hadolint ignore=DL3008`.
# The names of the tool settings files that ForePass reviews, per decision D36.
_SETTINGS_NAMES = frozenset(
    tool_settings.HADOLINT_NAMES
    + tool_settings.ACTIONLINT_NAMES
    + tool_settings.SHELLCHECK_NAMES
    + tool_settings.RUFF_NAMES
    + tool_settings.GITLEAKS_NAMES
    + tool_settings.SQLFLUFF_NAMES
    + tool_settings.DCLINT_NAMES
    + tool_settings.KICS_NAMES
    + tool_settings.DJLINT_NAMES
    + tool_settings.OSV_SCANNER_NAMES
    + ("package.json",)
)

_HADOLINT = re.compile(r"#\s*(?P<marker>hadolint)\s+(?:(?:global|stage)\s+)?(?P<rest>ignore\s*=.*)")

# A SQLFluff noqa comment, such as `-- noqa`, `-- noqa: AM09`, or
# `-- noqa: disable=AM09`. SQLFluff applies one only when nothing but rule codes
# follows, so it has no place for a reason. `-- noqa: enable=` hides nothing.
_SQLFLUFF_NOQA = re.compile(
    r"--\s*(?P<marker>noqa)(?P<rest>(?:\s*:\s*(?:disable\s*=\s*)?[\w.]+(?:\s*,\s*[\w.]+)*)?)\s*$"
)
# A SQLFluff directive in a file that sets anything but the dialect, such as
# `-- sqlfluff:exclude_rules:AM09` or `-- sqlfluff:disable_noqa:False`. Each can
# hide findings. The directive for the dialect hides nothing.
_SQLFLUFF_DIRECTIVE = re.compile(r"--\s*(?P<marker>sqlfluff\s*:\s*(?!dialect\s*:)[\w.]+)\s*:(?P<rest>.*)")

# plpgsql_check reads options from a comment in a function body, such as
# `-- @plpgsql_check_options: without_warnings` or `extra_warnings = false`. An
# option can turn checks off for the function, so each one is a suppression
# comment, with no place for a reason. The stricter modes turn the options off.
_PLPGSQL_OPTIONS = re.compile(r"(?P<marker>@plpgsql_check_options)\s*:(?P<rest>.*)", re.IGNORECASE)
# A plpgsql_check pragma that turns a check off, such as
# `PERFORM plpgsql_check_pragma('disable:check');`. A pragma that declares a
# type or a table hides nothing. A reason is a SQL comment after the statement.
_PLPGSQL_PRAGMA = re.compile(
    r"\b(?P<marker>plpgsql_check_pragma)\s*\((?=[^)]*'\s*disable\s*:)(?P<rest>.*)", re.IGNORECASE
)

# A dclint comment that turns rules off for a line or a file, such as
# `# dclint disable-line` or `# dclint disable service-keys-order`. dclint reads
# the words after it as rule names, so it has no place for a reason.
_DCLINT = re.compile(r"#\s*(?P<marker>dclint\s+disable(?:-line|-next-line|-file)?)\b(?P<rest>.*)")

# A KICS command comment that hides results, such as `# kics-scan ignore-line`,
# `# kics-scan ignore`, or `# kics-scan disable=<query id>`. `enable=` hides every
# other query. KICS reads only the command, so it has no place for a reason.
_KICS = re.compile(r"#\s*(?P<marker>kics-scan\s+(?:ignore-line|ignore-block|ignore|disable|enable))\b(?P<rest>.*)")

_BANDIT = re.compile(r"#\s*(?P<marker>nosec)\b(?P<rest>.*)")
# Ruff honors a noqa comment, a file-level noqa, and its own ignore and range
# comments, such as `# ruff: disable[F632]`. `# ruff: enable` ends a range, so it
# hides nothing.
_RUFF = re.compile(
    r"#\s*(?P<marker>ruff:\s*noqa|flake8:\s*noqa|ruff:\s*disable|ruff:\s*ignore|noqa)\b(?P<rest>.*)",
    re.IGNORECASE,
)
# A ShellCheck directive that turns checks off, such as
# `# shellcheck disable=SC2086`. The keys shell= and source= hide nothing.
_SHELLCHECK = re.compile(r"#\s*(?P<marker>shellcheck)\s+(?P<rest>(?:[\w-]+=\S*\s+)*disable=.*)")
_OPENGREP = re.compile(r"\b(?P<marker>nosemgrep|noopengrep|nosem)\b(?P<rest>.*)")
_ESLINT = re.compile(r"(?P<marker>eslint-disable(?:-next-line|-line)?)\b(?P<rest>.*)")
# An inline rule config comment that turns a rule off, such as /* eslint rule: "off" */.
_ESLINT_RULE_OFF = re.compile(
    r"/\*\s*(?P<marker>eslint)\s+[@\w./-]+\s*:\s*\[?\s*(?:[\"']off[\"']|0\b)(?P<rest>.*)"
)
_TRUFFLEHOG = re.compile(r"(?P<marker>trufflehog:ignore)\b(?P<rest>.*)")
_GITLEAKS = re.compile(r"(?P<marker>gitleaks:allow)\b(?P<rest>.*)")
_DETECT_SECRETS = re.compile(r"(?P<marker>pragma:\s*allowlist(?:\s+nextline)?\s+secret)\b(?P<rest>.*)")
_PRAGMA = re.compile(r"#\s*pragma\s+warning\s+(?P<marker>disable)\b(?P<rest>.*)")
_SUPPRESS_MESSAGE = re.compile(r"\b(?P<marker>SuppressMessage)\s*\(")
# PMD's NOPMD marker, in a comment on the line of the violation. PMD keeps the words after it as the reason.
_NOPMD = re.compile(r"(?://|/\*).*?\b(?P<marker>NOPMD)\b(?P<rest>.*)")
# A Java @SuppressWarnings annotation. PMD honors the values "PMD" and "PMD.<rule>", "all", and the JDK's "unused",
# "serial", and "fallthrough" for the rules that they name, per its JavaAnnotationSuppressor. The javac pass of
# Error Prone, NullAway, and javac's deprecation lint honors the values below.
_SUPPRESS_WARNINGS = re.compile(r"@(?:java\.lang\.)?SuppressWarnings\s*\(")
# The name alone. Its "(" can follow on a later line, which javac and PMD accept (#509).
_SUPPRESS_WARNINGS_NAME = re.compile(r"@(?:java\.lang\.)?SuppressWarnings\b")
_JAVA_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
_PMD_SUPPRESS_VALUES = frozenset({"PMD", "all", "unused", "serial", "fallthrough"})
# Error Prone honors "all" and each name of a check, NullAway its own names, and javac its deprecation lint names,
# per Error Prone's SuppressionInfo. ForePass runs all three in its javac pass.
_JAVAC_PASS_VALUES = errorprone.suppression_names()
_JUSTIFICATION = re.compile(r"Justification\s*=\s*\"(?P<text>[^\"]*)\"")
# SpotBugs' annotation, which it reads from the class file. Its `justification` element is the reason. SpotBugs also
# honors any annotation whose name ends in SuppressWarnings and that the class file keeps, such as the old
# edu.umd.cs.findbugs.annotations.SuppressWarnings, per its NoteSuppressedWarnings detector.
_SUPPRESS_FB_WARNINGS = re.compile(r"@(?:[\w.]+\.)?SuppressFBWarnings\b")
_SPOTBUGS_SUPPRESS_WARNINGS = re.compile(r"@edu\.umd\.cs\.findbugs\.annotations\.SuppressWarnings\b")
_SPOTBUGS_IMPORT = re.compile(r"^\s*import\s+edu\.umd\.cs\.findbugs\.annotations\.SuppressWarnings\s*;")
_FB_JUSTIFICATION = re.compile(r"\bjustification\s*=\s*\"(?P<text>(?:[^\"\\]|\\.)*)\"")
# The root element of a SpotBugs filter file. ForePass passes no filter of the target to SpotBugs.
_SPOTBUGS_FILTER = re.compile(r"<FindBugsFilter[\s>/]")
# The namespace of a Dependency-Check suppression file, of any schema version. Its file name is the target's choice.
_DEPENDENCY_CHECK_SUPPRESSIONS = re.compile(r"jeremylong\.github\.io/DependencyCheck/dependency-suppression")
# A Dependency-Check hints file, and a `remove` entry in it, which takes evidence away and can hide a finding.
_DEPENDENCY_CHECK_HINTS = re.compile(r"jeremylong\.github\.io/DependencyCheck/dependency-hint")
_HINTS_REMOVE = re.compile(r"<\s*(?:[\w.-]+:)?remove[\s>/]")
_FOREPASS = re.compile(r"(?P<marker>forepass:ignore)\b(?P<rest>.*)")
# Infer's comments, which hide the issue types that they list on the next line or lines, per Suppressions.ml in Infer
# 1.3.0. Infer matches each keyword with a space after it.
_INFER_IGNORE = re.compile(r"(?P<marker>@infer-ignore(?:-every)?) (?P<rest>.*)")
# An annotation whose name ends in SuppressLint, such as Android's, which Infer honors when a value names an issue type,
# per Reporting.ml in Infer 1.3.0. Infer also honors an annotation whose name ends in an issue type without its first
# word, such as @IgnoreNullDereference. The finder does not count those, because ordinary names such as @MapKey or
# @ResponseError end in such words too.
# PIT's default annotation filter skips a class or method with either annotation, by its simple name (#460).
_PIT_ANNOTATION = re.compile(r"(?P<marker>@(?:[\w.]+\.)?(?:DoNotMutate|CoverageIgnore))\b(?P<rest>.*)")
_SUPPRESS_LINT = re.compile(r"@(?:[\w.]+\.)?\w*SuppressLint\s*\(")
# The files that are XML, where a comment cannot hold `--`: Maven, MSBuild, .NET configuration and
# resources, XAML, NuGet specifications, and plain XML, XSD, XSLT, SVG, and WSDL files.
XML_SUFFIXES = (
    ".xml", ".pom", ".csproj", ".fsproj", ".vbproj", ".props", ".targets", ".config", ".resx", ".xaml",
    ".nuspec", ".xsd", ".xsl", ".xslt", ".svg", ".wsdl",
)
# A djLint comment that turns its checks off until `djlint:on`, such as
# `{# djlint:off #}`, `<!-- djlint:off H021 -->`, or `{{!-- djlint:off --}}`.
# djLint reads only the rule codes, so it has no place for a reason.
_DJLINT = re.compile(r"(?P<marker>djlint\s*:\s*off)\b(?P<rest>.*)")

# The closers of block comments, in code and in templates: `*/`, `-->`, Jinja's
# `#}`, Handlebars' `--}}` and `}}`, and EJS's `%>`.
_COMMENT_CLOSERS = re.compile(r"(\*/|--\}\}|-->|-?#\}|\}\}|[-_]?%>)\s*$")
_BANDIT_TEST_ID = re.compile(r"^B\d{3}$")
_RUFF_RULE_CODE = re.compile(r"^[A-Z]{1,4}\d{1,4}$")
_WORD = re.compile(r"[A-Za-z]{2,}")


@dataclass(frozen=True)
class CommentHit:
    """One suppression comment in a file.

    Attributes:
        tool: The tool that the comment silences, or "forepass".
        marker: The marker keyword, such as "nosec".
        line: The one-based line of the comment.
        has_reason: Whether the comment gives a reason.
        rule: The rule that a ForePass comment names, or None.
    """

    tool: str
    marker: str
    line: int
    has_reason: bool
    rule: str | None = None


def scan_lines(
    lines: Sequence[str], xml: bool = False, java: bool = False, javac_pass: bool = True
) -> list[CommentHit]:
    """Finds each suppression comment in the lines of one file.

    Args:
        lines: The lines of a file, without line endings.
        xml: Whether the file is XML, where the words after a ForePass comment's rule are its reason.
        java: Whether the file is Java source, where PMD's comments and the Java and SpotBugs annotations count.
        javac_pass: Whether the @SuppressWarnings values that only the Error Prone pass honors count in the file.

    Returns:
        One hit for each comment, in line order.
    """
    hits: list[CommentHit] = []
    # A file that imports SpotBugs' own SuppressWarnings uses that one where it writes @SuppressWarnings.
    spotbugs_import = java and any(_SPOTBUGS_IMPORT.match(line) for line in lines)
    # In Java, a marker counts only in a comment, and an annotation only in code, as PMD and javac read them (#509).
    # Each view keeps each line's length, so a position in one is the same position in the others.
    commented, code = _java_views(lines) if java else (list(lines), list(lines))
    for index, raw in enumerate(lines):
        number = index + 1
        line = code[index]
        hits.extend(_line_hits(commented[index], number, xml, java, code_line=line))
        attribute = _SUPPRESS_MESSAGE.search(raw) if not java else None
        if attribute is not None:
            window = " ".join(lines[index:index + 1 + _ATTRIBUTE_LOOKAHEAD])
            window = window[: _attribute_end(window, attribute.start())]
            justification = _JUSTIFICATION.search(window)
            has_reason = justification is not None and bool(justification.group("text").strip())
            hits.append(CommentHit("dotnet", "SuppressMessage", number, has_reason))
        spotbugs = (_SUPPRESS_FB_WARNINGS.search(line) or _SPOTBUGS_SUPPRESS_WARNINGS.search(line)) if java else None
        if spotbugs is None and spotbugs_import and java:
            spotbugs = _SUPPRESS_WARNINGS.search(line)
        if spotbugs is not None:
            window = " ".join(lines[index:index + 1 + _ATTRIBUTE_LOOKAHEAD])[spotbugs.start():]
            reason = _FB_JUSTIFICATION.search(window[: _annotation_end(window)])
            marker = "@" + spotbugs.group(0).rstrip("( \t").split(".")[-1].lstrip("@")
            hits.append(CommentHit("spotbugs", marker, number, bool(reason and _has_words(reason.group("text")))))
            continue
        lint = _SUPPRESS_LINT.search(line) if java else None
        if lint is not None:
            reason = _infer_lint(lines, index, lint.end())
            if reason is not None:
                hits.append(CommentHit("infer", "@SuppressLint", number, reason))
        annotation = _SUPPRESS_WARNINGS_NAME.search(line) if java else None
        opening = _opening_parenthesis(code, index, annotation.end()) if annotation is not None else None
        if opening is not None:
            hit = _pmd_annotation(lines, opening[0], opening[1], javac_pass, code, commented)
            if hit is not None:
                # PMD honors these values, and javac honors "serial" and "fallthrough". So the label is Java, not
                # one tool.
                hits.append(CommentHit("java", "@SuppressWarnings", number, hit))
    return hits


def _annotation_end(window: str) -> int:
    """Returns the end of an annotation at the start of a window: after its argument list, or after its name."""
    name = re.match(r"@[\w.]+\s*", window)
    if name is None or not window[name.end():].startswith("("):
        return name.end() if name else 0
    depth = 0
    for position in range(name.end(), len(window)):
        depth += {"(": 1, ")": -1}.get(window[position], 0)
        if depth == 0:
            return position + 1
    return len(window)


@functools.cache
def _infer_names() -> frozenset[str]:
    """Returns each Infer issue type and readable name, as Infer compares them.

    Infer compares lower case, without spaces, "_", or "-".
    """
    names = [*categories.INFER_ROWS, *categories.INFER_READABLE_NAMES.values()]
    return frozenset(_infer_key(name) for name in names)


def _infer_key(text: str) -> str:
    return re.sub(r"[ _-]", "", text.lower())


def _infer_lint(lines: Sequence[str], index: int, start: int) -> bool | None:
    """Reads a @SuppressLint annotation that starts on a line, after its "(".

    Returns whether a trailing comment after the annotation gives a reason, or None when no value names an Infer issue
    type.
    """
    window = "\n".join([lines[index][start:], *lines[index + 1:index + 1 + _ATTRIBUTE_LOOKAHEAD]])
    end = window.find(")")
    values = [match.group(1) for match in _JAVA_STRING.finditer(window[: end if end >= 0 else len(window)])]
    names = _infer_names()
    if not any(_infer_key(value) in names for value in values):
        return None
    after = window[end + 1:].split("\n", 1)[0] if end >= 0 else ""
    _, separator, reason = after.partition("//")
    return bool(separator) and _has_words(reason)


def _java_views(lines: Sequence[str]) -> tuple[list[str], list[str]]:
    """Returns two views of Java lines: one with the text of each string blank, and one with comments blank too.

    A string, a text block, and a character literal keep their quotes, and a comment keeps nothing in the second
    view. Each view keeps each line and its length, so a position in one is the same position in the others.
    """
    text = "\n".join(lines)
    commented, code = list(text), list(text)
    index, size = 0, len(text)

    def blank(start: int, end: int, views: tuple[list[str], ...]) -> None:
        for position in range(start, min(end, size)):
            if text[position] != "\n":
                for view in views:
                    view[position] = " "

    while index < size:
        if text.startswith("//", index):
            end = text.find("\n", index)
            end = size if end < 0 else end
            blank(index, end, (code,))
            index = end
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            end = size if end < 0 else end + 2
            blank(index, end, (code,))
            index = end
        elif text.startswith('"""', index):
            end = index + 3
            while end < size and not text.startswith('"""', end):
                end += 2 if text[end] == "\\" else 1
            blank(index + 3, end, (commented, code))
            index = end + 3
        elif text[index] in "\"'":
            quote, end = text[index], index + 1
            while end < size and text[end] not in (quote, "\n"):
                end += 2 if text[end] == "\\" else 1
            blank(index + 1, end, (commented, code))
            index = end + 1
        else:
            index += 1
    return "".join(commented).split("\n"), "".join(code).split("\n")


def _opening_parenthesis(code: Sequence[str], index: int, start: int) -> tuple[int, int] | None:
    """Returns the line and the position after an annotation's "(", which may sit on a later line, or None."""
    for row in range(index, min(len(code), index + 1 + _ATTRIBUTE_LOOKAHEAD)):
        rest = code[row][start:] if row == index else code[row]
        stripped = rest.lstrip()
        if not stripped:
            continue
        if not stripped.startswith("("):
            return None
        offset = (start if row == index else 0) + len(rest) - len(stripped)
        return row, offset + 1
    return None


def _pmd_annotation(
    lines: Sequence[str],
    index: int,
    start: int,
    javac_pass: bool = True,
    code: Sequence[str] | None = None,
    commented: Sequence[str] | None = None,
) -> bool | None:
    """Reads a @SuppressWarnings annotation after its "(", which starts on the line of the index.

    Returns whether a trailing comment after the annotation gives a reason, or None when neither PMD nor the javac
    pass honors any of its values. The code view finds the ")" outside each string, and the commented view finds the
    trailing comment.
    """
    window = "\n".join([lines[index][start:], *lines[index + 1:index + 1 + _ATTRIBUTE_LOOKAHEAD]])
    code = code if code is not None else lines
    commented = commented if commented is not None else lines
    code_window = "\n".join([code[index][start:], *code[index + 1:index + 1 + _ATTRIBUTE_LOOKAHEAD]])
    comment_window = "\n".join([commented[index][start:], *commented[index + 1:index + 1 + _ATTRIBUTE_LOOKAHEAD]])
    end = code_window.find(")")
    values = [match.group(1) for match in _JAVA_STRING.finditer(window[: end if end >= 0 else len(window)])]
    if not any(
        value in _PMD_SUPPRESS_VALUES or value.startswith("PMD.") or (javac_pass and value in _JAVAC_PASS_VALUES)
        for value in values
    ):
        return None
    after = comment_window[end + 1:].split("\n", 1)[0] if end >= 0 else ""
    _, separator, reason = after.partition("//")
    return bool(separator) and _has_words(reason)


class SuppressionCommentRunner:
    """Reports each suppression comment in the target as a finding.

    A @SuppressWarnings value that only the Error Prone pass honors counts where the pass reads the code, per the
    setting errorprone_suppressions. The pass reads the main code of the modules that the Java build compiled.
    """

    def __init__(self, config: Configuration | None = None, build: java_build.JavaBuildStage | None = None) -> None:
        self._config = config or Configuration(raw={})
        self._build = build

    @property
    def name(self) -> str:
        """Returns the runner name."""
        return "suppression-comments"

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier, ForePass itself."""
        return _TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads each text file in the target and reports its suppression comments."""
        root = context.target_path.resolve()
        findings: list[sarif.Finding] = []
        try:
            folders = self._javac_pass_folders(context)
        except ForePassError as error:
            return base.RunnerResult(
                tool_id=_TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None,
                message=f"The suppression comment check did not run: {error}",
            )
        left_out = 0
        for path in _text_files(root, context.scope):
            relative = path.relative_to(root).as_posix()
            if path.name in _SUPPRESSION_FILES:
                findings.append(_file_finding(relative, _SUPPRESSION_FILES[path.name]))
            findings.extend(_settings_finding(path, relative))
            lines = _read_lines(path)
            if lines is None:
                continue
            if path.name.lower().endswith(".xml") and any(_SPOTBUGS_FILTER.search(line) for line in lines[:50]):
                findings.append(_file_finding(relative, "spotbugs"))
            if path.name.lower().endswith(".xml") and any(
                _DEPENDENCY_CHECK_SUPPRESSIONS.search(line) for line in lines[:50]
            ):
                findings.append(_file_finding(relative, "dependency-check"))
            if path.name.lower().endswith(".xml") and any(_DEPENDENCY_CHECK_HINTS.search(line) for line in lines[:50]):
                if any(_HINTS_REMOVE.search(line) for line in lines):
                    review = tool_settings.Review("dependency-check", kept=("add",), hiding=("remove",))
                    if (note := _review_finding(path, relative, review)) is not None:
                        findings.append(note)
            javac_pass = folders is None or any(relative.startswith(f"{folder}/") for folder in folders)
            found = _findings_for(relative, lines, javac_pass)
            if not javac_pass and relative.lower().endswith(".java"):
                left_out += len(_findings_for(relative, lines, True)) - len(found)
            findings.extend(found)
        log = sarif.build_log(_TOOL_ID, findings)
        message = f"ForePass found {len(findings)} suppression comment(s)."
        if left_out:
            message += (
                f" It left out {left_out} @SuppressWarnings annotation(s) whose values only the Error Prone pass"
                " honors, in code that the pass does not compile. The setting errorprone_suppressions = \"everywhere\""
                " counts them."
            )
        return base.RunnerResult(tool_id=_TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)

    def _javac_pass_folders(self, context: base.RunnerContext) -> tuple[str, ...] | None:
        """Returns the target folders where the Error Prone pass's values count, or None for every folder."""
        if self._config.errorprone_suppressions() == "everywhere":
            return None
        if self._build is None:
            return ()
        build = self._build.result(context)
        if build.path == "none" or build.workdir is None:
            return ()
        return tuple(
            folder for module in build.built_modules for folder in errorprone.analyzed_folders(module) if folder
        )


def _file_finding(relative: str, tool: str) -> sarif.Finding:
    """Returns the finding for a tool's ignore file in the target."""
    return sarif.Finding(
        rule_id=FILE_RULE_ID,
        message=(
            f"A {_TOOL_LABELS[tool]} ignore file. ForePass does not apply it, so it hides no finding. "
            "To keep a finding out of the failures, add it to forepass-risks.toml."
        ),
        uri=relative,
        start_line=None,
        level="note",
        fingerprint_key=f"file:{tool}",
    )


def _settings_finding(path: Path, relative: str) -> list[sarif.Finding]:
    """Returns the finding for a tool settings file that holds a setting that hides findings, or None.

    ForePass honors the settings that describe the target or add checks, per
    decision D36, so a file that holds only those is not reported.
    """
    if path.name not in _SETTINGS_NAMES:
        return []
    text = tool_settings.read_text(path)
    if text is None:
        return []
    findings = [
        finding
        for result in tool_settings.review(path.name, path.parent.name, text)
        if (finding := _review_finding(path, relative, result)) is not None
    ]
    return findings


def _review_finding(path: Path, relative: str, result: tool_settings.Review) -> sarif.Finding | None:
    """Returns the finding for one tool's review of a settings file, or None when it hides nothing."""
    label = _TOOL_LABELS[result.tool]
    article = "An" if label[0].lower() in "aeiou" else "A"
    below_root = (
        tool_settings.dclint_place(relative) is None
        if result.tool == "dclint"
        else path.name in tool_settings.ROOT_ONLY_NAMES and "/" in relative
    )
    if below_root:
        # hadolint, gitleaks, and dclint read this file only at the target root, so ForePass does too.
        message = (
            f"{article} {label} settings file below the target root. ForePass reads it only at the root, so it"
            " applies none of this file."
        )
    elif result.tool == "dclint" and path.name.endswith(tool_settings.DCLINT_SCRIPT_SUFFIXES):
        message = (
            f"{article} {label} settings file in JavaScript or TypeScript. ForePass never runs code from a target,"
            " so it applies none of this file. Use a .dclintrc file in JSON or YAML."
        )
    elif not (result.hiding or result.unreadable):
        return None
    elif result.unreadable:
        message = f"{article} {label} settings file that ForePass could not read, so ForePass applies none of it."
    else:
        used = f"ForePass applies {_join(result.kept)} from it, and " if result.kept else "ForePass "
        message = (
            f"{article} {label} settings file. {used}does not apply {_join(result.hiding)}, which would hide"
            " findings."
        )
    return sarif.Finding(
        rule_id=FILE_RULE_ID,
        message=f"{message} To keep a finding out of the failures, add it to forepass-risks.toml.",
        uri=relative,
        start_line=None,
        level="note",
        fingerprint_key=f"file:{result.tool}",
    )


def _join(keys: Sequence[str]) -> str:
    """Joins setting names as a list in a sentence, such as "`a`, `b`, and `c`"."""
    quoted = [f"`{key}`" for key in keys]
    if len(quoted) <= 2:
        return " and ".join(quoted)
    return ", ".join(quoted[:-1]) + f", and {quoted[-1]}"


def _line_hits(
    line: str, number: int, xml: bool = False, java: bool = False, code_line: str | None = None
) -> Iterator[CommentHit]:
    """Yields the comment hits on one line, except a SuppressMessage attribute.

    In Java, an annotation, such as PIT's @DoNotMutate, counts only in the code view, with no comment or string.
    """
    forepass = _FOREPASS.search(line)
    if forepass is not None:
        rule, reason = _split_rule_and_reason(forepass.group("rest"), xml)
        yield CommentHit("forepass", "forepass:ignore", number, bool(reason) and rule is not None, rule)

    for tool, pattern, reason_of in (
        ("bandit", _BANDIT, _bandit_reason),
        ("ruff", _RUFF, _ruff_reason),
        ("shellcheck", _SHELLCHECK, _second_comment_reason),
        ("hadolint", _HADOLINT, _second_comment_reason),
        ("sqlfluff", _SQLFLUFF_NOQA, _no_reason),
        ("sqlfluff", _SQLFLUFF_DIRECTIVE, _no_reason),
        ("dclint", _DCLINT, _no_reason),
        ("kics", _KICS, _no_reason),
        ("djlint", _DJLINT, _no_reason),
        ("plpgsql_check", _PLPGSQL_OPTIONS, _no_reason),
        ("plpgsql_check", _PLPGSQL_PRAGMA, _dash_reason),
        ("opengrep", _OPENGREP, _opengrep_reason),
        ("eslint", _ESLINT, _dash_reason),
        ("eslint", _ESLINT_RULE_OFF, _dash_reason),
        ("trufflehog", _TRUFFLEHOG, _free_reason),
        ("gitleaks", _GITLEAKS, _free_reason),
        ("detect-secrets", _DETECT_SECRETS, _free_reason),
        ("dotnet", _PRAGMA, _pragma_reason),
        ("pmd", _NOPMD, _free_reason),
        ("infer", _INFER_IGNORE, _no_reason),
        ("pit", _PIT_ANNOTATION, _no_reason),
    ):
        if tool in ("pmd", "infer", "pit") and not java:
            continue
        match = (pattern.search(code_line) if tool == "pit" and code_line is not None else pattern.search(line))
        if match is not None:
            marker = re.sub(r"\s+", " ", match.group("marker"))
            if tool == "dotnet":
                marker = "#pragma warning disable"
            elif pattern is _ESLINT_RULE_OFF:
                marker = "eslint rule off"
            elif tool == "ruff":
                marker = marker.lower()
            elif tool == "shellcheck":
                marker = "shellcheck disable"
            elif tool == "hadolint":
                marker = "hadolint ignore"
            elif tool == "pit":
                marker = "@" + marker.split(".")[-1].lstrip("@")
            elif pattern is _SQLFLUFF_NOQA:
                marker = "sqlfluff noqa"
            elif tool == "sqlfluff":
                marker = re.sub(r"\s", "", marker)
            elif tool == "djlint":
                marker = "djlint:off"
            elif tool in ("plpgsql_check", "dclint", "kics"):
                marker = re.sub(r"\s+", " ", marker.lower())
            yield CommentHit(tool, marker, number, reason_of(_strip_closer(match.group("rest"))))


def _strip_closer(rest: str) -> str:
    """Removes a trailing block-comment closer from the rest of a comment."""
    return _COMMENT_CLOSERS.sub("", rest).strip()


def _has_words(text: str) -> bool:
    """Returns whether the text holds at least one word."""
    return _WORD.search(text) is not None


def _dash_reason(rest: str) -> bool:
    """A reason is the text after "--", as ESLint defines it."""
    _, separator, reason = rest.partition("--")
    return bool(separator) and _has_words(reason)


def _free_reason(rest: str) -> bool:
    """A tool with no reason syntax: any further words count as a reason."""
    return _has_words(rest.removeprefix(":").replace("--", " "))


def _bandit_reason(rest: str) -> bool:
    """A reason is any word after the Bandit test identifiers."""
    words = [word for word in re.split(r"[\s,:]+", rest.replace("--", " ")) if word]
    return _has_words(" ".join(word for word in words if not _BANDIT_TEST_ID.match(word)))


def _ruff_reason(rest: str) -> bool:
    """A reason is any word after the Ruff rule codes."""
    words = [word for word in re.split(r"[\s,:\[\]]+", rest.replace("--", " ")) if word]
    return _has_words(" ".join(word for word in words if not _RUFF_RULE_CODE.match(word)))


def _no_reason(rest: str) -> bool:
    """The tool has no place for a reason, so a comment never gives one."""
    return False


def _second_comment_reason(rest: str) -> bool:
    """A reason is a comment after a second "#", the only text ShellCheck and hadolint allow after a directive."""
    _, separator, reason = rest.partition("#")
    return bool(separator) and _has_words(reason)


def _opengrep_reason(rest: str) -> bool:
    """A reason is the text after "--", or any words when no rule list follows a colon."""
    if "--" in rest:
        return _dash_reason(rest)
    if rest.startswith(":"):
        return False
    return _has_words(rest)


def _pragma_reason(rest: str) -> bool:
    """A reason is a trailing "//" comment after the rule list."""
    _, separator, reason = rest.partition("//")
    return bool(separator) and _has_words(reason)


def _split_rule_and_reason(rest: str, xml: bool = False) -> tuple[str | None, str]:
    """Splits a ForePass comment into its rule and its reason.

    The reason follows `--`. In an XML file without `--`, the words after the rule are the reason.
    """
    head, separator, reason = _strip_closer(rest).partition("--")
    parts = head.split()
    rule = parts[0] if parts else None
    if xml and not separator:
        reason = " ".join(parts[1:])
    return rule, reason.strip() if _has_words(reason) else ""


def _attribute_end(window: str, start: int) -> int:
    """Returns the end of the attribute that starts at `start`, at its closing "]"."""
    end = window.find("]", start)
    return len(window) if end < 0 else end + 1


def _findings_for(relative: str, lines: Sequence[str], javac_pass: bool = True) -> list[sarif.Finding]:
    """Builds one finding for each comment in a file, with a fingerprint that survives a move."""
    findings: list[sarif.Finding] = []
    seen: dict[tuple[str, str], int] = {}
    lowered = relative.lower()
    for hit in scan_lines(lines, xml=lowered.endswith(XML_SUFFIXES), java=lowered.endswith(".java"),
                          javac_pass=javac_pass):
        digest = hashlib.sha256(lines[hit.line - 1].strip().encode("utf-8")).hexdigest()[:16]
        occurrence = seen.get((hit.marker, digest), 0)
        seen[(hit.marker, digest)] = occurrence + 1
        label = _TOOL_LABELS[hit.tool]
        reason_text = "gives a reason" if hit.has_reason else "gives no reason"
        properties = None
        if hit.tool == "forepass" and hit.rule is not None:
            # The normalizer reads these to honor the comment, per the inline mode.
            properties = {"forepass/suppresses": hit.rule[:_MAX_RULE_CHARS], "forepass/has_reason": hit.has_reason}
        message = f"A {label} suppression comment ({hit.marker}) {reason_text}."
        if hit.tool == "spotbugs":
            message += " SpotBugs honors it in every inline mode, because it reads it from the class file."
        findings.append(
            sarif.Finding(
                rule_id=RULE_ID,
                message=message,
                uri=relative,
                start_line=hit.line,
                level="note" if hit.has_reason else "warning",
                fingerprint_key=f"{hit.marker}:{digest}:{occurrence}",
                properties=properties,
            )
        )
    return findings


def _text_files(root: Path, scope: ScanScope) -> Iterator[Path]:
    """Yields each file under the root that the finder reads, in a stable order."""
    excluded_dirs = set(exclusions.DEFAULT_EXCLUDE_DIRS)
    excluded_files = set(exclusions.DEFAULT_EXCLUDE_FILES)
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in excluded_dirs and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            if scope.excludes((relative_dir / name).as_posix()):
                continue
            lowered = name.lower()
            if name in excluded_files or lowered.endswith(exclusions.DEFAULT_EXCLUDE_SUFFIXES):
                continue
            if lowered.endswith(_DOCUMENT_SUFFIXES):
                continue
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                continue
            yield path


def _read_lines(path: Path) -> list[str] | None:
    """Reads a text file as lines, or returns None for a large or binary file."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:_BINARY_PROBE_BYTES]:
        return None
    return data.decode("utf-8", errors="replace").splitlines()
