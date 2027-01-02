# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6c3abfd1-8026-4b48-9bf2-6b9752eb2ee1
# Created: 2026

# COMPONENT: ForePassDotnetSuppressions
# PURPOSE: Finds analyzers a target has disabled, so the report shows every suppression.
# RELATES: [[ForePassDotnetRunner]] [[ForePassSarif]]
# FLOW: target files (.editorconfig, project, props) -> disabled_notes -> note findings
# SECURITY: Reads only configuration files for rule identifiers, never source code.

"""The .NET disabled-analyzer reader.

The .NET analyzers run inside the target's own build, so a target can turn a
rule off. A rule set to the "none" severity never appears in the compiler
output at all, so the scan cannot see that it was skipped. The brief requires
that every suppression is shown, so this reader finds the disabled rules by a
static read of the target's configuration and reports each one as a note.

It reads four places: the severity "none" or "silent" in an .editorconfig or a
global config, the NoWarn list in a project file or a props file, and the actions
"None" and "Hidden" in a rule set. It reports only the rules in the families
the runner injects and the compiler's logic warnings, so a disabled plain
compiler warning is not noise.

The compiler's log shows no trace of its own warnings once they are hidden. A
static read cannot follow MSBuild, so the build also records the inputs that
the compiler received, and `compiler_input_rules` reads them (#541).
"""

import os
import posixpath
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from forepass.core import sarif
from forepass.normalizer import categories
from forepass.runners import exclusions

DISABLED_RULE_ID = "dotnet.analyzer-disabled"
GENERATED_RULE_ID = "dotnet.generated-code"
# The note for an analyzer that threw an exception during a build, which the compiler logs as AD0001 (#549).
FAILED_RULE_ID = "dotnet.analyzer-failed"

_CATEGORY_MAP = categories.CategoryMap()

# dotnet_diagnostic.<ID>.severity = none in an editorconfig or globalconfig. The severity "silent" hides a rule's
# findings as "none" does, though the build still runs the rule (#541).
_PER_RULE_NONE = re.compile(
    r"dotnet_diagnostic\.([A-Za-z]+\d+)\.severity\s*=\s*(?:none|silent)\b", re.IGNORECASE
)
# A bulk switch that disables all analyzer diagnostics, or a whole category.
_BULK_NONE = re.compile(
    r"dotnet_analyzer_diagnostic(?:\.category-[A-Za-z]+)?\.severity\s*=\s*(?:none|silent)\b",
    re.IGNORECASE,
)
# The contents of a <NoWarn> element in a project or props file.
_NOWARN = re.compile(r"<NoWarn>(.*?)</NoWarn>", re.IGNORECASE | re.DOTALL)

_EDITORCONFIG_NAMES = (".editorconfig", ".globalconfig")
# A global config can have any name, such as quiet.globalconfig, and a project names it.
_GLOBALCONFIG_SUFFIX = ".globalconfig"
_RULE_SET_SUFFIX = ".ruleset"
# A rule that a rule set turns off or hides.
_RULE_SET_ELEMENT = re.compile(r"<\s*(Rule|Include)\b([^>]*)>", re.IGNORECASE)
_XML_ATTRIBUTE = re.compile(r"""([A-Za-z]+)\s*=\s*(["'])(.*?)\2""", re.DOTALL)
_OFF_ACTIONS = frozenset({"none", "hidden"})
_PROJECT_SUFFIXES = (".csproj", ".vbproj", ".fsproj", ".props", ".targets")
_SKIP_DIRS = frozenset(exclusions.DEFAULT_EXCLUDE_DIRS) | {".forepass"}


def _tracked(rule: str) -> bool:
    """Returns whether a disabled rule is one the runner reports: each analyzer rule and compiler warning with a
    category, apart from a rule that stays off in the image (#546)."""
    rule = rule.upper()
    if rule in categories.DOTNET_OFF_RULES or rule in categories.DOTNET_SDK_NOWARN:
        return False
    return _CATEGORY_MAP.category_of("dotnet", rule) is not None


def disabled_notes(target_path: Path) -> list[sarif.Finding]:
    """Returns one note per analyzer the target has disabled.

    Args:
        target_path: The target root to read, unchanged.

    Returns:
        A note finding for each disabled rule, deduplicated by rule and file.
    """
    notes: list[sarif.Finding] = []
    seen: set[tuple[str, str]] = set()
    for path in _config_files(target_path):
        relative = path.relative_to(target_path).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule in _disabled_rules(path.name, text):
            key = (rule, relative)
            if key not in seen:
                seen.add(key)
                notes.append(_note(rule, relative))
    return notes


def _config_files(target_path: Path):
    """Yields the editorconfig, project, and props files under the target."""
    for dirpath, dirnames, filenames in os.walk(target_path):
        dirnames[:] = [name for name in dirnames if name not in _SKIP_DIRS]
        base = Path(dirpath)
        for name in filenames:
            if _config_kind(name) is not None:
                yield base / name


def _config_kind(name: str) -> str | None:
    """Returns the kind of a file that can disable a rule: "config", "rule set", or "project", or None."""
    suffix = Path(name).suffix.lower()
    if name in _EDITORCONFIG_NAMES or suffix == _GLOBALCONFIG_SUFFIX:
        return "config"
    if suffix == _RULE_SET_SUFFIX:
        return "rule set"
    return "project" if suffix in _PROJECT_SUFFIXES else None


def _disabled_rules(file_name: str, text: str) -> list[str]:
    """Returns the tracked rule identifiers a file disables."""
    rules: list[str] = []
    kind = _config_kind(file_name)
    if kind == "rule set":
        rules += [rule for rule in _rule_set_rules(text) if _tracked(rule)]
    elif kind == "config":
        rules += [rule for rule in _PER_RULE_NONE.findall(text) if _tracked(rule)]
        if _BULK_NONE.search(text):
            rules.append("all-analyzers")
    else:
        language = _NUMBER_LANGUAGES.get(Path(file_name).suffix.lower(), "either")
        for block in _NOWARN.findall(text):
            rules += _nowarn_rules(block, language)
    return rules


# The compiler whose warning a bare number of a NoWarn list names, by the suffix of the file (#551). An F# number
# names an F# warning, which no analyzer of the image reports. A props or targets file can apply to either language.
_NUMBER_LANGUAGES = {".csproj": "csharp", ".vbproj": "visual basic", ".fsproj": "f#"}


def _nowarn_rules(value: str, language: str) -> list[str]:
    """Returns the tracked rules in a NoWarn list, which can name a compiler warning by its number, such as 1718.

    The number names a C# warning for "csharp", and a Visual Basic warning, such as 42104, for "visual basic" (#551).
    For "either", a number of five digits names a Visual Basic warning, since each C# warning has four. For "f#", a
    number names no warning that ForePass reports.
    """
    rules = []
    for token in re.split(r"[;,\s]+", value):
        token = token.strip().upper()
        if token.isdigit():
            if language == "f#":
                continue
            visual_basic = language == "visual basic" or (language == "either" and len(token.lstrip("0")) == 5)
            token = f"BC{int(token)}" if visual_basic else f"CS{int(token):04d}"
        if _tracked(token):
            rules.append(token)
    return rules


def _attributes(text: str) -> dict[str, str]:
    """Returns the attributes of one XML start tag, by their names in lower case."""
    return {name.lower(): value for name, _, value in _XML_ATTRIBUTE.findall(text)}


def _rule_set_rules(text: str) -> list[str]:
    """Returns each rule that a rule set turns off or hides, in any order of the attributes and either quote."""
    rules = []
    for kind, body in _RULE_SET_ELEMENT.findall(text):
        attributes = _attributes(body)
        if kind.lower() == "rule" and attributes.get("action", "").lower() in _OFF_ACTIONS:
            rules.append(attributes.get("id", "").upper())
    return rules


# The warning level at which the compiler reports each of its warnings, with each warning wave. analyzers.props
# sets it when the target sets no level, so a lower level hides some compiler warnings (#546).
ALL_WARNING_LEVELS = 9999
# The mark of a lowered warning level in the rules that the compiler's inputs hide, followed by the level.
WARNING_LEVEL_MARK = "warning-level:"
# How deep a rule set or a response file can include another one before the reader stops.
_MAX_DEPTH = 8


def compiler_input_rules(record: str, read: Callable[[str], str | None], csharp: bool) -> set[str]:
    """Returns each tracked rule that the inputs of one compile turn off or hide (#541).

    The build records the inputs as lines of a key, a tab, and a value: the project's folder, the NoWarn list, the
    warning level, the rule set, the response files, and each config file. The paths are paths of the build, so a
    file outside the build's own copy reads as missing.

    Args:
        record: The text of the record.
        read: Returns the text of a file of the build by its path, or None when it is missing or out of reach.
        csharp: Whether the project is C#, since NoWarn names a C# compiler warning by its number alone.
    """
    entries = [line.split("\t", 1) for line in record.splitlines() if "\t" in line]
    folder = next((value for key, value in entries if key == "project"), "/")
    reader = _InputReader(read, folder, csharp)
    for key, value in entries:
        if key == "nowarn":
            reader.rules.update(_nowarn_rules(value, "csharp" if csharp else "visual basic"))
        elif key == "warn":
            reader.warning_level(value)
        elif key == "ruleset" and value:
            reader.rule_set(value, 0)
        elif key == "rsp":
            for path in filter(None, value.split(";")):
                reader.response_file(path, 0)
        elif key == "config" and value:
            reader.config(value)
    return reader.rules


class _InputReader:
    """Follows the files that one compile reads, and gathers the tracked rules that they turn off or hide."""

    def __init__(self, read: Callable[[str], str | None], folder: str, csharp: bool) -> None:
        self._read = read
        self._folder = folder
        self._csharp = csharp
        self.rules: set[str] = set()

    def _path(self, path: str, base: str) -> str:
        """Returns a path of the build, from one that can be relative to a folder."""
        return posixpath.normpath(posixpath.join(base, path.strip().strip('"').replace("\\", "/")))

    def warning_level(self, value: str) -> None:
        """Gathers a warning level that hides some compiler warnings, as one mark with the level."""
        if self._csharp and value.strip().isdigit() and int(value) < ALL_WARNING_LEVELS:
            self.rules.add(f"{WARNING_LEVEL_MARK}{int(value)}")

    def config(self, path: str) -> None:
        """Gathers each rule that an .editorconfig or a global config of any name sets to "none" or "silent"."""
        text = self._read(self._path(path, self._folder))
        if text is not None:
            self.rules.update(rule.upper() for rule in _PER_RULE_NONE.findall(text) if _tracked(rule))

    def rule_set(self, path: str, depth: int) -> None:
        """Gathers each rule that a rule set, or a rule set that it includes, turns off or hides."""
        full = self._path(path, self._folder)
        text = self._read(full) if depth < _MAX_DEPTH else None
        if text is None:
            return
        for kind, body in _RULE_SET_ELEMENT.findall(text):
            attributes = _attributes(body)
            if kind.lower() == "include" and attributes.get("path"):
                included = self._path(attributes["path"], str(PurePosixPath(full).parent))
                if attributes.get("action", "").lower() in _OFF_ACTIONS:
                    # An include with the action None or Hidden turns off each rule that the file names.
                    child = self._read(included) if depth + 1 < _MAX_DEPTH else None
                    self.rules.update(rule.upper() for rule in _attribute_values(child or "", "Rule", "id")
                                      if _tracked(rule))
                else:
                    self.rule_set(included, depth + 1)
        self.rules.update(rule for rule in _rule_set_rules(text) if _tracked(rule))

    def response_file(self, path: str, depth: int) -> None:
        """Gathers each rule that the switches of a response file, or of one that it names, turn off or hide."""
        full = self._path(path, self._folder)
        text = self._read(full) if depth < _MAX_DEPTH else None
        if text is None:
            return
        for token in _RESPONSE_TOKEN.findall(text):
            token = token.strip('"')
            if token.startswith("@"):
                self.response_file(token[1:], depth + 1)
                continue
            name, _, value = token.lstrip("/-").partition(":")
            name = name.lower()
            if name == "nowarn":
                self.rules.update(_nowarn_rules(value, "csharp" if self._csharp else "visual basic"))
            elif name in ("warn", "w"):
                self.warning_level(value)
            elif name == "ruleset":
                self.rule_set(value, depth + 1)
            elif name == "analyzerconfig":
                for item in re.split(r"[,;]", value):
                    if item:
                        self.config(item)


# One switch of a response file: a run of characters with no space, or a quoted part.
_RESPONSE_TOKEN = re.compile(r'(?:"[^"]*"|[^\s"])+')


def _attribute_values(text: str, element: str, attribute: str) -> list[str]:
    """Returns one attribute of each element of a name in an XML text."""
    values = []
    for kind, body in _RULE_SET_ELEMENT.findall(text):
        if kind.lower() == element.lower():
            value = _attributes(body).get(attribute)
            if value:
                values.append(value)
    return values


def _note(rule: str, relative_path: str) -> sarif.Finding:
    """Builds a note finding that records one disabled analyzer."""
    if rule == "all-analyzers":
        message = f"All analyzer diagnostics are disabled in {relative_path}, so this scan could not run them."
    else:
        message = f"Analyzer {rule} is disabled in {relative_path}, so this scan could not report it."
    return sarif.Finding(
        rule_id=DISABLED_RULE_ID,
        message=message,
        uri=relative_path,
        start_line=None,
        level="note",
        fingerprint_key=f"{rule}:{relative_path}",
    )


# The markers that make Roslyn call a file generated, from its GeneratedCodeUtilities. Security Code Scan and
# Roslynator skip generated code, so a marker on hand-written code hides their findings (#541).
_GENERATED_SUFFIXES = (".designer", ".generated", ".g", ".g.i")
_GENERATED_PREFIX = "temporarygeneratedfile_"
_GENERATED_HEADER = re.compile(r"<auto-?generated", re.IGNORECASE)
# The bare name, so a namespace such as Visual Basic's Global., and a place after another attribute, still match. A
# rare extra note is better than a silent miss.
_GENERATED_ATTRIBUTE = re.compile(r"\bGeneratedCode(?:Attribute)?\s*\(")
_GENERATED_CONFIG = re.compile(r"^\s*generated_code\s*=\s*true\s*(?:[#;].*)?$", re.IGNORECASE | re.MULTILINE)
_SOURCE_SUFFIXES = (".cs", ".vb")
_ANALYZERS = "the analyzers that skip generated code, such as Security Code Scan and Roslynator,"


def generated_notes(target_path: Path, check: bool) -> list[sarif.Finding]:
    """Returns one note per file that a generated-code marker keeps from the analyzers that skip generated code.

    With `check`, the runner overrides the markers of a name, a header, and an .editorconfig in the build's copy,
    so only the `[GeneratedCode]` attribute still hides code. With `skip`, each marker does.

    Args:
        target_path: The target root to read, unchanged.
        check: Whether the setting `dotnet_generated_code` is "check".

    Returns:
        A note finding for each marked file, at the attribute's line when the attribute marks it.
    """
    notes: list[sarif.Finding] = []
    for dirpath, dirnames, filenames in os.walk(target_path):
        dirnames[:] = sorted(name for name in dirnames if name not in _SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            relative = path.relative_to(target_path).as_posix()
            if name == ".editorconfig":
                if not check and _GENERATED_CONFIG.search(_read(path)):
                    notes.append(_generated_note(relative, None, f"{relative} marks files as generated, so "
                                                                 f"{_ANALYZERS} did not check them."))
                continue
            if not name.lower().endswith(_SOURCE_SUFFIXES):
                continue
            text = _read(path)
            line = _attribute_line(text)
            if line is not None:
                notes.append(_generated_note(relative, line, f"{relative} marks code with [GeneratedCode], so "
                                                             f"{_ANALYZERS} did not check it."))
            elif not check and (_generated_name(name) or _GENERATED_HEADER.search(_leading_comments(text))):
                notes.append(_generated_note(relative, None, f"{relative} is marked as generated, so {_ANALYZERS} "
                                                             'did not check it. The setting dotnet_generated_code = '
                                                             '"check" checks it.'))
    return notes


def _read(path: Path) -> str:
    """Returns a file's text, or "" when it cannot be read."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _attribute_line(text: str) -> int | None:
    """Returns the line of the first [GeneratedCode] attribute in a source file, outside a comment line, or None."""
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.lstrip().startswith(("//", "'", "*", "/*")) and _GENERATED_ATTRIBUTE.search(line):
            return number
    return None


def _generated_name(name: str) -> bool:
    """Returns whether Roslyn calls a file generated by its name, such as Digest.g.cs."""
    lowered = name.lower()
    stem = lowered.rsplit(".", 1)[0]
    return lowered.startswith(_GENERATED_PREFIX) or stem.endswith(_GENERATED_SUFFIXES)


def _leading_comments(text: str) -> str:
    """Returns the comment lines at the start of a source file, where Roslyn looks for an <auto-generated> header."""
    lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if not stripped.startswith(("//", "/*", "*", "'")):
            break
        lines.append(stripped)
    return "\n".join(lines)


def _generated_note(relative_path: str, line: int | None, message: str) -> sarif.Finding:
    """Builds a note finding that records code that the analyzers of generated code skipped."""
    return sarif.Finding(
        rule_id=GENERATED_RULE_ID,
        message=message,
        uri=relative_path,
        start_line=line,
        level="note",
        fingerprint_key=f"generated:{relative_path}",
    )
