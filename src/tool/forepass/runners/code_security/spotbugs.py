# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9ee4103b-7b31-492d-aea6-572ce87b0039
# Created: 2026

# COMPONENT: ForePassSpotBugsRunner
# PURPOSE: Runs SpotBugs 4.10.5 with Find Security Bugs 1.14.0 on the class files of the Java build, and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassJavaBuild]] [[ForePassCategories]]
# FLOW: code track -> SpotBugsRunner.run -> built modules -> class and classpath lists -> container -> SARIF -> SARIF
# SECURITY: Analyzes offline in a hardened container, as a user that is not root, with the build's work folder
#           mounted read only. The target itself is not mounted. ForePass writes every input file.

"""The SpotBugs runner, task #448.

SpotBugs reads class files, so it needs the Java build stage. It analyzes the
classes of each module that the build compiled, with the classpath of each
module, in one run. The build compiles main code only, so SpotBugs does not
read test classes.

The user chose SpotBugs' own default on 21 December 2026: each pattern that
SpotBugs and Find Security Bugs turn on, at SpotBugs' default threshold and
effort. Each finding takes the level of its ForePass category, so malicious
code, bad practice, style, and performance are notes per decision D33. The
patterns of `ERROR_PATTERNS` are errors. The settings `spotbugs_skip`,
`spotbugs_threshold`, and `spotbugs_effort` change the set.

SpotBugs reports each path relative to a source folder. ForePass finds the file
in the source folders of the built modules, and leaves out a finding in a class
with no source file in the target, such as generated code.

SpotBugs honors a `@SuppressFBWarnings` annotation in every inline mode,
because it reads the annotation from the class file, and its own ordering rules
keep the detector that reads it on. The suppression finder reports each one.
"""

import functools
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import quoteattr

from forepass.core import container, line_keys, process, sarif, tool_lock
from forepass.core.configuration import SPOTBUGS_CATEGORY_NAMES, Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_inputs, scan_scope
from forepass.runners.code_security import java_build

TOOL_ID = "spotbugs"
SPOTBUGS_VERSION = "4.10.5"
FINDSECBUGS_VERSION = "1.14.0"
_WORK = "/work"
_CLASSES = "spotbugs-classes.txt"
_CLASSPATH = "spotbugs-classpath.txt"
_SKIP_FILTER = "spotbugs-skip.xml"
_INFO_URI = "https://spotbugs.readthedocs.io/en/stable/bugDescriptions.html"
_TIMEOUT_SECONDS = 3600.0
_IMAGE_MISSING_MARKERS = ("unable to find image", "no such image", "manifest unknown", "image not known")
_MISSING_CLASSES = "spotbugs-missing-classes"
# The pattern that SpotBugs' engine reports for a class too big to analyze. It is a gap in the analysis, not a defect.
_TOO_BIG = "SKIPPED_CLASS_TOO_BIG"
_ARGUMENT = re.compile(r"\{(\d+)\}")
# A Java class name. SpotBugs also lists names of its own type analysis as missing, such as "<bottom>".
_CLASS_NAME = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
# The bit of SpotBugs' exit code for an analysis error, per its ExitCodes class. The SARIF log holds the exit code.
_ERROR_FLAG = 4
# Each bug pattern of the pinned SpotBugs and Find Security Bugs, with its category. An image test checks it.
PATTERNS_FILE = Path(__file__).resolve().parents[2] / "data" / "spotbugs-patterns.txt"

# The patterns whose finding is a defect for certain: the code cannot do what it says. Each has a planted true case
# and a near miss in the image tests. Several are twins of PMD's error rules. Four patterns that look certain are
# warnings, because a planted case shows working code that they report:
# - RCN_REDUNDANT_NULLCHECK_WOULD_HAVE_BEEN_A_NPE: SpotBugs' own text says that the null check may only be redundant.
# - DC_DOUBLECHECK: the idiom is safe for an object whose fields are all final, per JLS 17.5.
# - EC_UNRELATED_TYPES and GC_UNRELATED_TYPES: equals can hold across unrelated classes, as List.equals does.
ERROR_PATTERNS = frozenset(
    {
        "BC_IMPOSSIBLE_DOWNCAST_OF_TOARRAY",
        "FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER",
        "IL_INFINITE_RECURSIVE_LOOP",
        "NP_ALWAYS_NULL",
        "SA_FIELD_SELF_ASSIGNMENT",
        "SA_LOCAL_SELF_ASSIGNMENT",
    }
)


@functools.cache
def _pattern_table() -> dict[str, tuple[str, str | None]]:
    """Returns the SpotBugs category and the CWE of each bug pattern of the pinned tools, from the pattern file."""
    table: dict[str, tuple[str, str | None]] = {}
    for line in PATTERNS_FILE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            category, pattern, *cwe = line.split()
            table[pattern] = (category, cwe[0] if cwe else None)
    return table


def known_patterns() -> dict[str, str]:
    """Returns the SpotBugs category of each bug pattern of the pinned SpotBugs and Find Security Bugs."""
    return {pattern: category for pattern, (category, _) in _pattern_table().items()}


def known_cwes() -> dict[str, str]:
    """Returns the CWE number of each bug pattern of the pinned tools that has one."""
    return {pattern: cwe for pattern, (_, cwe) in _pattern_table().items() if cwe}


def skip_filter(entries: tuple[str, ...]) -> str:
    """Returns a SpotBugs exclude filter that leaves out each category and pattern of the setting spotbugs_skip."""
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<FindBugsFilter>"]
    for entry in entries:
        kind = "category" if entry in SPOTBUGS_CATEGORY_NAMES else "pattern"
        lines.append(f"  <Match><Bug {kind}={quoteattr(entry)}/></Match>")
    lines.append("</FindBugsFilter>")
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class Report:
    """The parts of SpotBugs' SARIF that ForePass reads."""

    findings: list[sarif.Finding]
    no_source: int = 0
    out_of_scope: int = 0
    missing_classes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    readable: bool = True
    shared: int = 0
    too_big: list[str] = field(default_factory=list)


def to_findings(
    stdout: str,
    source_root: Path,
    source_folders: tuple[tuple[str, Path | None], ...],
    scope: scan_scope.ScanScope | None = None,
    note_categories: frozenset[str] = categories.NOTE_CATEGORIES,
) -> Report:
    """Converts SpotBugs' SARIF into findings.

    Args:
        stdout: SpotBugs' standard output, its SARIF log.
        source_root: The target root.
        source_folders: Each source folder of the built modules, relative to the target root, with the host path of
            its module's classes, in module order.
        scope: The scan scope. A finding in a file out of it is omitted.
        note_categories: The categories reported as notes.
    """
    try:
        log = json.loads(stdout)
        run = log["runs"][0]
        rules = run["tool"]["driver"].get("rules", [])
        results = run.get("results", [])
    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
        return Report([], readable=False)
    if not isinstance(rules, list) or not isinstance(results, list):
        return Report([], readable=False)
    category_map = categories.CategoryMap()
    found: dict[str, tuple[str | None, bool]] = {}
    findings: list[sarif.Finding] = []
    no_source = out_of_scope = shared = 0
    too_big: list[str] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        pattern = str(result.get("ruleId", ""))
        if pattern == _TOO_BIG:
            too_big.append(_class_of(result))
            continue
        rule = _rule_of(rules, result)
        tags = (rule.get("properties") or {}).get("tags") or [""]
        spotbugs_category = str(tags[0]).lower()
        location = (result.get("locations") or [{}])[0].get("physicalLocation", {})
        relative = str(location.get("artifactLocation", {}).get("uri", ""))
        if not pattern or not relative:
            continue
        if relative not in found:
            found[relative] = _source_file(source_root, source_folders, relative)
        uri, ambiguous = found[relative]
        if uri is None:
            no_source += 1
            continue
        if scope is not None and scope.excludes(uri):
            out_of_scope += 1
            continue
        shared += ambiguous
        rule_id = f"{categories.SPOTBUGS_RULE_PREFIX}{spotbugs_category}.{pattern}"
        level = "error" if pattern in ERROR_PATTERNS else "warning"
        if category_map.category_of(TOOL_ID, rule_id) in note_categories and level != "error":
            level = "note"
        line = location.get("region", {}).get("startLine")
        cwe = _cwe_of(rule) or known_cwes().get(pattern)
        row = categories.spotbugs_row(rule_id, cwe)
        findings.append(
            sarif.Finding(
                rule_id=rule_id,
                message=_message(rule, result, pattern, cwe),
                uri=uri,
                start_line=line if isinstance(line, int) and line > 0 else None,
                level=level,
                properties={"forepass/row": row} if row else None,
            )
        )
    invocation = (run.get("invocations") or [{}])[0]
    missing, errors = [], []
    for note in invocation.get("toolConfigurationNotifications") or []:
        text = str((note.get("message") or {}).get("text", ""))
        if (note.get("descriptor") or {}).get("id") == _MISSING_CLASSES:
            names = (name.strip() for name in text.partition("[")[2].rstrip("]").split(","))
            missing.extend(name for name in names if _CLASS_NAME.fullmatch(name))
        else:
            errors.append(text)
    for note in invocation.get("toolExecutionNotifications") or []:
        errors.append(str((note.get("message") or {}).get("text", "")) or "an error with no message")
    exit_code = invocation.get("exitCode")
    if isinstance(exit_code, int) and exit_code & _ERROR_FLAG and not errors:
        errors.append("an error that its log does not describe")
    return Report(
        line_keys.with_line_keys(findings, source_root), no_source, out_of_scope, missing, [e for e in errors if e],
        shared=shared,
        too_big=too_big,
    )


def _class_of(result: dict) -> str:
    """Returns the class that a result names, from its logical location, or its file."""
    location = (result.get("locations") or [{}])[0]
    for logical in location.get("logicalLocations") or []:
        name = str(logical.get("fullyQualifiedName", ""))
        if name:
            return name
    return str(location.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")) or "a class"


def _rule_of(rules: list, result: dict) -> dict:
    index = result.get("ruleIndex")
    if isinstance(index, int) and 0 <= index < len(rules) and isinstance(rules[index], dict):
        return rules[index]
    return next((rule for rule in rules if isinstance(rule, dict) and rule.get("id") == result.get("ruleId")), {})


def _cwe_of(rule: dict) -> str | None:
    """Returns the CWE number that SpotBugs relates to a rule, or None."""
    for relation in rule.get("relationships") or []:
        target = relation.get("target") or {}
        if (target.get("toolComponent") or {}).get("name") == "CWE" and target.get("id"):
            return str(target["id"])
    return None


def _message(rule: dict, result: dict, pattern: str, cwe: str | None) -> str:
    """Returns SpotBugs' full message, with its arguments filled in, and the CWE of a security pattern."""
    message = result.get("message") or {}
    template = str(((rule.get("messageStrings") or {}).get("default") or {}).get("text", ""))
    arguments = [str(item) for item in message.get("arguments") or []]
    if template:
        text = _ARGUMENT.sub(lambda m: arguments[int(m.group(1))] if int(m.group(1)) < len(arguments) else "", template)
    else:
        text = str(message.get("text", "")) or pattern
    text = " ".join(text.split()).rstrip(".")
    return f"{text}. SpotBugs pattern {pattern}{f', CWE-{cwe}' if cwe else ''}."


def _source_file(
    root: Path, folders: tuple[tuple[str, Path | None], ...], relative: str
) -> tuple[str | None, bool]:
    """Returns the target path of a file that SpotBugs names relative to a source folder, or None.

    When several modules hold the path, the module whose classes hold the file's class wins. The flag says whether
    more than one module still matched, so the first one was taken, as SpotBugs' own source lookup does.
    """
    if ".." in relative.split("/") or relative.startswith("/"):
        return None, False
    candidates = [
        (f"{folder}/{relative}" if folder else relative, classes)
        for folder, classes in folders
        if (root / (f"{folder}/{relative}" if folder else relative)).is_file()
    ]
    candidates = list(dict.fromkeys(candidates)) or _by_package(root, folders, relative)
    if len(candidates) > 1:
        class_file = relative.removesuffix(".java") + ".class"
        compiled = [item for item in candidates if item[1] is not None and (item[1] / class_file).is_file()]
        candidates = compiled or candidates
    if not candidates:
        return None, False
    return candidates[0][0], len(candidates) > 1


def _by_package(
    root: Path, folders: tuple[tuple[str, Path | None], ...], relative: str
) -> list[tuple[str, Path | None]]:
    """Returns the files of the source folders with the file's name and a package line for the file's package.

    SpotBugs names a file by its class's package. Java lets a file sit in a folder that does not match its package,
    so the file is then found by its name and its package line.
    """
    folder_part, _, name = relative.rpartition("/")
    package = re.compile(rf"^\s*package\s+{re.escape(folder_part.replace('/', '.'))}\s*;", re.MULTILINE)
    found = []
    for folder, classes in folders:
        base_folder = (root / folder) if folder else root
        if not base_folder.is_dir():
            continue
        for path in sorted(base_folder.rglob(name)):
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                continue
            try:
                head = path.read_text(encoding="utf-8", errors="replace")[:8192]
            except OSError:
                continue
            if path.is_file() and package.search(head):
                found.append((path.relative_to(root).as_posix(), classes))
    return list(dict.fromkeys(found))


class SpotBugsRunner:
    """Runs SpotBugs with Find Security Bugs on the class files of the Java build, from a self-built image."""

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
        build: java_build.JavaBuildStage | None = None,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner
        self._build = build

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Runs SpotBugs on the built modules of the target and returns the result."""
        try:
            locked = self._lock.get(TOOL_ID)
            skip = self._config.spotbugs_skip()
            threshold = self._config.spotbugs_threshold()
            effort = self._config.spotbugs_effort()
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"SpotBugs did not run: {error}")
        if self._build is None:
            return _result(base.RunnerStatus.SKIPPED, "SpotBugs reads class files, and no Java build ran.")
        build = self._build.result(context)
        modules = build.built_modules
        if build.path == "none" or build.workdir is None or not modules:
            reason = "no Java build ran" if build.path == "none" else "the Java build compiled no module"
            skipped = _result(base.RunnerStatus.SKIPPED, f"SpotBugs reads class files, and {reason}.")
            # A target with no Java code has nothing for the tool, so its earlier findings are fixed.
            return base.no_input(skipped) if build.no_input else skipped
        patterns = known_patterns()
        unknown = [entry for entry in skip if entry not in SPOTBUGS_CATEGORY_NAMES and entry not in patterns]
        if unknown:
            return _result(
                base.RunnerStatus.FAILED,
                f"SpotBugs did not run: the setting spotbugs_skip names {', '.join(unknown)}, which is neither a"
                f" SpotBugs category nor a bug pattern of SpotBugs {SPOTBUGS_VERSION} or Find Security Bugs"
                f" {FINDSECBUGS_VERSION}.",
            )

        classes = [build.container_path(module.classes) for module in modules if module.classes is not None]
        classpath = [
            entry
            for entry in dict.fromkeys(build.container_path(path) for module in modules for path in module.classpath)
            if entry not in classes
        ]
        inputs = scan_inputs.write(context.layout, _CLASSES, "".join(f"{entry}\n" for entry in classes))
        scan_inputs.write(context.layout, _CLASSPATH, "".join(f"{entry}\n" for entry in classpath))
        command = [
            f"-effort:{effort}",
            f"-{threshold}",
            "-noClassOk",
            "-auxclasspathFromFile", scan_inputs.container_path(_CLASSPATH),
            "-sarif",
        ]
        if skip:
            scan_inputs.write(context.layout, _SKIP_FILTER, skip_filter(skip))
            command += ["-exclude", scan_inputs.container_path(_SKIP_FILTER)]
        command += ["-analyzeFromFile", scan_inputs.container_path(_CLASSES)]
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=command,
            mounts=[container.Mount(source=build.workdir, target=_WORK, read_only=True), inputs],
            network=container.NETWORK_NONE,
            workdir=container.CONTAINER_TMP,
            # SpotBugs reads the platform's classes from its own JDK, so a module of Java 22 to 25 needs JDK 25.
            env={**container.TMP_HOME_ENV, **java_build.jdk_env(java_build.newest_jdk(modules))},
            hostname="localhost",
        )
        try:
            result = self._command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return _result(base.RunnerStatus.FAILED, str(error))

        if result.exit_code != 0:
            if any(marker in result.stderr.lower() for marker in _IMAGE_MISSING_MARKERS):
                return _result(
                    base.RunnerStatus.SKIPPED,
                    "The SpotBugs image is not built. Build it with containers/spotbugs/build.sh.",
                )
            detail = result.stderr.strip()[-300:] or f"exit code {result.exit_code}"
            return _result(base.RunnerStatus.FAILED, f"SpotBugs did not run: {detail}")

        root = context.target_path.resolve()
        folders = tuple((folder, module.classes) for module in modules for folder in module.sources)
        report = to_findings(result.stdout, root, folders, context.scope, self._config.note_categories())
        if not report.readable:
            detail = result.stderr.strip()[-300:] or "no SARIF on standard output"
            return _result(base.RunnerStatus.FAILED, f"SpotBugs wrote no report that ForePass can read: {detail}")
        message = _summary(report, len(modules), threshold, effort, skip)
        failed = [module for module in build.modules if not module.built]
        if failed:
            message += f" {len(failed)} module(s) did not compile, so SpotBugs did not read them."
        if not base.honors_tool_comments(context):
            message += (
                " SpotBugs still honors each @SuppressFBWarnings annotation in this inline mode, because it reads"
                " them from the class files. The suppression finder reports each one."
            )
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=build.unbuilt_paths)


def _summary(report: Report, modules: int, threshold: str, effort: str, skip: tuple[str, ...]) -> str:
    """Returns the literate summary of a SpotBugs run."""
    left_out = f", omitting {', '.join(skip)}" if skip else ""
    message = (
        f"SpotBugs {SPOTBUGS_VERSION} with Find Security Bugs {FINDSECBUGS_VERSION} read the classes of {modules}"
        f" built module(s), at the {threshold} threshold and the {effort} effort{left_out}, and reported"
        f" {len(report.findings)} finding(s)."
    )
    if report.no_source:
        message += (
            f" It omitted {report.no_source} finding(s) in classes with no source file in the target, such as"
            " generated code."
        )
    if report.out_of_scope:
        message += f" It omitted {report.out_of_scope} finding(s) in files out of the scan scope."
    if report.shared:
        message += (
            f" {report.shared} finding(s) are in a file that two modules hold at one path and both compiled, so"
            " ForePass named the first module's file."
        )
    if report.missing_classes:
        shown = ", ".join(report.missing_classes[:3])
        message += (
            f" It could not find {len(report.missing_classes)} class(es) that the analysis needed, so some checks of"
            f" the code that uses them are less exact: {shown}."
        )
    if report.too_big:
        shown = ", ".join(report.too_big[:3])
        message += (
            f" It skipped {len(report.too_big)} class(es) too big to analyze, so they have no finding: {shown}."
        )
    if report.errors:
        shown = "; ".join(item[:200] for item in report.errors[:3])
        message += f" It reported {len(report.errors)} analysis error(s), and kept the rest of the run: {shown}."
    return message


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    """Returns a result with no SARIF."""
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
