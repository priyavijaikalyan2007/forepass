# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7e3a9c14-2b5d-4f80-9d61-c8e4a2f05b37
# Created: 2026

# COMPONENT: ForePassErrorProneRunner
# PURPOSE: Runs Error Prone 2.54.0 with NullAway 0.14.4 in a javac pass over the Java build, and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassJavaBuild]] [[ForePassCategories]]
# FLOW: code track -> ErrorProneRunner.run -> built modules -> javac jobs -> container -> diagnostics -> SARIF
# SECURITY: Compiles offline in a hardened container, as a user that is not root, with the build's work folder
#           mounted read only. The target itself is not mounted. The jobs folder is the only writable mount, and
#           the runner removes it. A diagnostic quotes code, so each string literal in a message is masked.

"""The Error Prone runner, task #449.

Error Prone and NullAway run inside javac, so they need the Java build stage.
For each module that the build compiled, the runner runs javac again with
Error Prone on the processor path. ForePass's own build records the arguments
of each javac call, so the pass uses the build's own options, annotation
processors, and sources. Without a record, as for the target's own build, the
pass compiles the module's source folders against the module's classes and
classpath, and javac finds annotation processors on that classpath, as it does
by default.

The same pass runs javac's deprecation lint, which reports each use of a
deprecated API for row T06-09, task #434.

Error Prone runs each check that it turns on by default. The setting
`errorprone_skip` turns checks off. NullAway runs on code with nullness
annotations, as the user chose for Q15 on 19 December 2026. With JSpecify's
`@NullMarked`, NullAway checks the marked code only. Else it checks the
packages of the files that use a `@Nullable` annotation. The setting
`nullaway_annotated_packages` names packages to check instead.

Error Prone honors `@SuppressWarnings` in the inline mode "always". The other
modes pass `-XepIgnoreSuppressionAnnotations`, so the annotation counts for
nothing.
"""

import contextlib
import functools
import json
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import container, line_keys, masking, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import java_build, maven_pom

TOOL_ID = "errorprone"
ERRORPRONE_VERSION = "2.54.0"
NULLAWAY_VERSION = "0.14.4"
NULLAWAY = "NullAway"
DEPRECATION = "deprecation"
RULE_PREFIX = "errorprone."

# The checks whose finding is a defect for certain: the code cannot do what it says. Each is a twin of an error rule
# of PMD and an error pattern of SpotBugs, and has a planted true case and a near miss in the image tests.
ERROR_CHECKS = frozenset({"EqualsNaN", "InfiniteRecursion", "SelfAssignment"})
DEPRECATION_RULES = {"deprecation": "javac.deprecation", "removal": "javac.removal"}
CHECKS_FILE = Path(__file__).resolve().parents[2] / "data" / "errorprone-checks.txt"

_WORK = "/work"
_JOBS = "/jobs"
_SRC = f"{_WORK}/src"
_INFO_URI = "https://errorprone.info/bugpatterns"
_TIMEOUT_SECONDS = 3600.0
_IMAGE_MISSING_MARKERS = ("unable to find image", "no such image", "manifest unknown", "image not known")

# The jars of the image that javac loads Error Prone and NullAway from, per Error Prone's install page and NullAway's
# dependencies.
_LIB = "/opt/errorprone/lib"
PLUGIN_PATH = tuple(
    f"{_LIB}/{name}"
    for name in (
        f"error_prone_core-{ERRORPRONE_VERSION}-with-dependencies.jar",
        "dataflow-errorprone-3.41.0-eisop1.jar",
        f"nullaway-{NULLAWAY_VERSION}.jar",
        "dataflow-nullaway-4.3.1.jar",
        "checker-qual-4.3.1.jar",
        "jspecify-1.0.1.jar",
    )
)

# The javac options that Error Prone requires, from its install page and its own option check. Error Prone stops
# javac after flow analysis when there is an error, and it reads type annotations from symbols on JDK 21.
_REQUIRED = ("-XDcompilePolicy=simple", "--should-stop=ifError=FLOW", "-XDaddTypeAnnotationsToSymbol=true")
# javac stops reporting at 100 errors and 100 warnings by default, so a large module would lose findings silently.
_LIMITS = ("-Xmaxerrs", "100000", "-Xmaxwarns", "100000")

# The javac options that take a value, so that the value is not read as a source file.
_VALUE_OPTIONS = frozenset(
    {
        "-d", "-s", "-h", "-classpath", "-cp", "--class-path", "-sourcepath", "--source-path", "-processorpath",
        "--processor-path", "--processor-module-path", "-p", "--module-path", "--module-source-path",
        "--upgrade-module-path", "--system", "-bootclasspath", "--boot-class-path", "-extdirs", "-endorseddirs",
        "-encoding", "-source", "--source", "-target", "--target", "--release", "-processor", "--add-modules",
        "--limit-modules", "--add-exports", "--add-reads", "--patch-module", "-m", "--module",
        "--default-module-for-created-files", "-Xmaxerrs", "-Xmaxwarns",
    }
)
# The options of the build that the pass replaces or drops. The pass writes its own output folders, sets its own
# lint and limits, and must not fail on a warning. A target's own Error Prone run is replaced by ForePass's.
_DROPPED_VALUES = frozenset({"-d", "-s", "-h", "-Xmaxerrs", "-Xmaxwarns"})
_DROPPED_PREFIXES = (
    "-Werror", "-nowarn", "-Xlint", "-Xdoclint", "-Xplugin:ErrorProne", "-XDcompilePolicy", "--should-stop",
    "-XDshould-stop", "-XDaddTypeAnnotationsToSymbol", "-J", "-verbose", "-Xprint", "-XprintRounds",
    "-XprintProcessorInfo", "-implicit:", "-Xlog",
)
_PROCESSOR_PATH = frozenset({"-processorpath", "--processor-path"})
_CLASS_PATH = frozenset({"-classpath", "-cp", "--class-path"})
_OWN_JARS = re.compile(r"/(error_prone_core|error_prone_check_api|dataflow-errorprone|nullaway)-[^/]*\.jar$")

# The diagnostics that the pass reports. Error Prone reports each check through one javac key, with the check's name
# in brackets at the start of its message.
_ERROR_PRONE_CODES = frozenset({"compiler.err.error.prone", "compiler.warn.error.prone", "compiler.note.error.prone"})
_DEPRECATION_CODES = {
    "compiler.warn.has.been.deprecated": "deprecation",
    "compiler.warn.has.been.deprecated.module": "deprecation",
    "compiler.warn.has.been.deprecated.for.removal": "removal",
    "compiler.warn.has.been.deprecated.for.removal.module": "removal",
}
# A severity flag of a target's own Error Prone argument, and the NullAway options that describe the target's code.
_TARGET_CHECK = re.compile(r"-Xep:(?P<name>[A-Za-z][A-Za-z0-9_.]*)(?::(?P<level>OFF|WARN|ERROR|DEFAULT))?")
_TARGET_NULLAWAY = re.compile(r"-XepOpt:NullAway:(?P<key>AnnotatedPackages|OnlyNullMarked)=(?P<value>\S*)")
_PACKAGE_NAME = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$")
_CHECK_NAME = re.compile(r"^\[(?P<check>[A-Za-z][A-Za-z0-9_]*)\] ")
_STRING_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"')

# JSpecify's marker, and any annotation named Nullable, which NullAway honors from any package.
_NULL_MARKED = re.compile(r"\borg\.jspecify\.annotations\.(?:NullMarked\b|\*)")
_NULL_MARKED_USE = re.compile(r"@(?:org\.jspecify\.annotations\.)?NullMarked\b")
_NULLABLE_IMPORT = re.compile(r"^\s*import\s+(?:[\w$]+\.)+Nullable\s*;", re.MULTILINE)
_NULLABLE_QUALIFIED = re.compile(r"@(?:[\w$]+\.)+Nullable\b")
_PACKAGE = re.compile(r"^\s*package\s+([\w$]+(?:\.[\w$]+)*)\s*;", re.MULTILINE)
# InvalidBlockTag names an unknown tag this way. A tag that the target's javadoc plugin declares, through its
# `tags` parameter, which becomes javadoc's -tag option, is a known tag for that target.
_UNKNOWN_TAG = re.compile(r"^\[InvalidBlockTag\] Tag name `(?P<tag>[^`]+)` is unknown")
_JAVADOC_PLUGIN = "maven-javadoc-plugin"
_GENERATED_PARTS = frozenset({"generated-sources", "generated", "generated-test-sources"})


@dataclass(frozen=True)
class Check:
    """One built-in check of the pinned Error Prone, from the data file."""

    severity: str
    enabled: bool
    tags: tuple[str, ...] = ()
    names: tuple[str, ...] = ()
    suppressible: bool = True


@functools.cache
def known_checks() -> dict[str, Check]:
    """Returns each check of the pinned Error Prone, by its name."""
    table: dict[str, Check] = {}
    for line in CHECKS_FILE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, severity, state, *rest = line.split()
            fields = dict(item.partition("=")[::2] for item in rest)
            table[name] = Check(
                severity,
                state == "on",
                tuple(filter(None, fields.get("tags", "").split(","))),
                tuple(filter(None, fields.get("names", "").split(","))),
                "unsuppressible" not in fields,
            )
    return table


# NullAway honors these @SuppressWarnings values: its name, its other name, and the name of its initialization check,
# per NullAway.java in 0.14.4. javac honors these lint names for its deprecation warnings.
_NULLAWAY_NAMES = ("NullAway", "CheckNullabilityTypes", "NullAway.Init")
_LINT_NAMES = ("deprecation", "removal")


def suppression_names() -> frozenset[str]:
    """Returns each @SuppressWarnings value that the pass honors: a name of a check, NullAway's, or javac's."""
    names = {name for check, info in known_checks().items() if info.suppressible for name in (check, *info.names)}
    return frozenset({*names, *_NULLAWAY_NAMES, *_LINT_NAMES})


@dataclass(frozen=True)
class NullAwayPlan:
    """How NullAway runs: its Error Prone flags, and a sentence for the summary."""

    flags: tuple[str, ...]
    description: str

    @property
    def on(self) -> bool:
        """Returns whether NullAway runs."""
        return bool(self.flags)


@dataclass(frozen=True)
class TargetFlags:
    """The flags of the target's own Error Prone argument, from the build's recorded javac calls.

    Per decision D36, the pass honors the flags that add checks or describe the code, and drops the flags that hide
    findings. So it runs each check that the target turns on, takes the packages that the target's NullAway checks,
    and names the checks that the target turns off.

    Attributes:
        on: The checks of the pinned Error Prone that the target turns on and that are off by default.
        off: The checks that the target turns off.
        annotated_packages: The packages of the target's NullAway option AnnotatedPackages.
        only_null_marked: Whether the target's NullAway option OnlyNullMarked is true.
        dropped: The names of the target's other flags, which the pass does not pass on, such as
            -XepExcludedPaths and -XepDisableAllChecks.
    """

    on: tuple[str, ...] = ()
    off: tuple[str, ...] = ()
    annotated_packages: tuple[str, ...] = ()
    only_null_marked: bool = False
    dropped: tuple[str, ...] = ()


def target_flags(modules: tuple[java_build.JavaModule, ...] | list[java_build.JavaModule]) -> TargetFlags:
    """Returns the flags of the target's own Error Prone argument in each recorded javac call of the modules.

    In one argument a later severity flag of a check wins, as in Error Prone 2.54.0. A check that one call turns on
    is on.
    """
    on: set[str] = set()
    off: set[str] = set()
    packages: set[str] = set()
    dropped: set[str] = set()
    only_null_marked = False
    checks = known_checks()
    for module in modules:
        for call in module.javac:
            for arg in call:
                if not arg.startswith("-Xplugin:ErrorProne"):
                    continue
                levels: dict[str, str] = {}
                for token in arg.split()[1:]:
                    check = _TARGET_CHECK.fullmatch(token)
                    if check is not None:
                        levels[check.group("name")] = check.group("level") or "DEFAULT"
                        continue
                    option = _TARGET_NULLAWAY.fullmatch(token)
                    if option is None:
                        if token.startswith("-Xep") and token not in _LEVEL_FLAGS:
                            dropped.add(_flag_name(token))
                        continue
                    if option.group("key") == "OnlyNullMarked":
                        only_null_marked = only_null_marked or option.group("value").lower() == "true"
                    else:
                        packages.update(item for item in option.group("value").split(",") if _PACKAGE_NAME.match(item))
                for name, level in levels.items():
                    if level == "OFF":
                        off.add(name)
                    elif name in checks and not checks[name].enabled:
                        on.add(name)
    return TargetFlags(
        tuple(sorted(on - off)), tuple(sorted(off)), tuple(sorted(packages)), only_null_marked, tuple(sorted(dropped))
    )


# Flags that change only the level that Error Prone gives a finding. ForePass sets levels from its own categories.
_LEVEL_FLAGS = frozenset({"-XepAllErrorsAsWarnings", "-XepAllSuggestionsAsWarnings"})


def _flag_name(token: str) -> str:
    """Returns a flag's name without its value, such as -XepExcludedPaths or -XepOpt:NullAway:KnownInitializers."""
    if token.startswith("-XepOpt:"):
        return token.split("=", 1)[0]
    return token.split(":", 1)[0].split("=", 1)[0]


def nullaway_plan(
    sources: list[Path], packages: tuple[str, ...] | None, target: TargetFlags = TargetFlags()
) -> NullAwayPlan:
    """Returns how NullAway runs on the given source files.

    The setting wins. The target's own NullAway options come next, because they describe the code. Without either,
    the plan comes from the nullness annotations of the code.

    Args:
        sources: The host paths of the source files that the pass checks.
        packages: The setting nullaway_annotated_packages, or None when unset.
        target: The flags of the target's own Error Prone argument.
    """
    if packages:
        return NullAwayPlan(
            (f"-XepOpt:NullAway:AnnotatedPackages={','.join(packages)}",),
            f"NullAway checked the packages that nullaway_annotated_packages names: {', '.join(packages[:5])}.",
        )
    if target.annotated_packages or target.only_null_marked:
        flags = []
        described = []
        if target.annotated_packages:
            flags.append(f"-XepOpt:NullAway:AnnotatedPackages={','.join(target.annotated_packages)}")
            described.append(f"the packages {', '.join(target.annotated_packages[:5])}")
        if target.only_null_marked:
            flags.append("-XepOpt:NullAway:OnlyNullMarked=true")
            described.append("the code that @NullMarked marks")
        return NullAwayPlan(
            tuple(flags), f"NullAway checked {' and '.join(described)}, as the build's own NullAway options say."
        )
    marked = False
    annotated: set[str] = set()
    for path in sources:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _NULL_MARKED_USE.search(text) and _NULL_MARKED.search(text):
            marked = True
        if _NULLABLE_IMPORT.search(text) or _NULLABLE_QUALIFIED.search(text):
            package = _PACKAGE.search(text)
            if package is not None:
                annotated.add(package.group(1))
    if marked:
        return NullAwayPlan(
            ("-XepOpt:NullAway:OnlyNullMarked=true",),
            "NullAway checked the code that JSpecify's @NullMarked marks.",
        )
    if annotated:
        shown = sorted(annotated)
        return NullAwayPlan(
            (f"-XepOpt:NullAway:AnnotatedPackages={','.join(shown)}",),
            f"NullAway checked the {len(shown)} package(s) of the files that use a @Nullable annotation, and their"
            f" subpackages: {', '.join(shown[:5])}.",
        )
    return NullAwayPlan(
        (),
        "NullAway did not run, because the code has no nullness annotation. The setting"
        " nullaway_annotated_packages enables it for named packages.",
    )


@dataclass(frozen=True)
class Job:
    """One javac call of the pass."""

    module: java_build.JavaModule
    options: tuple[str, ...]
    sources: tuple[str, ...]
    recorded: bool


def plugin_argument(
    skip: tuple[str, ...], nullaway: NullAwayPlan, honor_suppressions: bool, target_on: tuple[str, ...] = ()
) -> str:
    """Returns javac's -Xplugin argument for Error Prone.

    Each check that Error Prone reports as an error is reported as a warning, so an error of the pass is always a
    compile error, and the level comes from ForePass's categories. The checks that the target turns on come before
    the setting errorprone_skip, because a later flag wins.
    """
    parts = ["-Xplugin:ErrorProne", "-XepAllErrorsAsWarnings", f"-XepExcludedPaths:{_EXCLUDED}"]
    if not honor_suppressions:
        parts.append("-XepIgnoreSuppressionAnnotations")
    parts += [f"-Xep:{name}:WARN" for name in target_on]
    parts += [f"-Xep:{name}:OFF" for name in skip if name not in (NULLAWAY, DEPRECATION)]
    if nullaway.on and NULLAWAY not in skip:
        parts += list(nullaway.flags)
    else:
        parts.append(f"-Xep:{NULLAWAY}:OFF")
    return " ".join(parts)


# Error Prone leaves out each file whose path matches. Generated sources hold no code that the user wrote.
_EXCLUDED = r".*/(?:generated-sources|generated-test-sources|generated)/.*|/jobs/.*"


_RELEASE_OPTIONS = frozenset({"-source", "--source", "-target", "--target", "--release"})


def recorded_job(
    module: java_build.JavaModule, args: tuple[str, ...], index: int, plugin: str, deprecation: bool
) -> Job:
    """Returns the job for one recorded javac call of the build, with the pass's options in place of some."""
    options: list[str] = []
    sources: list[str] = []
    processor_path: str | None = None
    classpath = ""
    proc_none = False
    position = 0
    while position < len(args):
        arg = args[position]
        if arg in _VALUE_OPTIONS and position + 1 < len(args):
            value = args[position + 1]
            position += 2
            if arg in _DROPPED_VALUES:
                continue
            if arg in _PROCESSOR_PATH:
                processor_path = value
                continue
            if arg in _CLASS_PATH:
                classpath = value
            if arg in _RELEASE_OPTIONS:
                # javac 21 takes releases 8 to 21. A newer one compiles at javac's default release.
                release = javac_release(value)
                if release is None:
                    continue
                value = release
            options += [arg, value]
            continue
        position += 1
        if arg.startswith(_DROPPED_PREFIXES):
            continue
        if arg == "-proc:none":
            proc_none = True
        if not arg.startswith("-") and arg.endswith(".java"):
            sources.append(arg)
            continue
        options.append(arg)
    if processor_path is not None:
        processors = [entry for entry in processor_path.split(":") if entry and not _OWN_JARS.search(entry)]
    elif proc_none:
        processors = []
    else:
        # javac finds processors on the classpath when no processor path is set, so the pass keeps that.
        processors = [entry for entry in classpath.split(":") if entry]
    return Job(module, _common(index, plugin, deprecation, [*PLUGIN_PATH, *processors]) + tuple(options),
               tuple(sources), True)


def fallback_job(
    module: java_build.JavaModule, build: java_build.JavaBuild, sources: list[str], index: int, plugin: str,
    deprecation: bool,
) -> Job:
    """Returns the job for a module with no recorded javac call.

    The module's own classes are on the classpath, so a type that an annotation processor generated still resolves.
    javac finds annotation processors on the classpath, as it does when a build names no processor path.
    """
    classes = [build.container_path(module.classes)] if module.classes is not None else []
    classpath = [*classes, *(build.container_path(path) for path in module.classpath)]
    options = ["-classpath", ":".join(classpath)]
    release = javac_release(module.release)
    if release:
        options += ["--release", release]
    jars = [entry for entry in classpath if entry.endswith(".jar")]
    return Job(module, _common(index, plugin, deprecation, [*PLUGIN_PATH, *jars]) + tuple(options),
               tuple(sources), False)


def javac_release(value: str | None) -> str | None:
    """Returns a release that javac 21 takes with --release, from a pom's value, such as "1.8" or "17".

    Maven takes the old form "1.8", and javac's --release takes "8". javac 21 compiles for release 8 and later, so an
    older release becomes 8. A release that is not a number, or that is newer than 21, gives None.
    """
    if not value:
        return None
    text = value.strip().removeprefix("1.") if value.strip().startswith("1.") else value.strip()
    if not text.isdigit():
        return None
    number = int(text)
    if number > _JDK:
        return None
    return str(max(number, _OLDEST_RELEASE))


# The JDK of the image, and the oldest release that its javac compiles for.
_JDK = 21
_OLDEST_RELEASE = 8


def _common(index: int, plugin: str, deprecation: bool, processor_path: list[str]) -> tuple[str, ...]:
    lint = ("-Xlint:deprecation",) if deprecation else ("-Xlint:-deprecation", "-Xlint:-removal")
    return (
        *_REQUIRED,
        *_LIMITS,
        *lint,
        "-implicit:none",
        "-d", f"{_JOBS}/{index}/classes",
        "-s", f"{_JOBS}/{index}/generated",
        "-processorpath", ":".join(dict.fromkeys(processor_path)),
        plugin,
    )


@dataclass
class Report:
    """The findings of the pass, and what kept it from reading some code."""

    findings: list[sarif.Finding] = field(default_factory=list)
    out_of_scope: int = 0
    generated: int = 0
    declared_tags: int = 0
    compile_errors: dict[str, str] = field(default_factory=dict)
    crashes: dict[str, str] = field(default_factory=dict)
    unread: list[str] = field(default_factory=list)


def to_findings(
    jobs: list[tuple[Job, Path]],
    analyzed: dict[str, tuple[str, ...]],
    source_root: Path,
    scope: scan_scope.ScanScope | None = None,
    note_categories: frozenset[str] = categories.NOTE_CATEGORIES,
    declared_tags: frozenset[str] = frozenset(),
) -> Report:
    """Converts the diagnostics of each job into findings.

    Args:
        jobs: Each job, with the host folder that holds its diagnostics and status.
        analyzed: The source folders of each module, by module folder, relative to the target root. A finding in
            another file, such as generated code, is omitted.
        source_root: The target root.
        scope: The scan scope. A finding in a file out of it is omitted.
        note_categories: The categories reported as notes.
        declared_tags: The Javadoc tags that the target's javadoc plugin declares. InvalidBlockTag's finding for
            one of them is omitted.
    """
    report = Report()
    category_map = categories.CategoryMap()
    seen: set[tuple[str, str, int, str]] = set()
    for job, folder in jobs:
        name = f"/{job.module.folder}"
        status = _read(folder / "status").strip()
        if not status:
            report.unread.append(name)
            continue
        if status.startswith("crash"):
            report.crashes[name] = masking.mask_secrets(_mask_literals(status.removeprefix("crash").strip()))[:300]
        for raw in _read(folder / "diagnostics.jsonl").splitlines():
            try:
                item = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            code = str(item.get("code") or "")
            message = str(item.get("message") or "")
            if item.get("kind") == "ERROR" and code not in _ERROR_PRONE_CODES:
                report.compile_errors.setdefault(name, _clean(message.splitlines()[0] if message else code))
                continue
            rule_id = _rule_id(code, message)
            if rule_id is None:
                continue
            unknown_tag = _UNKNOWN_TAG.match(message)
            if unknown_tag is not None and unknown_tag.group("tag") in declared_tags:
                report.declared_tags += 1
                continue
            uri = _target_path(str(item.get("file") or ""))
            if uri is None:
                # A file outside the build's copy, such as a source that an annotation processor wrote in the pass.
                report.generated += 1
                continue
            if not any(uri == folder_name or uri.startswith(f"{folder_name}/")
                       for folder_name in analyzed.get(job.module.folder, ())):
                report.generated += 1
                continue
            if scope is not None and scope.excludes(uri):
                report.out_of_scope += 1
                continue
            line = item.get("line")
            line = line if isinstance(line, int) and line > 0 else None
            text = _message(rule_id, message)
            key = (rule_id, uri, line or 0, text)
            if key in seen:
                # A module with two javac calls, such as a multi-release jar, can report one issue twice. A check can
                # also report one line at two columns, with the same first line of text. The fingerprint keeps one
                # finding for each rule, line, and message, so the runner counts the same findings.
                continue
            seen.add(key)
            level = "error" if rule_id.removeprefix(RULE_PREFIX) in ERROR_CHECKS else "warning"
            if category_map.category_of(TOOL_ID, rule_id) in note_categories and level != "error":
                level = "note"
            row = categories.errorprone_row(rule_id)
            report.findings.append(
                sarif.Finding(
                    rule_id=rule_id,
                    message=text,
                    uri=uri,
                    start_line=line,
                    level=level,
                    properties={"forepass/row": row} if row else None,
                )
            )
    report.findings = line_keys.with_line_keys(report.findings, source_root)
    return report


def _rule_id(code: str, message: str) -> str | None:
    if code in _ERROR_PRONE_CODES:
        match = _CHECK_NAME.match(message)
        return f"{RULE_PREFIX}{match.group('check')}" if match else None
    kind = _DEPRECATION_CODES.get(code)
    return DEPRECATION_RULES[kind] if kind else None


def _target_path(path: str) -> str | None:
    """Returns a path of the build's copy relative to the target root, or None for a file outside the copy."""
    if not path.startswith(f"{_SRC}/"):
        return None
    relative = path[len(_SRC) + 1:]
    if ".." in relative.split("/"):
        return None
    return relative


def _message(rule_id: str, message: str) -> str:
    """Returns the first line of a diagnostic, with its check name and each string literal taken out."""
    text = _CHECK_NAME.sub("", message.split("\n")[0], count=1)
    text = _clean(text).rstrip(".")
    if rule_id.startswith(RULE_PREFIX):
        return f"{text}. Error Prone check {rule_id.removeprefix(RULE_PREFIX)}."
    return f"{text}. javac lint {rule_id.removeprefix('javac.')}."


def _clean(text: str) -> str:
    return masking.mask_secrets(_mask_literals(" ".join(text.split())))


def _mask_literals(text: str) -> str:
    """Replaces each string literal that a message quotes from the code, which can hold a secret."""
    return _STRING_LITERAL.sub('"[string]"', text)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def declared_javadoc_tags(workdir: Path) -> frozenset[str]:
    """Returns the tag names that the maven-javadoc-plugin of a pom of the build declares.

    It reads each pom of the build's copy and each effective pom that ForePass's build wrote, which holds the
    plugin's settings from parent poms too. The plugin's `tags` parameter lists each custom tag by its name.
    """
    paths = [*sorted((workdir / "meta").glob("effective-*.xml")), *sorted((workdir / "src").rglob("pom.xml"))]
    tags: set[str] = set()
    for path in paths:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            root = maven_pom.read(path)
        except (maven_pom.PomError, OSError):
            continue
        tags.update(_plugin_tags(root))
    return frozenset(tags)


def _plugin_tags(element: maven_pom.Element):
    if element.tag == "plugin" and element.text_of("artifactId") == _JAVADOC_PLUGIN:
        for container in _walk(element):
            if container.tag == "tags":
                for tag in container.children_named("tag"):
                    name = tag.text_of("name")
                    if name:
                        yield name
        return
    for child in element.children:
        yield from _plugin_tags(child)


def _walk(element: maven_pom.Element):
    yield element
    for child in element.children:
        yield from _walk(child)


def analyzed_folders(module: java_build.JavaModule) -> tuple[str, ...]:
    """Returns the source folders of a module that hold code the user wrote, not generated code."""
    return tuple(folder for folder in module.sources if not _GENERATED_PARTS & set(folder.split("/")))


class ErrorProneRunner:
    """Runs Error Prone and NullAway in a javac pass over the Java build, from a self-built image."""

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
        """Runs the pass on the built modules of the target and returns the result."""
        try:
            locked = self._lock.get(TOOL_ID)
            skip = self._config.errorprone_skip()
            packages = self._config.nullaway_annotated_packages()
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"Error Prone did not run: {error}")
        if self._build is None:
            return _result(base.RunnerStatus.SKIPPED, "Error Prone runs inside javac, and no Java build ran.")
        build = self._build.result(context)
        modules = build.built_modules
        if build.path == "none" or build.workdir is None or not modules:
            reason = "no Java build ran" if build.path == "none" else "the Java build compiled no module"
            return _result(base.RunnerStatus.SKIPPED, f"Error Prone runs inside javac, and {reason}.")
        unknown = [name for name in skip if name not in known_checks() and name not in (NULLAWAY, DEPRECATION)]
        if unknown:
            return _result(
                base.RunnerStatus.FAILED,
                f"Error Prone did not run: the setting errorprone_skip names {', '.join(unknown)}, which is not a"
                f" check of Error Prone {ERRORPRONE_VERSION}, NullAway, or deprecation.",
            )

        analyzed = {module.folder: analyzed_folders(module) for module in modules}
        files = {
            module.folder: sorted(
                path
                for folder in analyzed[module.folder]
                for path in (build.workdir / "src" / folder).rglob("*.java")
                if path.is_file() and not path.is_symlink()
            )
            for module in modules
        }
        target = target_flags(modules)
        nullaway = nullaway_plan([path for paths in files.values() for path in paths], packages, target)
        plugin = plugin_argument(skip, nullaway, base.honors_tool_comments(context), target.on)
        deprecation = DEPRECATION not in skip
        jobs: list[Job] = []
        for module in modules:
            calls = module.javac or ()
            if calls:
                jobs += [recorded_job(module, call, len(jobs) + offset, plugin, deprecation)
                         for offset, call in enumerate(calls)]
            elif files[module.folder]:
                sources = [build.container_path(path) for path in files[module.folder]]
                jobs.append(fallback_job(module, build, sources, len(jobs), plugin, deprecation))
        jobs = [job for job in jobs if job.sources]
        if not jobs:
            return _result(base.RunnerStatus.SKIPPED, "Error Prone found no Java source in the built modules.")

        scratch = context.layout.ensure_inside(context.layout.run_dir / "scratch" / TOOL_ID)
        scratch.mkdir(parents=True, exist_ok=True)
        # A new folder for each pass: a container runtime that shares host folders through a cache, such as
        # OrbStack's, can keep the view of a folder that was removed and made again at the same path.
        jobs_dir = Path(tempfile.mkdtemp(prefix="jobs-", dir=scratch))
        try:
            folders = []
            for index, job in enumerate(jobs):
                folder = jobs_dir / str(index)
                (folder / "classes").mkdir(parents=True)
                (folder / "generated").mkdir()
                # A NUL ends each entry, because an option can hold a line break and no argument can hold a NUL.
                (folder / "options").write_text("".join(f"{item}\0" for item in job.options), encoding="utf-8")
                (folder / "sources").write_text("".join(f"{item}\0" for item in job.sources), encoding="utf-8")
                folders.append(folder)
            argv = container.build_run_command(
                runtime=self._config.container_runtime(),
                image=locked.source or locked.digest,
                command=[f"{_JOBS}/{index}" for index in range(len(jobs))],
                mounts=[
                    container.Mount(source=build.workdir, target=_WORK, read_only=True),
                    container.Mount(source=jobs_dir, target=_JOBS, read_only=False),
                ],
                network=container.NETWORK_NONE,
                workdir=container.CONTAINER_TMP,
                env=container.TMP_HOME_ENV,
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
                        "The Error Prone image is not built. Build it with containers/errorprone/build.sh.",
                    )
                # The first lines name the exception, and the stack after them names only the driver's frames.
                detail = masking.mask_secrets(result.stderr.strip()[:300]) or f"exit code {result.exit_code}"
                return _result(base.RunnerStatus.FAILED, f"Error Prone did not run: {detail}")
            root = context.target_path.resolve()
            report = to_findings(list(zip(jobs, folders)), analyzed, root, context.scope,
                                 self._config.note_categories(), declared_javadoc_tags(build.workdir))
        finally:
            shutil.rmtree(jobs_dir, ignore_errors=True)
            with contextlib.suppress(OSError):
                scratch.rmdir()

        failed_builds = [module for module in build.modules if not module.built]
        message = _summary(report, jobs, nullaway, skip, deprecation, len(failed_builds), target)
        if not base.honors_tool_comments(context):
            message += " Error Prone ignored each @SuppressWarnings annotation, as the inline mode says."
            if nullaway.on:
                # NullAway checks its own @SuppressWarnings names before it reports, per ErrorBuilder.java in 0.14.4,
                # and has no option that turns this off.
                message += " NullAway still honors @SuppressWarnings(\"NullAway\"), which it checks itself."
        status = base.RunnerStatus.RAN
        stopped = {*report.unread, *report.crashes}
        if len(stopped) == len({f"/{job.module.folder}" for job in jobs}):
            # No module finished its pass, so zero findings would say that the code is clean when it was not read.
            status = base.RunnerStatus.FAILED
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=log, message=message)


def _summary(
    report: Report, jobs: list[Job], nullaway: NullAwayPlan, skip: tuple[str, ...], deprecation: bool,
    failed_builds: int, target: TargetFlags = TargetFlags(),
) -> str:
    """Returns the literate summary of the pass."""
    modules = len({job.module.folder for job in jobs})
    recorded = len({job.module.folder for job in jobs if job.recorded})
    left_out = f", with {', '.join(skip)} off" if skip else ""
    message = (
        f"Error Prone {ERRORPRONE_VERSION} ran in a javac pass over {modules} built module(s){left_out}, and"
        f" reported {len(report.findings)} finding(s)."
    )
    if recorded < modules:
        message += (
            f" {modules - recorded} module(s) had no record of the build's javac call, so the pass compiled their"
            " source folders against their classes and classpath."
        )
    message += f" {nullaway.description}"
    if target.on:
        message += (
            f" The build's own Error Prone flags enable {len(target.on)} check(s) that are off by default, such as"
            f" {', '.join(target.on[:5])}, so the pass runs them too."
        )
    if target.off:
        message += (
            f" The build's own Error Prone flags disable {len(target.off)} check(s), such as"
            f" {', '.join(target.off[:5])}. The pass still runs them, and the setting errorprone_skip disables checks."
        )
    if target.dropped:
        message += (
            f" The pass does not use {len(target.dropped)} other flag(s) of the build's own Error Prone run, such as"
            f" {', '.join(target.dropped[:5])}."
        )
    if not deprecation:
        message += " javac's deprecation warnings are off, as errorprone_skip says."
    if report.declared_tags:
        message += (
            f" It omitted {report.declared_tags} InvalidBlockTag finding(s) for Javadoc tags that the target's"
            " maven-javadoc-plugin declares."
        )
    if report.generated:
        message += f" It omitted {report.generated} finding(s) in generated code or in files outside the module."
    if report.out_of_scope:
        message += f" It omitted {report.out_of_scope} finding(s) in files out of the scan scope."
    if report.compile_errors:
        shown = "; ".join(f"{name}: {text[:160]}" for name, text in list(report.compile_errors.items())[:3])
        message += (
            f" javac reported compile errors in {len(report.compile_errors)} module(s), so Error Prone checked part"
            f" of their code at most: {shown}."
        )
    if report.crashes:
        shown = "; ".join(f"{name}: {text[:160]}" for name, text in list(report.crashes.items())[:3])
        message += f" Error Prone or javac failed in {len(report.crashes)} module(s): {shown}."
    if report.unread:
        message += f" The pass wrote no status for {len(report.unread)} job(s): {', '.join(report.unread[:3])}."
    if failed_builds:
        message += f" {failed_builds} module(s) did not compile in the build, so the pass did not read them."
    return message


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    """Returns a result with no SARIF."""
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
