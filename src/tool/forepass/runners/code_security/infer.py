# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: aca9ac33-6d87-46e9-8119-9f10e66886f7
# Created: 2026

# COMPONENT: ForePassInferRunner
# PURPOSE: Runs Infer 1.3.0 over the javac calls of the Java build, for data races, deadlocks, null dereferences, and
#   leaks, and returns SARIF. It runs by default, and the setting `infer = false` skips it.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassJavaBuild]] [[ForePassJavacCalls]] [[ForePassCategories]]
# FLOW: code track -> InferRunner.run -> built modules -> javac jobs -> container: capture each, analyze once -> SARIF
# SECURITY: Runs offline in a hardened container, as a user that is not root, with the build's work folder mounted
#           read only. The target itself is not mounted. The jobs folder is the only writable mount, and the runner
#           removes it. A message quotes code, so each string literal in it is masked.

"""The Infer runner, task #459.

Infer captures Java code by running javac, so it needs the Java build stage.
For each module that the build compiled, the image's driver captures each
recorded javac call into one results folder. It then analyzes them once,
because RacerD and Pulse follow calls across modules. Infer runs the checkers
that its authors turn on by default for Java: Pulse, RacerD, Starvation,
inefficient-keyset-iterator, and fragment-retains-view.

Infer reads options from a `.inferconfig` file. The driver always passes the
file that ForePass writes, so Infer never reads the target's own file. Per D36,
the runner reads the target's root `.inferconfig` and honors each checker that
it turns on, each issue type that it enables, and its taint sources, sinks,
propagators, and policies, which add taint checks. It drops the other options,
such as a block list or a checker turned off, and names them in its note.

Infer honors a comment `@infer-ignore` or `@infer-ignore-every`, per
Suppressions.ml in 1.3.0, and keeps the issue in its report, marked as
suppressed. The runner drops such an issue in the inline mode "always", and
reports it in the other modes. Infer also honors `@SuppressLint` and
annotations whose names end in an issue type. It drops those issues before its
report, and no option turns that off.
"""

import contextlib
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
from forepass.runners.code_security import errorprone, java_build, javac_calls

TOOL_ID = "infer"
INFER_VERSION = "1.3.0"
RULE_PREFIX = categories.INFER_RULE_PREFIX
# Infer's release has a Linux build for x86_64 only, so the image is built for this platform.
PLATFORM = "linux/amd64"

_WORK = "/work"
_JOBS = "/jobs"
_SRC = f"{_WORK}/src"
_INFO_URI = "https://fbinfer.com/docs/all-issue-types"
# The time limit of one run. Infer analyzes the whole build at once, and an arm64 host runs it under emulation.
_TIMEOUT_SECONDS = 4 * 3600.0
_IMAGE_MISSING_MARKERS = ("unable to find image", "no such image", "manifest unknown", "image not known")
# The kernel's message when a host has no emulation for an amd64 binary.
_NO_EMULATION_MARKER = "exec format error"
_STRING_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"')

# The checkers of Infer 1.3.0 that read Java, from `infer help --list-checkers` in the image. A target's
# .inferconfig can turn one on.
JAVA_CHECKERS = frozenset(
    {
        "annotation-reachability", "bufferoverrun", "config-gating", "config-impact-analysis", "cost",
        "fragment-retains-view", "impurity", "inefficient-keyset-iterator", "litho-required-props", "loop-hoisting",
        "pulse", "purity", "racerd", "resource-leak-lab", "scope-leakage", "sil-validation", "starvation", "topl",
    }
)
_ENABLE_ISSUE_TYPE = "enable-issue-type"


@dataclass(frozen=True)
class TargetConfig:
    """What the runner takes from a target's root .inferconfig.

    Attributes:
        checkers: The checkers that the file turns on, which Infer runs too.
        issue_types: The issue types that the file enables, which Infer reports too.
        taint: The taint options that add checks, with their JSON values.
        dropped: The names of the options that the runner does not use, such as a block list.
    """

    checkers: tuple[str, ...] = ()
    issue_types: tuple[str, ...] = ()
    taint: tuple[tuple[str, list], ...] = ()
    dropped: tuple[str, ...] = ()


# The taint options that describe the target's own sources, sinks, propagators, and flows, per Infer 1.3.0's
# --help-full. Each adds a check. A sanitizer hides a flow, and a configuration path reads other files, so the runner
# drops those.
_TAINT_OPTIONS = ("pulse-taint-sources", "pulse-taint-sinks", "pulse-taint-propagators", "pulse-taint-policies")


def target_config(workdir: Path) -> TargetConfig:
    """Reads the root .inferconfig of the build's copy, per D36.

    The runner honors a checker that the file turns on, an issue type that it enables, and a taint option that adds a
    check. It drops each other option, because an option can turn a check off or leave a path out.
    """
    path = workdir / "src" / ".inferconfig"
    if path.is_symlink() or not path.is_file():
        return TargetConfig()
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return TargetConfig(dropped=(".inferconfig, which is not a JSON record",))
    if not isinstance(document, dict):
        return TargetConfig(dropped=(".inferconfig, which is not a JSON record",))
    checkers: list[str] = []
    issue_types: list[str] = []
    taint: list[tuple[str, list]] = []
    dropped: list[str] = []
    for key, value in document.items():
        name = str(key)
        if name in JAVA_CHECKERS and value is True:
            checkers.append(name)
        elif name in _TAINT_OPTIONS and isinstance(value, list) and all(isinstance(item, dict) for item in value):
            taint.append((name, value))
        elif name == _ENABLE_ISSUE_TYPE and isinstance(value, list):
            known = [item for item in value if isinstance(item, str) and item in categories.INFER_ROWS]
            issue_types += known
            if len(known) != len(value):
                dropped.append(f"{name} values that are not Infer issue types")
        else:
            dropped.append(name)
    return TargetConfig(tuple(checkers), tuple(dict.fromkeys(issue_types)), tuple(taint), tuple(dropped))


def forepass_config(target: TargetConfig, skip: tuple[str, ...]) -> dict[str, object]:
    """Returns the options that the driver passes to each Infer call, as an .inferconfig record."""
    config: dict[str, object] = {checker: True for checker in target.checkers}
    enabled = [name for name in target.issue_types if name not in skip]
    if enabled:
        config[_ENABLE_ISSUE_TYPE] = enabled
    if skip:
        config["disable-issue-type"] = list(skip)
    config.update(dict(target.taint))
    return config


@dataclass(frozen=True)
class Job:
    """One javac call that Infer captures."""

    module: java_build.JavaModule
    options: tuple[str, ...]
    sources: tuple[str, ...]
    recorded: bool


def job_arguments(job: Job, index: int) -> tuple[str, ...]:
    """Returns the javac arguments of a job, with its own output folders and processor path."""
    return (
        "-implicit:none",
        "-d", f"{_JOBS}/{index}/classes",
        "-s", f"{_JOBS}/{index}/generated",
        *job.options,
        *job.sources,
    )


def argument_file(arguments: tuple[str, ...]) -> str:
    """Returns a javac argument file that holds each argument in double quotes, with javac's escapes."""
    lines = []
    for argument in arguments:
        text = argument.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
        lines.append(f'"{text}"')
    return "\n".join(lines) + "\n"


def _job(module: java_build.JavaModule, call: javac_calls.Call, recorded: bool) -> Job:
    processors = ":".join(dict.fromkeys(call.processors))
    return Job(module, ("-processorpath", processors, *call.options), call.sources, recorded)


@dataclass
class Report:
    """The findings of the run, and what kept Infer from reading some code."""

    findings: list[sarif.Finding] = field(default_factory=list)
    failed_captures: list[str] = field(default_factory=list)
    generated: int = 0
    out_of_scope: int = 0
    suppressed: int = 0


def to_findings(
    report_json: str,
    analyzed: tuple[str, ...],
    source_root: Path,
    honor_comments: bool,
    scope: scan_scope.ScanScope | None = None,
    note_categories: frozenset[str] = categories.NOTE_CATEGORIES,
) -> Report:
    """Converts Infer's report.json into findings.

    Args:
        report_json: The text of report.json.
        analyzed: The source folders that hold code the user wrote, relative to the target root. A finding in another
            file, such as generated code, is omitted.
        source_root: The target root.
        honor_comments: Whether an issue that an `@infer-ignore` comment suppresses is dropped.
        scope: The scan scope. A finding in a file out of it is omitted.
        note_categories: The categories reported as notes.
    """
    report = Report()
    try:
        items = json.loads(report_json)
    except json.JSONDecodeError as error:
        raise base.UnreadableOutput("Its report.json is not JSON.") from error
    if not isinstance(items, list):
        raise base.UnreadableOutput("Its report.json is not a JSON array.")
    category_map = categories.CategoryMap()
    seen: set[tuple[str, str, int, str]] = set()
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        bug_type = str(item.get("bug_type") or "")
        if not bug_type:
            continue
        uri = _target_path(str(item.get("file") or ""))
        if uri is None or not any(uri.startswith(f"{folder}/") or not folder for folder in analyzed):
            report.generated += 1
            continue
        if scope is not None and scope.excludes(uri):
            report.out_of_scope += 1
            continue
        if item.get("suppressed") is True and honor_comments:
            report.suppressed += 1
            continue
        rule_id = f"{RULE_PREFIX}{bug_type}"
        line = _line(item, bug_type)
        text = _message(str(item.get("qualifier") or ""), str(item.get("bug_type_hum") or bug_type))
        if bug_type in _LEAKS:
            text = _LAST_ACCESS.sub("", text)
        key = (rule_id, uri, line or 0, text)
        if key in seen:
            continue
        seen.add(key)
        level = "note" if category_map.category_of(TOOL_ID, rule_id) in note_categories else "warning"
        report.findings.append(
            sarif.Finding(
                rule_id=rule_id,
                message=text,
                uri=uri,
                start_line=line,
                level=level,
                properties={"forepass/row": categories.infer_row(rule_id)},
            )
        )
    report.findings = line_keys.with_line_keys(report.findings, source_root)
    return report


# The leak type of Java, which Infer reports at a last access to the resource, once for each such access. The runner
# reports it at the line that allocates the resource, as SpotBugs and PMD do, and drops the last access from the
# message. So one resource gives one finding, and the merged view counts one issue.
_LEAKS = frozenset({"PULSE_RESOURCE_LEAK"})
_LAST_ACCESS = re.compile(r" after the last access at line \d+")


def _line(item: dict, bug_type: str) -> int | None:
    """Returns the line of an issue: the allocation of a leaked resource, from Infer's trace, or else Infer's line.

    The allocation can happen in a callee, such as a constructor in another file. Then the line is the last step in the
    issue's own file before it: the call that leads to the allocation.
    """
    if bug_type in _LEAKS:
        own: int | None = None
        for step in item.get("bug_trace") or []:
            if not isinstance(step, dict):
                continue
            if step.get("filename") == item.get("file") and _positive(step.get("line_number")):
                own = step["line_number"]
            if str(step.get("description") or "").startswith("allocated by"):
                if own is not None:
                    return own
                break
    line = item.get("line")
    return line if _positive(line) else None


def _positive(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _target_path(path: str) -> str | None:
    """Returns a path relative to the target root, from a path that Infer reports relative to the build's copy."""
    if not path or path.startswith("/"):
        relative = path[len(_SRC) + 1:] if path.startswith(f"{_SRC}/") else None
    else:
        relative = path
    if relative is None or ".." in relative.split("/"):
        return None
    return relative


def _message(qualifier: str, name: str) -> str:
    """Returns an issue's text, with each string literal masked, and the issue's name.

    RacerD's second line says why it reports a race, such as an access on a background thread, so the text keeps it.
    """
    text = " ".join(qualifier.split()).rstrip(".")
    text = masking.mask_secrets(_STRING_LITERAL.sub('"[string]"', text))
    return f"{text}. Infer issue {name}." if text else f"Infer issue {name}."


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


class InferRunner:
    """Runs Infer over the javac calls of the Java build, from a self-built image."""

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
        """Runs Infer on the built modules of the target and returns the result."""
        try:
            on = self._config.infer()
            skip = self._config.infer_skip()
            locked = self._lock.get(TOOL_ID)
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"Infer did not run: {error}")
        if not on:
            return base.optional(_result(
                base.RunnerStatus.SKIPPED,
                "Infer did not run, because the setting infer = false skips it.",
            ), declined=True)
        unknown = [name for name in skip if name not in categories.INFER_ROWS]
        if unknown:
            return _result(
                base.RunnerStatus.FAILED,
                f"Infer did not run: the setting infer_skip names {', '.join(unknown)}, which is not an issue type of"
                f" Infer {INFER_VERSION}.",
            )
        if self._build is None:
            return _result(base.RunnerStatus.SKIPPED, "Infer captures javac calls, and no Java build ran.")
        build = self._build.result(context)
        modules = build.built_modules
        if build.path == "none" or build.workdir is None or not modules:
            reason = "no Java build ran" if build.path == "none" else "the Java build compiled no module"
            skipped = _result(base.RunnerStatus.SKIPPED, f"Infer captures javac calls, and {reason}.")
            # A target with no Java code has nothing for the tool, so its earlier findings are fixed.
            return base.from_build(skipped, build)

        analyzed = tuple(dict.fromkeys(folder for module in modules for folder in errorprone.analyzed_folders(module)))
        jobs: list[Job] = []
        for module in modules:
            calls = module.javac or ()
            if calls:
                jobs += [_job(module, javac_calls.recorded(call), True) for call in calls]
                continue
            files = sorted(
                build.container_path(path)
                for folder in errorprone.analyzed_folders(module)
                for path in (build.workdir / "src" / folder).rglob("*.java")
                if path.is_file() and not path.is_symlink()
            )
            if files:
                jobs.append(_job(module, javac_calls.fallback(module, build, files), False))
        jobs = [job for job in jobs if job.sources]
        if not jobs:
            skipped = _result(base.RunnerStatus.SKIPPED, "Infer found no Java source in the built modules.")
            return base.no_input(skipped, build.unbuilt_paths)

        target = target_config(build.workdir)
        scratch = context.layout.ensure_inside(context.layout.run_dir / "scratch" / TOOL_ID)
        scratch.mkdir(parents=True, exist_ok=True)
        # A new folder for each run, because a runtime that shares host folders through a cache can keep the view of
        # a removed folder.
        jobs_dir = Path(tempfile.mkdtemp(prefix="jobs-", dir=scratch))
        try:
            (jobs_dir / "inferconfig.json").write_text(json.dumps(forepass_config(target, skip)), encoding="utf-8")
            for index, job in enumerate(jobs):
                folder = jobs_dir / str(index)
                (folder / "classes").mkdir(parents=True)
                (folder / "generated").mkdir()
                (folder / "javac.args").write_text(argument_file(job_arguments(job, index)), encoding="utf-8")
                # The driver captures a job of release 22 to 25 with the javac of JDK 25 (#476).
                (folder / "jdk").write_text(f"{javac_calls.jdk_of(job.options)}\n", encoding="utf-8")
            argv = container.build_run_command(
                runtime=self._config.container_runtime(),
                image=locked.source or locked.digest,
                command=[_JOBS, *(f"{_JOBS}/{index}" for index in range(len(jobs)))],
                mounts=[
                    container.Mount(source=build.workdir, target=_WORK, read_only=True),
                    container.Mount(source=jobs_dir, target=_JOBS, read_only=False),
                ],
                network=container.NETWORK_NONE,
                workdir=container.CONTAINER_TMP,
                env=container.TMP_HOME_ENV,
                hostname="localhost",
                platform=PLATFORM,
            )
            try:
                result = self._command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
            except process.CommandNotFoundError as error:
                return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
            except process.CommandTimeoutError as error:
                return _result(base.RunnerStatus.FAILED, str(error))
            if result.exit_code != 0:
                if any(marker in result.stderr.lower() for marker in _IMAGE_MISSING_MARKERS):
                    hint = "The Infer image is not built. Build it with containers/infer/build.sh."
                    return _result(base.RunnerStatus.SKIPPED, hint)
                if _NO_EMULATION_MARKER in result.stderr.lower():
                    hint = (
                        "Infer did not run, because this host cannot run the linux/amd64 image. Enable amd64"
                        " emulation in the container engine, or set infer = false."
                    )
                    return _result(base.RunnerStatus.SKIPPED, hint)
                detail = base.exit_detail(result.exit_code)
                return _result(base.RunnerStatus.FAILED, f"Infer did not run: {detail}")
            failed = sorted(
                {f"/{job.module.folder}" for index, job in enumerate(jobs)
                 if _read(jobs_dir / str(index) / "status").strip() != "0"}
            )
            analyze_status = _read(jobs_dir / "analyze.status").strip()
            report_json = _read(jobs_dir / "infer-out" / "report.json")
        finally:
            shutil.rmtree(jobs_dir, ignore_errors=True)
            with contextlib.suppress(OSError):
                scratch.rmdir()

        modules_read = {f"/{job.module.folder}" for job in jobs}
        if analyze_status != "0" or not report_json.strip():
            # Infer's log can quote the target's source, so no report repeats it (#513).
            state = f"its analysis exited with status {analyze_status}" if analyze_status else "it wrote no report"
            return _result(base.RunnerStatus.FAILED, f"Infer's analysis did not finish: {state}.")
        try:
            report = to_findings(report_json, analyzed, context.target_path.resolve(),
                                 base.honors_tool_comments(context), context.scope, self._config.note_categories())
        except base.UnreadableOutput as error:
            return base.unreadable(TOOL_ID, "Infer", error)
        report.failed_captures = failed
        # A module that did not compile, or that Infer could not capture, was not read, so its findings are not fixed.
        unread = build.unbuilt_paths | frozenset(
            path for job in jobs if f"/{job.module.folder}" in failed for path in job.module.paths
        )
        message = _summary(report, len(modules_read), target, skip, base.honors_tool_comments(context))
        status = base.RunnerStatus.FAILED if len(failed) == len(modules_read) else base.RunnerStatus.RAN
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=log, message=message, unchecked_paths=unread)


def _summary(report: Report, modules: int, target: TargetConfig, skip: tuple[str, ...], honored: bool) -> str:
    """Returns the literate summary of the run."""
    left_out = f", with {', '.join(skip)} off" if skip else ""
    message = (
        f"Infer {INFER_VERSION} analyzed {modules} built module(s){left_out}, and reported"
        f" {len(report.findings)} finding(s)."
    )
    if report.failed_captures:
        message += (
            f" Infer could not capture {len(report.failed_captures)} module(s), such as"
            f" {', '.join(report.failed_captures[:3])}, so their code was not read."
        )
    if target.checkers or target.issue_types or target.taint:
        added = [*target.checkers, *target.issue_types, *(name for name, _ in target.taint)]
        message += f" The target's .inferconfig turns on {', '.join(added)}, so Infer runs them too."
    if target.dropped:
        message += (
            f" The run does not use {len(target.dropped)} option(s) of the target's .inferconfig, such as"
            f" {', '.join(target.dropped[:3])}, because an option can turn a check off or leave a path out."
        )
    if report.generated:
        message += f" It left out {report.generated} finding(s) in generated code or outside the source folders."
    if report.out_of_scope:
        message += f" It left out {report.out_of_scope} finding(s) out of the scan scope."
    if report.suppressed:
        message += f" It dropped {report.suppressed} finding(s) that an @infer-ignore comment hides."
    if not honored:
        message += (
            " Infer still drops an issue that @SuppressLint or an annotation named after the issue type hides, because"
            " no option of Infer turns that off."
        )
    return message


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=sarif.build_log(TOOL_ID, []), message=message)
