# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 8f17d098-db8f-4ecf-9c43-c6fe71ca16cd
# Created: 2026

# COMPONENT: ForePassCodeTrack
# PURPOSE: Runs the code-track runners, normalizes the findings, and writes the reports.
# RELATES: [[ForePassTracks]] [[ForePassRunner]] [[ForePassNormalizerCore]] [[ForePassRunWriter]]
# FLOW: cli code -> run_code_track -> runners -> normalize -> run_writer -> exit code
# SECURITY: Writes only inside the output folder. The runners scan in hardened containers.

"""The code track.

The code track runs the code-track runners against a folder, normalizes their
findings (deduplicate, suppress, and label against a baseline), writes the
reports, and returns an exit code. The first runner is the secrets runner,
TruffleHog. By default the baseline is the previous run under the output folder,
so a second run shows only what is new. The track fails on a new high finding by
default, unless the caller forces success.

A run can cover a slice of the target: some folders and files, from the option
`--path` or the setting `paths` (#469). Each slice keeps its own runs, in
`code/<slice>/` under the output folder, and a run compares only with the last
run of the same slice. A run of the whole target keeps the output folder itself.
"""

import dataclasses
import datetime as dt
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from forepass.core import (
    baseline_location, configuration, container, file_kinds, http_fetch, output_layout, process, resources,
    risk_register, tool_lock,
)
from forepass.core.configuration import Configuration, stricter_inline_mode
from forepass.core.errors import ForePassError
from forepass.normalizer import categories as category_map
from forepass.normalizer import comparison
from forepass.normalizer import core as normalizer
from forepass.reports import coverage, run_comparison, run_record, run_writer
from forepass.runners import base, exclusions, sarif_input, scan_scope
from forepass.runners.code_security import templates
from forepass.tracks import baseline_store
from forepass.runners.code_security.actionlint import ActionlintRunner
from forepass.runners.code_security.archunit import ArchUnitRunner
from forepass.runners.code_security.bandit import BanditRunner
from forepass.runners.code_security.cloud_run import CloudRunRunner
from forepass.runners.code_security.dotnet import DotnetRunner
from forepass.runners.code_security.eslint import EslintRunner
from forepass.runners.code_security.freemarker_template import FreeMarkerTemplateRunner
from forepass.runners.code_security.velocity_parse import VelocityParseRunner
from forepass.runners.code_security.velocity_template import VelocityTemplateRunner
from forepass.runners.code_security.errorprone import ErrorProneRunner
from forepass.runners.code_security.infer import InferRunner
from forepass.runners.code_security.java_build import JavaBuildRunner, JavaBuildStage
from forepass.runners.code_security.jdeps import JdepsRunner
from forepass.runners.code_security.maven_build import MavenBuildRunner
from forepass.runners.code_security.hadolint import HadolintRunner
from forepass.runners.code_security.compose import ComposeRunner
from forepass.runners.code_security.dclint import DclintRunner
from forepass.runners.code_security.dependabot_coverage import DependabotCoverageRunner
from forepass.runners.code_security.djlint import DjlintRunner
from forepass.runners.code_security.freemarker_parse import FreeMarkerParseRunner
from forepass.runners.code_security.jinja import JinjaRunner
from forepass.runners.code_security.jacoco import JaCoCoRunner
from forepass.runners.code_security.osv_scanner import OsvScannerRunner
from forepass.runners.code_security.dependency_check import DependencyCheckRunner
from forepass.runners.code_security.java_properties import JavaPropertiesRunner
from forepass.runners.code_security.java_services import JavaServicesRunner
from forepass.runners.code_security.pmd import PmdRunner
from forepass.runners.code_security.spotbugs import SpotBugsRunner
from forepass.runners.code_security.keycloak_version import KeycloakVersionRunner
from forepass.runners.code_security.kics import KicsRunner
from forepass.runners.code_security.template_js import TemplateJsRunner
from forepass.runners.code_security.plpgsql_check import PlpgsqlCheckRunner
from forepass.runners.code_security.sqlfluff import SqlfluffRunner
from forepass.runners.code_security.opengrep import OpengrepRunner
from forepass.runners.code_security.ruff import RuffRunner
from forepass.runners.code_security.shellcheck import ShellCheckRunner
from forepass.runners.secrets.detect_secrets import DetectSecretsRunner
from forepass.runners.secrets.gitleaks import GitleaksRunner
from forepass.runners.secrets.trufflehog import TruffleHogRunner
from forepass.runners.suppression_comments import SuppressionCommentRunner

_HIGH_LEVEL = "error"
# The levels at which a new finding fails the run, for each value of --finding-level (#516).
FINDING_LEVELS = run_record.FINDING_LEVELS
DEFAULT_FINDING_LEVEL = "high"


@dataclass(frozen=True)
class CodeRunOutcome:
    """The result of a code-track run.

    Attributes:
        layout: The output layout, which names the run directory.
        results: The result of each runner.
        report: The normalized findings, fixed fingerprints, and suppressions.
        exit_code: The process exit code the command should return.
    """

    layout: output_layout.OutputLayout
    results: list[base.RunnerResult]
    report: normalizer.NormalizationReport
    exit_code: int


def run_code_track(
    *,
    target: str,
    output_root: str | None = None,
    baseline: str | None = None,
    force_success: bool = False,
    finding_level: str = DEFAULT_FINDING_LEVEL,
    inline_suppressions: str | None = None,
    command_runner: process.CommandRunner | None = None,
    lock: tool_lock.ToolLock | None = None,
    config: Configuration | None = None,
    global_config: str | None = None,
    clock: Callable[[], dt.datetime] | None = None,
    progress: Callable[[str], None] | None = None,
    paths: Sequence[str] = (),
    baseline_fetcher: http_fetch.Fetch | None = None,
) -> CodeRunOutcome:
    """Runs the code track against a folder.

    Args:
        target: The folder to examine.
        output_root: The output folder, or None for the default in the target.
        baseline: A baseline location: a run identifier, a run folder, a findings file, git:<ref>:<path>, or
            an HTTPS address. None uses the setting baseline_store, else the latest earlier run of the output folder.
        force_success: When true, the run always returns exit code zero.
        finding_level: The lowest level of a new finding that fails the run: "high", "medium", or "low".
        inline_suppressions: The inline suppression mode that the run option
            asks for, or None. It can make the configured mode stricter only.
        command_runner: The subprocess boundary, injected for tests.
        lock: The pinned tools, or None to load tools.lock.
        config: The configuration, or None to read the target's files.
        global_config: The global configuration file, or None for the file
            `config/global.toml` beside tools.lock, when it exists.
        clock: A clock for the run identifier, injected for tests.
        paths: The folders and files of the slice, which replace the setting paths when given.
        baseline_fetcher: Reads an HTTPS baseline, injected for tests, or None for ForePass's own fetcher.

    Returns:
        The outcome, with the layout, the results, the report, and the exit code.

    Raises:
        ForePassError: If the target is not a folder, tools.lock is missing, or a
            configuration file is missing, malformed, or breaks a layer rule.
    """
    target_path = Path(target).resolve()
    if not target_path.is_dir():
        raise ForePassError(f"The code track needs a folder. '{target}' is not a directory.")
    # A run as root stops before it starts any command or writes anything (#510).
    container.checked_user()

    resolved_lock = lock or tool_lock.load(_find_tools_lock())
    # Each container's image must be on the machine, and the run record names the image ID that ran (#512).
    guard = container.ImageGuard(command_runner or process.SubprocessRunner())
    runner = guard
    if config is not None:
        resolved_config, config_files = config, ()
        scope = scan_scope.resolve(target_path, config=resolved_config, lock=resolved_lock, command_runner=runner)
    else:
        resolved_config, config_files, scope = _load_config_and_scope(
            target_path, _global_config_path(global_config), resolved_lock, runner
        )

    # The setting is read before any runner, so a bad value stops the run before it writes anything.
    unconfigured_exit = resolved_config.unconfigured_checks() == "exit-4"
    slice_paths = _slice_paths(target_path, paths, resolved_config, scope)
    # The run folder is made only after the configuration loads, so a bad file leaves no empty run.
    root = _output_root(target_path, output_root, resolved_config)
    track_root = root / SLICE_FOLDER / slice_key(slice_paths) if slice_paths else root
    # A chosen baseline that ForePass cannot read stops the run before it writes anything (#506, #527).
    explicit = chosen_baseline(
        baseline, resolved_config, (track_root, root),
        baseline_store.Context(target_path, resolved_config, resolved_lock, runner, baseline_fetcher),
    )
    now = (clock or _utc_now)()
    layout = output_layout.new_run(track_root, now)

    registry = base.RunnerRegistry()
    registry.register(TruffleHogRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(GitleaksRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(DetectSecretsRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(
        OpengrepRunner(
            lock=resolved_lock,
            config=resolved_config,
            command_runner=runner,
            rules_dir=_default_rules_dir(),
        )
    )
    registry.register(BanditRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(RuffRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(ShellCheckRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(ActionlintRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(HadolintRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(ComposeRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(DclintRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(KicsRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(JinjaRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(TemplateJsRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(DjlintRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(JavaPropertiesRunner(config=resolved_config))
    registry.register(CloudRunRunner())
    registry.register(KeycloakVersionRunner())
    registry.register(DependabotCoverageRunner(config=resolved_config))
    registry.register(MavenBuildRunner(config=resolved_config))
    # The Java build runs once, when its first consumer or its own summary row asks for it.
    java_build = JavaBuildStage(lock=resolved_lock, config=resolved_config, command_runner=runner)
    registry.register(JavaBuildRunner(java_build))
    registry.register(JavaServicesRunner(build=java_build))
    registry.register(
        PmdRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=java_build)
    )
    registry.register(
        SpotBugsRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=java_build)
    )
    registry.register(
        ErrorProneRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=java_build)
    )
    registry.register(InferRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=java_build))
    registry.register(JaCoCoRunner(config=resolved_config, build=java_build))
    # Category 7: ArchUnit and jdeps each read the class uses, and ForePass checks them against [architecture].
    registry.register(
        ArchUnitRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=java_build)
    )
    registry.register(
        JdepsRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=java_build)
    )
    registry.register(
        OsvScannerRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=java_build)
    )
    registry.register(
        DependencyCheckRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=java_build)
    )
    registry.register(FreeMarkerTemplateRunner(config=resolved_config))
    registry.register(FreeMarkerParseRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(VelocityTemplateRunner(config=resolved_config))
    registry.register(VelocityParseRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(SqlfluffRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(PlpgsqlCheckRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(DotnetRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(EslintRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))
    registry.register(SuppressionCommentRunner(config=resolved_config, build=java_build))

    mode = stricter_inline_mode(resolved_config.inline_suppressions(), inline_suppressions)
    scope = dataclasses.replace(_without_output(scope, target_path, root), slice_paths=slice_paths)
    in_slice = scan_scope.ScanScope(slice_paths=slice_paths)
    # The language and the kind of each file in the scope, from the file system alone, with the target's
    # corrections (#305).
    detection = file_kinds.detect(target_path, scan_scope.scoped_files(target_path, scope),
                                  resolved_config.file_kinds(), matcher=templates.glob_pattern)
    context = base.RunnerContext(target_path=target_path, layout=layout, inline_suppressions=mode, scope=scope)
    emit = progress if progress is not None else _no_progress
    results: list[base.RunnerResult] = []
    out_of_scope = outside_slice = 0
    try:
        for name in registry.names():
            emit(name)
            # A tool can still report a path in the scope's exclusions, such as an
            # ignored file, so the track drops each such finding for every runner.
            # It counts the findings outside a slice apart from them.
            result = run_runner(registry.get(name), context, guard)
            filtered, dropped = scope.without_slice().filter_sarif(result.sarif)
            filtered, outside = in_slice.filter_sarif(filtered)
            out_of_scope += dropped
            outside_slice += outside
            results.append(dataclasses.replace(result, sarif=filtered))
    finally:
        # The copy of the build holds the target's source, so it never outlives the track.
        java_build.cleanup()

    suppressions = normalizer.suppressions_from_config(resolved_config.suppressions())
    # A finding of an earlier run in a path now out of the scope is not fixed,
    # so the comparison leaves it out.
    run_slice = {"paths": list(slice_paths)} if slice_paths else None
    chosen = _resolve_baseline(
        track_root, layout.run_id, explicit, RunMatch(run_record.target_identity(target_path), "code", run_slice)
    )
    baseline_entries = {
        fingerprint: entry
        for fingerprint, entry in chosen.entries.items()
        if not scope.excludes(scan_scope.uri_of(entry[1]))
    }
    categories = category_map.opengrep_category_map(_default_rules_dir())
    report = normalizer.normalize(
        results,
        baseline=baseline_entries,
        suppressions=suppressions,
        categories=categories,
        honor_forepass_comments=mode in ("always", "forepass"),
        risks=risk_register.load_for_target(target_path),
        run_date=now.date(),
        tool_versions={tool_id: tool.version for tool_id, tool in resolved_lock.tools.items()},
    )

    inputs = run_record.RunInputs(
        started_at=now,
        target_path=target_path,
        lock=resolved_lock,
        inline_suppressions=mode,
        finding_level=finding_level,
        config_files=config_files,
        unread_settings=resolved_config.unread_settings(),
        note_categories=tuple(sorted(resolved_config.note_categories(), key=int)),
        scope=scope,
        out_of_scope=out_of_scope,
        outside_slice=outside_slice,
        unmasked=scope.unmasked(target_path),
        run_slice=run_slice,
        baseline=chosen.record,
        images=guard.record(),
        files=detection,
        opengrep_claims=coverage.opengrep_claims(_default_rules_dir()),
        templates={
            template.path: template.engine
            for template in templates.template_files(target_path, scope, resolved_config.template_files())
        },
        suppressed=run_comparison.suppressed_records(report, suppressions),
        suppression_entries=run_comparison.entry_records(
            resolved_config.suppressions(), resolved_config.suppression_sources
        ),
    )
    run_writer.write_run(layout, report, results, inputs=inputs, previous=chosen.view)
    return CodeRunOutcome(
        layout=layout,
        results=results,
        report=report,
        exit_code=_exit_code(report, results, force_success=force_success, unconfigured_exit=unconfigured_exit,
                             finding_level=finding_level),
    )


# The exit status of a run whose findings need no look, but one of whose required checks did not complete, as the user
# chose on 29 December 2026 (#503). It matches `forepass tools check`.
EXIT_INCOMPLETE = 3
# The exit status of a run whose checks all completed, but one of which waits for a setting that the user has not
# written, such as a network grant. The user chose it, and a setting that turns it off, on 29 December 2026.
EXIT_UNCONFIGURED = 4


def _exit_code(
    report: normalizer.NormalizationReport,
    results: Sequence[base.RunnerResult],
    *,
    force_success: bool,
    optional_counts: bool = False,
    unconfigured_exit: bool = True,
    finding_level: str = DEFAULT_FINDING_LEVEL,
) -> int:
    """Returns 1 for a new finding at the fail level or above, or such a finding whose acceptance ended, else 3 when a
    required check did not complete, else 4 when a check waits for a setting, else 0.

    The fail level is high by default, and --finding-level lowers it (#516).

    A forced success returns 0 in each case. With optional_counts, a check that the user's settings leave off counts
    as not complete, as in `forepass mutate` and `forepass fuzz`, whose command names the one check that the user
    wants. Without unconfigured_exit, from the setting unconfigured_checks = "exit-0", a check that waits for a
    setting gives 0.
    """
    if force_success:
        return 0
    # An expired acceptance of a high finding fails each run, as the user chose on 29 December 2026. An acceptance
    # that the user removed fails the run where it ended, since a later run has no record of it (#508).
    reopened = set(report.expired_findings) | set(report.acceptance_ended)
    for finding in report.findings:
        if finding.accepted or finding.result.get("level") not in FINDING_LEVELS[finding_level]:
            continue
        if finding.state is normalizer.FindingState.NEW or finding.fingerprint in reopened:
            return 1
    if any(base.incomplete(result) or (optional_counts and result.optional) for result in results):
        return EXIT_INCOMPLETE
    if unconfigured_exit and any(base.awaits_setting(result) for result in results):
        return EXIT_UNCONFIGURED
    return 0


@dataclass(frozen=True)
class RunMatch:
    """What an earlier run must share with the current run to be its automatic baseline (#504).

    Attributes:
        target: The current target, from run_record.target_identity.
        track: The command, "code", "mutate", or "fuzz".
        run_slice: The slice, as run.json records it, or None for the whole target.
    """

    target: Mapping
    track: str
    run_slice: Mapping[str, Sequence[str]] | None


@dataclass(frozen=True)
class Baseline:
    """The baseline that a run compares with.

    Attributes:
        entries: The earlier findings, by fingerprint.
        record: What run.json records of the choice, or None when the run had no baseline.
        view: The baseline as `forepass diff` reads it, so the scan's diff.md agrees with it (#505).
    """

    entries: dict[str, comparison.Entry]
    record: dict[str, str] | None
    view: run_comparison.RunView | None = None


def _resolve_baseline(
    output_root: Path, current_run_id: str, explicit: baseline_store.ReadBaseline | None, match: RunMatch
) -> Baseline:
    """Resolves the earlier findings, by fingerprint, from a chosen baseline or the last run of the same target.

    An automatic baseline is the latest finished run of the same target, command, and slice.
    """
    if explicit is not None:
        log, view, record = explicit.log, explicit.view, explicit.record
    else:
        previous = _latest_previous_run(output_root, current_run_id, match)
        sarif_path = previous / FINDINGS_FILE if previous is not None else None
        if sarif_path is None or not sarif_path.is_file():
            return Baseline({}, None)
        try:
            log = sarif_input.read_log_file(sarif_path, f"The baseline '{sarif_path}'")
            view = run_comparison.view_of_folder(sarif_path, log)
        except base.UnreadableOutput as error:
            raise _baseline_error(error) from error
        record = {"how": "automatic", "run_id": previous.name}
    # The earlier run carried forward the findings that it did not look for. They join its baseline, so a finding
    # that a skipped runner omitted is not new when the runner runs again.
    entries: dict[str, comparison.Entry] = {}
    for tool_name, result in [*comparison.entries_from_sarif(log), *view.carried]:
        fingerprint = comparison.fingerprint_of(result)
        if fingerprint is not None:
            entries.setdefault(fingerprint, (tool_name, result))
    return Baseline(entries, record, view)


def _baseline_error(error: base.UnreadableOutput) -> ForePassError:
    """Returns the error that stops a run whose baseline is a file that ForePass cannot use (#525)."""
    return ForePassError(
        f"{error} So ForePass cannot compare with it. Name another run with --baseline, or move that run folder out"
        " of the output folder."
    )


def run_runner(runner: base.Runner, context: base.RunnerContext, guard: container.ImageGuard) -> base.RunnerResult:
    """Runs one runner, and turns an image that is not on the machine into its skip, which leaves the run incomplete.

    The guard records each image that the runner starts under the runner's tool (#512). Each runner's SARIF log
    passes one gate before the normalizer reads it, so a log of the wrong shape fails that check, not the run (#523).
    An error that a runner raises fails its check too, with the error's type and no text, since the text can quote
    the target or the tool's output. A ForePassError still stops the run, since a runner raises it on purpose.
    """
    guard.stage = runner.tool_id
    try:
        result = runner.run(context)
    except container.ImageMissingError as error:
        return base.RunnerResult(tool_id=runner.tool_id, status=base.RunnerStatus.SKIPPED, sarif=None,
                                 message=str(error))
    except ForePassError:
        raise
    except Exception as error:  # noqa: BLE001 - each runner fails alone, as #523 asks.
        return base.RunnerResult(
            tool_id=runner.tool_id, status=base.RunnerStatus.FAILED, sarif=None,
            message=f"ForePass stopped this check on an error of its own, {type(error).__name__}. So its check did not"
            " complete. Please report it.",
        )
    if result.sarif is None:
        return result
    try:
        sarif_input.check_log(result.sarif, f"The SARIF log of {runner.tool_id}")
    except base.UnreadableOutput as error:
        return dataclasses.replace(
            result, status=base.RunnerStatus.FAILED, sarif=None,
            message=f"ForePass could not use the results of {runner.tool_id}: {error} So its check did not complete.",
        )
    return result


def chosen_baseline(
    option: str | None, config: Configuration, run_folders: Sequence[Path], context: baseline_store.Context
) -> baseline_store.ReadBaseline | None:
    """Reads the baseline that --baseline names, else the one that the setting baseline_store names, or None (#527).

    Either one is read whole before the run writes anything (#506). With neither, the run compares with the latest
    earlier run of the output folder.
    """
    if option is not None:
        return explicit_baseline(option, run_folders, context)
    store = config.baseline_store()
    if store is None:
        return None
    return explicit_baseline(store, run_folders, context, how="store")


def explicit_baseline(
    value: str | baseline_location.Location,
    run_folders: Sequence[Path],
    context: baseline_store.Context,
    *,
    how: str = "explicit",
) -> baseline_store.ReadBaseline:
    """Reads the baseline that a location names, whole (#506, #527).

    A local value is a run identifier, such as run-20261229T100000Z, of a run in one of the folders. Otherwise it is
    a run folder or a findings file.
    A value may also name a Git ref, an HTTPS address, or a bucket, which baseline_store reads.
    An explicit baseline may be of any target, so a user can compare two checkouts.

    Args:
        value: The value of `--baseline`, or the location of the setting baseline_store.
        run_folders: The folders that hold the runs of the command, most specific first.
        context: What a read of a Git ref or an HTTPS address needs.
        how: "explicit" for --baseline, or "store" for the setting baseline_store.

    Raises:
        ForePassError: If the value names no findings file, or one that is not a whole SARIF log.
    """
    location = value if isinstance(value, baseline_location.Location) else baseline_location.parse(value)
    if location.kind != baseline_location.LOCAL:
        return baseline_store.read(location, how, context)
    value = location.value
    named = None
    if _run_order(value) is not None:
        runs = [folder / value for folder in run_folders]
        named = next((run for run in runs if run.is_dir() and not run.is_symlink()), None)
    candidate = named if named is not None else Path(value).resolve()
    sarif_path = candidate / FINDINGS_FILE if candidate.is_dir() else candidate
    if not sarif_path.is_file():
        raise ForePassError(
            f"The baseline '{value}' names no run of the output folder, no run folder, and no {FINDINGS_FILE} file."
            " Name a run identifier, such as run-20261229T100000Z, a run folder, or a findings file."
        )
    try:
        log = sarif_input.read_log_file(sarif_path, f"The baseline '{value}'")
        view = run_comparison.view_of_folder(sarif_path, log)
    except base.UnreadableOutput as error:
        raise _baseline_error(error) from error
    return baseline_store.ReadBaseline(log, view, {"how": how, "path": str(sarif_path)})


# The findings file of a run folder.
FINDINGS_FILE = "findings.sarif"

# A run folder's name: the start time to the second, and a suffix from 2 up for a second run in the same second.
_RUN_NAME = re.compile(r"run-(?P<time>\d{8}T\d{6}Z)(?:-(?P<suffix>[2-9]|[1-9]\d{1,8}))?")


def _run_order(name: str) -> tuple[str, int] | None:
    """Returns the order of a run folder's name: its time, then its suffix as a number, or None for another name."""
    parsed = _RUN_NAME.fullmatch(name)
    if parsed is None:
        return None
    return parsed.group("time"), int(parsed.group("suffix") or 1)


def _latest_previous_run(output_root: Path, current_run_id: str, match: RunMatch) -> Path | None:
    """Returns the latest finished run before the current one of the same target, command, and slice, or None.

    The suffix sorts as a number, so run 10 of a second comes after run 9 (#504). A folder whose run did not finish
    has no run.json, so it is never chosen.
    """
    current = _run_order(current_run_id)
    if current is None or not output_root.is_dir():
        return None
    earlier = []
    for path in output_root.iterdir():
        order = _run_order(path.name)
        if order is not None and order < current and path.is_dir() and not path.is_symlink():
            earlier.append((order, path))
    for _order, path in sorted(earlier, reverse=True):
        if _same_run_kind(path / "run.json", match):
            return path
    return None


def _same_run_kind(record_path: Path, match: RunMatch) -> bool:
    """Returns whether a run's record shows a finished run of the same target, command, and slice."""
    try:
        record = sarif_input.read_json(record_path, "A run record")
    except base.UnreadableOutput:
        return False
    if not isinstance(record, dict):
        return False
    # A record before the marker was written last too, with its output hashes, so a whole record is a finished run.
    if record.get("finished", "outputs" in record) is not True:
        return False
    wanted_slice = {key: list(values) for key, values in match.run_slice.items()} if match.run_slice else None
    return (
        record.get("track", "code") == match.track
        and record.get("slice") == wanted_slice
        and run_record.same_target(record.get("target"), match.target)
    )


def _load_config_and_scope(
    target_path: Path, global_path: Path | None, lock: tool_lock.ToolLock, runner: process.CommandRunner
) -> tuple[Configuration, tuple[configuration.ConfigFile, ...], scan_scope.ScanScope]:
    """Loads the configuration and resolves the scan scope from it.

    The global and per-target files decide the scope, so they load first. A
    per-folder file in a folder out of that scope, such as a folder that git
    ignores, is then not read, so a vendored project's file cannot stop a run.
    The per-folder exclusions join the scope last.
    """
    skip_dirs = exclusions.DEFAULT_EXCLUDE_DIRS
    base_files = configuration.load(
        target_path, global_path=global_path, skip_dirs=skip_dirs, skip_folder=lambda _: True
    )
    scope = scan_scope.resolve(target_path, config=base_files.config, lock=lock, command_runner=runner)
    loaded = configuration.load(target_path, global_path=global_path, skip_dirs=skip_dirs, skip_folder=scope.excludes)
    scope = dataclasses.replace(scope, exclude_paths=loaded.config.exclude_paths())
    return loaded.config, loaded.files, scope


def _output_root(target_path: Path, option: str | None, config: Configuration) -> Path:
    """Returns the output folder: the run option, then the setting `output_folder`, then the default."""
    if option:
        return Path(option).resolve()
    configured = config.output_folder()
    if configured is not None:
        return (target_path / configured).resolve()
    return output_layout.default_output_root(target_path)


# The folder under the output folder that holds the runs of each slice of the code track.
SLICE_FOLDER = "code"


def slice_key(slice_paths: Sequence[str]) -> str:
    """Returns the folder name of a slice's runs: "slice-" with a short hash of its paths."""
    text = json.dumps({"paths": sorted(slice_paths)}, sort_keys=True)
    return "slice-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _slice_paths(
    target_path: Path, option: Sequence[str], config: Configuration, scope: scan_scope.ScanScope
) -> tuple[str, ...]:
    """Returns the slice of the run: the option `--path` when given, else the setting `paths`.

    The path "." covers the whole target, so `--path .` gives a run of the whole target.

    Raises:
        ForePassError: If a path is not in the target, or the scope leaves it out.
    """
    # The path "." is the whole target, so it gives a whole run when the setting names a slice.
    if any(item.strip().rstrip("/") in (".", "") for item in option):
        return ()
    chosen = Configuration(raw={"paths": list(option)}).paths() if option else config.paths()
    root = target_path.resolve()
    for item in chosen:
        path = target_path / item
        if not path.exists() or path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ForePassError(f"The slice path '{item}' is not a folder or a file in the target.")
        if item.split("/")[0] in exclusions.DEFAULT_EXCLUDE_DIRS or scope.excludes(item):
            raise ForePassError(
                f"The slice path '{item}' is out of the scan scope, so the run would check nothing there. The"
                " setting exclude_paths, a .forepassignore file, or git's ignore files leave it out."
            )
    return chosen


def _without_output(scope: scan_scope.ScanScope, target_path: Path, root: Path) -> scan_scope.ScanScope:
    """Returns the scope with the output folder left out, when it is inside the target.

    A run must never scan the reports of an earlier run. The default output
    folder is a default exclusion, and any other folder inside the target joins
    the scope's exclusions.
    """
    if not root.is_relative_to(target_path) or root == target_path:
        return scope
    relative = root.relative_to(target_path).as_posix()
    if relative.split("/")[0] in exclusions.DEFAULT_EXCLUDE_DIRS or scope.excludes(relative):
        return scope
    return dataclasses.replace(scope, exclude_paths=(*scope.exclude_paths, relative))


def _global_config_path(option: str | None) -> Path | None:
    """Returns the global configuration file of a run, or None when there is none.

    The run option names the file, and it then must exist. Without the option,
    the file is `config/global.toml` beside tools.lock, when it exists. The file
    that ForePass ships there holds only comments, so it changes nothing.
    """
    if option is not None:
        return Path(option).expanduser().resolve()
    try:
        shipped = _find_tools_lock().parent / "config" / "global.toml"
    except ForePassError:
        return None
    return shipped if shipped.is_file() else None


def _no_progress(_name: str) -> None:
    """Ignores progress, used when the caller wants no progress output."""
    return None


def _default_rules_dir() -> Path:
    """Returns the bundled Opengrep rules directory, beside tools.lock."""
    return resources.root() / "rules" / "opengrep"


def _utc_now() -> dt.datetime:
    """Returns the current time in Coordinated Universal Time."""
    return dt.datetime.now(dt.timezone.utc)


def _find_tools_lock() -> Path:
    """Returns ForePass's own tools.lock, from its installation or its checkout, never from the working folder (#515).

    Raises:
        ForePassError: If neither holds tools.lock.
    """
    return resources.tools_lock()
