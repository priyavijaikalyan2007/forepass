# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: aff3e923-cde3-4989-8512-6958f6244784
# Created: 2026

# COMPONENT: ForePassJavaTestTracks
# PURPOSE: Runs a track that builds a Java target with its tests, then runs one tool on a slice of it: the shared
#   part of `forepass mutate` and `forepass fuzz`.
# RELATES: [[ForePassMutateTrack]] [[ForePassFuzzTrack]] [[ForePassCodeTrack]] [[ForePassJavaBuildStage]]
# FLOW: track command -> run_java_test_track -> build with tests -> the tool's runner -> normalize -> run_writer
# SECURITY: Writes only inside the output folder. The build and the tool run in hardened containers with no network,
#           except for the build's own resolve step under the target's network grant.

"""The shared part of the tracks that run a slow test tool on a Java target.

Mutation testing and fuzz testing each run a target's code many times, so each
has its own command, by the rule of 22 December 2026. Each run covers a slice
of the target: some modules, some classes, or both. Each slice keeps its own
runs, in `<track>/<slice>/` under the output folder, and a run compares only
with the last run of the same track and slice.
"""

import dataclasses
import datetime as dt
from collections.abc import Callable
from pathlib import Path

from forepass.core import container, output_layout, process, risk_register, tool_lock
from forepass.core.configuration import Configuration, stricter_inline_mode
from forepass.core.errors import ForePassError
from forepass.normalizer import categories as category_map
from forepass.normalizer import core as normalizer
from forepass.reports import run_comparison, run_record, run_writer
from forepass.runners import base, scan_scope
from forepass.runners.code_security.java_build import JavaBuildRunner, JavaBuildStage
from forepass.runners.code_security.pit import Slice
from forepass.tracks import baseline_store, code

# Builds the tool's runner from the lock, the configuration, the command runner, the build stage, the slice, and
# the track's folder in the output folder.
RunnerFactory = Callable[
    [tool_lock.ToolLock, Configuration, process.CommandRunner, JavaBuildStage, Slice, Path], base.Runner
]


def run_java_test_track(
    *,
    track: str,
    target: str,
    make_runner: RunnerFactory,
    resolve_slice: Callable[[Configuration], Slice],
    output_root: str | None = None,
    baseline: str | None = None,
    force_success: bool = False,
    finding_level: str = "high",
    inline_suppressions: str | None = None,
    command_runner: process.CommandRunner | None = None,
    lock: tool_lock.ToolLock | None = None,
    config: Configuration | None = None,
    global_config: str | None = None,
    clock: Callable[[], dt.datetime] | None = None,
    progress: Callable[[str], None] | None = None,
) -> code.CodeRunOutcome:
    """Builds a Java target with its tests, and runs one tool on a slice of it.

    Args:
        track: The track's name, such as "mutate", which names its folder in the output folder.
        target: The folder to examine.
        make_runner: Builds the tool's runner.
        resolve_slice: Returns the slice of the run from the configuration.
        output_root: The output folder, or None for the default in the target.
        baseline: A baseline run directory or findings file, or None for the last run of the same slice.
        force_success: When true, the run always returns exit code zero.
        finding_level: The lowest level of a new finding that fails the run: "high", "medium", or "low".
        inline_suppressions: The inline suppression mode that the run option asks for, or None.
        command_runner: The subprocess boundary, injected for tests.
        lock: The pinned tools, or None to load tools.lock.
        config: The configuration, or None to read the target's files.
        global_config: The global configuration file, or None for the default.
        clock: A clock for the run identifier, injected for tests.
        progress: A callback with each runner's name, as it starts.

    Returns:
        The outcome, with the layout, the results, the report, and the exit code.

    Raises:
        ForePassError: If the target is not a folder, or a setting or an option is not valid.
    """
    target_path = Path(target).resolve()
    if not target_path.is_dir():
        raise ForePassError(f"The {track} track needs a folder. '{target}' is not a directory.")
    # A run as root stops before it starts any command or writes anything (#510).
    container.checked_user()

    resolved_lock = lock or tool_lock.load(code._find_tools_lock())
    guard = container.ImageGuard(command_runner or process.SubprocessRunner())
    runner = guard
    if config is not None:
        resolved_config, config_files = config, ()
        scope = scan_scope.resolve(target_path, config=resolved_config, lock=resolved_lock, command_runner=runner)
    else:
        resolved_config, config_files, scope = code._load_config_and_scope(
            target_path, code._global_config_path(global_config), resolved_lock, runner
        )
    run_slice = resolve_slice(resolved_config)

    root = code._output_root(target_path, output_root, resolved_config)
    track_root = root / track
    if not track_root.resolve().is_relative_to(root.resolve()):
        raise ForePassError(f"The {track} folder of the output folder resolves outside it.")
    slice_root = track_root / run_slice.key
    explicit = code.chosen_baseline(
        baseline, resolved_config, (slice_root,),
        baseline_store.Context(target_path, resolved_config, resolved_lock, runner),
    )
    now = (clock or code._utc_now)()
    layout = output_layout.new_run(slice_root, now)

    build = JavaBuildStage(lock=resolved_lock, config=resolved_config, command_runner=runner, tests=True)
    registry = base.RunnerRegistry()
    registry.register(JavaBuildRunner(build))
    registry.register(make_runner(resolved_lock, resolved_config, runner, build, run_slice, track_root.resolve()))

    mode = stricter_inline_mode(resolved_config.inline_suppressions(), inline_suppressions)
    scope = code._without_output(scope, target_path, root)
    context = base.RunnerContext(target_path=target_path, layout=layout, inline_suppressions=mode, scope=scope)
    emit = progress if progress is not None else code._no_progress
    results: list[base.RunnerResult] = []
    out_of_scope = 0
    try:
        for name in registry.names():
            emit(name)
            result = code.run_runner(registry.get(name), context, guard)
            filtered, dropped = scope.filter_sarif(result.sarif)
            out_of_scope += dropped
            results.append(dataclasses.replace(result, sarif=filtered))
    finally:
        # The copy of the build holds the target's source, so it never outlives the track.
        build.cleanup()

    suppressions = normalizer.suppressions_from_config(resolved_config.suppressions())
    chosen = code._resolve_baseline(
        slice_root, layout.run_id, explicit,
        code.RunMatch(run_record.target_identity(target_path), track, run_slice.record()),
    )
    baseline_entries = {
        fingerprint: entry
        for fingerprint, entry in chosen.entries.items()
        if not scope.excludes(scan_scope.uri_of(entry[1]))
    }
    report = normalizer.normalize(
        results,
        baseline=baseline_entries,
        suppressions=suppressions,
        categories=category_map.opengrep_category_map(code._default_rules_dir()),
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
        track=track,
        run_slice=run_slice.record(),
        baseline=chosen.record,
        images=guard.record(),
        suppressed=run_comparison.suppressed_records(report, suppressions),
        suppression_entries=run_comparison.entry_records(
            resolved_config.suppressions(), resolved_config.suppression_sources
        ),
    )
    run_writer.write_run(layout, report, results, inputs=inputs, previous=chosen.view)
    return code.CodeRunOutcome(
        layout=layout,
        results=results,
        report=report,
        exit_code=code._exit_code(report, results, force_success=force_success, optional_counts=True,
                                  finding_level=finding_level),
    )
