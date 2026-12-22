# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: faad5939-55b3-4d2b-ab42-d77cf1fb52d3
# Created: 2026

# COMPONENT: ForePassMutateTrack
# PURPOSE: Runs the mutation run of `forepass mutate`: the Java build with tests, then PIT, then the reports.
# RELATES: [[ForePassCodeTrack]] [[ForePassPitRunner]] [[ForePassJavaBuildStage]] [[ForePassRunWriter]]
# FLOW: cli mutate -> run_mutate_track -> build with tests -> PIT per module -> normalize -> run_writer -> exit code
# SECURITY: Writes only inside the output folder. The build and PIT run in hardened containers with no network,
#           except for the build's own resolve step under the target's network grant.

"""The mutate track.

Mutation testing reruns a target's tests once for each small change of its
code, so it takes far longer than the code track. The user decided on 22
December 2026 that it runs in its own command, `forepass mutate`, where PIT
runs by default.

A run can cover a slice of the target: some modules, some classes, or both.
So a large target can be tested one slice at a time. Each slice keeps its own
runs, in `mutate/<slice>/` under the output folder, and a run compares only
with the last run of the same slice. A code run never takes a mutate run as its
baseline, and a mutate run never takes a code run.
"""

import dataclasses
import datetime as dt
from collections.abc import Callable, Sequence
from pathlib import Path

from forepass.core import output_layout, process, risk_register, tool_lock
from forepass.core.configuration import Configuration, stricter_inline_mode
from forepass.core.errors import ForePassError
from forepass.normalizer import categories as category_map
from forepass.normalizer import core as normalizer
from forepass.reports import run_record, run_writer
from forepass.runners import base, scan_scope
from forepass.runners.code_security.java_build import JavaBuildRunner, JavaBuildStage
from forepass.runners.code_security.pit import PitRunner, Slice
from forepass.tracks import code

TRACK = "mutate"


def run_mutate_track(
    *,
    target: str,
    output_root: str | None = None,
    baseline: str | None = None,
    force_success: bool = False,
    inline_suppressions: str | None = None,
    modules: Sequence[str] = (),
    classes: Sequence[str] = (),
    command_runner: process.CommandRunner | None = None,
    lock: tool_lock.ToolLock | None = None,
    config: Configuration | None = None,
    global_config: str | None = None,
    clock: Callable[[], dt.datetime] | None = None,
    progress: Callable[[str], None] | None = None,
) -> code.CodeRunOutcome:
    """Runs PIT against a folder, on the whole target or on a slice of it.

    Args:
        target: The folder to examine.
        output_root: The output folder, or None for the default in the target.
        baseline: A baseline run directory or findings file, or None for the last run of the same slice.
        force_success: When true, the run always returns exit code zero.
        inline_suppressions: The inline suppression mode that the run option asks for, or None.
        modules: The module folders of the slice, which replace the setting mutate_modules when given.
        classes: The class globs of the slice, which replace the setting mutate_classes when given.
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
        raise ForePassError(f"The mutate track needs a folder. '{target}' is not a directory.")

    resolved_lock = lock or tool_lock.load(code._find_tools_lock())
    runner = command_runner or process.SubprocessRunner()
    if config is not None:
        resolved_config, config_files = config, ()
        scope = scan_scope.resolve(target_path, config=resolved_config, lock=resolved_lock, command_runner=runner)
    else:
        resolved_config, config_files, scope = code._load_config_and_scope(
            target_path, code._global_config_path(global_config), resolved_lock, runner
        )
    run_slice = resolve_slice(resolved_config, modules, classes)

    root = code._output_root(target_path, output_root, resolved_config)
    slice_root = root / TRACK / run_slice.key
    now = (clock or code._utc_now)()
    layout = output_layout.new_run(slice_root, now)

    build = JavaBuildStage(lock=resolved_lock, config=resolved_config, command_runner=runner, tests=True)
    registry = base.RunnerRegistry()
    registry.register(JavaBuildRunner(build))
    registry.register(PitRunner(lock=resolved_lock, config=resolved_config, command_runner=runner, build=build,
                                run_slice=run_slice))

    mode = stricter_inline_mode(resolved_config.inline_suppressions(), inline_suppressions)
    scope = code._without_output(scope, target_path, root)
    context = base.RunnerContext(target_path=target_path, layout=layout, inline_suppressions=mode, scope=scope)
    emit = progress if progress is not None else code._no_progress
    results: list[base.RunnerResult] = []
    out_of_scope = 0
    try:
        for name in registry.names():
            emit(name)
            result = registry.get(name).run(context)
            filtered, dropped = scope.filter_sarif(result.sarif)
            out_of_scope += dropped
            results.append(dataclasses.replace(result, sarif=filtered))
    finally:
        # The copy of the build holds the target's source, so it never outlives the track.
        build.cleanup()

    suppressions = normalizer.suppressions_from_config(resolved_config.suppressions())
    baseline_entries = {
        fingerprint: entry
        for fingerprint, entry in code._resolve_baseline(slice_root, layout.run_id, baseline).items()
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
    )
    inputs = run_record.RunInputs(
        started_at=now,
        target_path=target_path,
        lock=resolved_lock,
        inline_suppressions=mode,
        config_files=config_files,
        unread_settings=resolved_config.unread_settings(),
        note_categories=tuple(sorted(resolved_config.note_categories(), key=int)),
        scope=scope,
        out_of_scope=out_of_scope,
        track=TRACK,
        run_slice=run_slice.record(),
    )
    run_writer.write_run(layout, report, results, inputs=inputs)
    return code.CodeRunOutcome(
        layout=layout,
        results=results,
        report=report,
        exit_code=code._exit_code(report, force_success=force_success),
    )


def resolve_slice(config: Configuration, modules: Sequence[str], classes: Sequence[str]) -> Slice:
    """Returns the slice of the run: the options when given, else the settings mutate_modules and mutate_classes.

    Raises:
        ForePassError: If an option or a setting is not a valid module folder or class glob.
    """
    option_config = Configuration(raw={"mutate_modules": list(modules), "mutate_classes": list(classes)})
    chosen_modules = option_config.mutate_modules() if modules else config.mutate_modules()
    chosen_classes = option_config.mutate_classes() if classes else config.mutate_classes()
    return Slice(modules=tuple(sorted(chosen_modules)), classes=tuple(sorted(chosen_classes)))
