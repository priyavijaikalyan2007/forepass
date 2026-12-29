# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: faad5939-55b3-4d2b-ab42-d77cf1fb52d3
# Created: 2026

# COMPONENT: ForePassMutateTrack
# PURPOSE: Runs the mutation run of `forepass mutate`: the Java build with tests, then PIT, then the reports.
# RELATES: [[ForePassJavaTestTracks]] [[ForePassPitRunner]] [[ForePassJavaBuildStage]] [[ForePassRunWriter]]
# FLOW: cli mutate -> run_mutate_track -> run_java_test_track -> build with tests -> PIT per module -> exit code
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

import datetime as dt
from collections.abc import Callable, Sequence
from pathlib import Path

from forepass.core import process, tool_lock
from forepass.core.configuration import Configuration
from forepass.runners.code_security.java_build import JavaBuildStage
from forepass.runners.code_security.pit import PitRunner, Slice
from forepass.tracks import code
from forepass.tracks.java_tests import run_java_test_track

TRACK = "mutate"


def run_mutate_track(
    *,
    target: str,
    output_root: str | None = None,
    baseline: str | None = None,
    force_success: bool = False,
    finding_level: str = "high",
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
        finding_level: The lowest level of a new finding that fails the run: "high", "medium", or "low".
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

    def make_runner(lock: tool_lock.ToolLock, config: Configuration, runner: process.CommandRunner,
                    build: JavaBuildStage, run_slice: Slice, _track_root: Path) -> PitRunner:
        return PitRunner(lock=lock, config=config, command_runner=runner, build=build, run_slice=run_slice)

    return run_java_test_track(
        track=TRACK,
        target=target,
        make_runner=make_runner,
        resolve_slice=lambda config: resolve_slice(config, modules, classes),
        output_root=output_root,
        baseline=baseline,
        force_success=force_success,
        finding_level=finding_level,
        inline_suppressions=inline_suppressions,
        command_runner=command_runner,
        lock=lock,
        config=config,
        global_config=global_config,
        clock=clock,
        progress=progress,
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
