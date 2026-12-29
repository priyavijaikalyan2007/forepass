# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d127058b-ea95-4c65-9505-e060c8f01eae
# Created: 2026

# COMPONENT: ForePassFuzzTrack
# PURPOSE: Runs the fuzz run of `forepass fuzz`: the Java build with tests, then Jazzer, then the reports.
# RELATES: [[ForePassJavaTestTracks]] [[ForePassJazzerRunner]] [[ForePassJavaBuildStage]] [[ForePassRunWriter]]
# FLOW: cli fuzz -> run_fuzz_track -> run_java_test_track -> build with tests -> Jazzer per fuzz test -> exit code
# SECURITY: Writes only inside the output folder. The build and Jazzer run in hardened containers with no network,
#           except for the build's own resolve step under the target's network grant.

"""The fuzz track.

A fuzz test runs one method on generated input until its time limit, so a run
with many fuzz tests takes long. The user decided on 22 December 2026 that it
runs in its own command, `forepass fuzz`, where Jazzer runs each fuzz test by
default for 5 minutes.

A run can cover a slice of the target: some modules, some classes of fuzz
tests, or both. Each slice keeps its own runs, in `fuzz/<slice>/` under the
output folder. Every slice shares the fuzz state in `fuzz/state/`: the corpus
of each fuzz test, and the failing inputs that each run replays first.
"""

import datetime as dt
from collections.abc import Callable, Sequence
from pathlib import Path

from forepass.core import process, tool_lock
from forepass.core.configuration import Configuration
from forepass.runners.code_security.java_build import JavaBuildStage
from forepass.runners.code_security.jazzer import JazzerRunner
from forepass.runners.code_security.pit import Slice
from forepass.tracks import code
from forepass.tracks.java_tests import run_java_test_track

TRACK = "fuzz"
STATE = "state"


def run_fuzz_track(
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
    """Runs Jazzer against a folder, on every fuzz test or on a slice of them.

    Args:
        target: The folder to examine.
        output_root: The output folder, or None for the default in the target.
        baseline: A baseline run directory or findings file, or None for the last run of the same slice.
        force_success: When true, the run always returns exit code zero.
        finding_level: The lowest level of a new finding that fails the run: "high", "medium", or "low".
        inline_suppressions: The inline suppression mode that the run option asks for, or None.
        modules: The module folders of the slice, which replace the setting fuzz_modules when given.
        classes: The class globs of the fuzz tests of the slice, which replace the setting fuzz_classes when given.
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
                    build: JavaBuildStage, run_slice: Slice, track_root: Path) -> JazzerRunner:
        return JazzerRunner(lock=lock, config=config, command_runner=runner, build=build,
                            state_dir=track_root / STATE, run_slice=run_slice)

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
    """Returns the slice of the run: the options when given, else the settings fuzz_modules and fuzz_classes.

    Raises:
        ForePassError: If an option or a setting is not a valid module folder or class glob.
    """
    option_config = Configuration(raw={"fuzz_modules": list(modules), "fuzz_classes": list(classes)})
    chosen_modules = option_config.fuzz_modules() if modules else config.fuzz_modules()
    chosen_classes = option_config.fuzz_classes() if classes else config.fuzz_classes()
    return Slice(modules=tuple(sorted(chosen_modules)), classes=tuple(sorted(chosen_classes)))
