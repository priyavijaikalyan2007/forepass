# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 8f17d098-db8f-4ecf-9c43-c6fe71ca16cd
# Created: 2026

# COMPONENT: ForePassCodeTrack
# PURPOSE: Runs the code-track runners against a folder and writes the run reports.
# RELATES: [[ForePassTracks]] [[ForePassRunner]] [[ForePassRunWriter]]
# FLOW: cli code -> run_code_track -> runners -> run_writer -> exit code
# SECURITY: Writes only inside the output folder. The runners scan in hardened containers.

"""The code track.

The code track runs the code-track runners against a folder, writes the reports,
and returns an exit code. The first runner is the secrets runner, TruffleHog.
More runners join in build order. The track fails on a high finding by default,
unless the caller forces success.
"""

import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.reports import run_writer
from forepass.runners import base
from forepass.runners.secrets.trufflehog import TruffleHogRunner

_HIGH_LEVEL = "error"


@dataclass(frozen=True)
class CodeRunOutcome:
    """The result of a code-track run.

    Attributes:
        layout: The output layout, which names the run directory.
        results: The result of each runner.
        exit_code: The process exit code the command should return.
    """

    layout: output_layout.OutputLayout
    results: list[base.RunnerResult]
    exit_code: int


def run_code_track(
    *,
    target: str,
    output_root: str | None = None,
    force_success: bool = False,
    command_runner: process.CommandRunner | None = None,
    lock: tool_lock.ToolLock | None = None,
    config: Configuration | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> CodeRunOutcome:
    """Runs the code track against a folder.

    Args:
        target: The folder to examine.
        output_root: The output folder, or None for the default in the target.
        force_success: When true, the run always returns exit code zero.
        command_runner: The subprocess boundary, injected for tests.
        lock: The pinned tools, or None to load tools.lock.
        config: The configuration, or None for the defaults.
        clock: A clock for the run identifier, injected for tests.

    Returns:
        The outcome, with the layout, the results, and the exit code.

    Raises:
        ForePassError: If the target is not a folder, or tools.lock is missing.
    """
    target_path = Path(target).resolve()
    if not target_path.is_dir():
        raise ForePassError(f"The code track needs a folder. '{target}' is not a directory.")

    root = Path(output_root).resolve() if output_root else output_layout.default_output_root(target_path)
    now = (clock or _utc_now)()
    layout = output_layout.for_run(root, now)

    resolved_lock = lock or tool_lock.load(_find_tools_lock())
    resolved_config = config or Configuration(raw={})
    runner = command_runner or process.SubprocessRunner()

    registry = base.RunnerRegistry()
    registry.register(TruffleHogRunner(lock=resolved_lock, config=resolved_config, command_runner=runner))

    context = base.RunnerContext(target_path=target_path, layout=layout)
    results = [registry.get(name).run(context) for name in registry.names()]
    run_writer.write_run(layout, results)

    return CodeRunOutcome(layout=layout, results=results, exit_code=_exit_code(results, force_success=force_success))


def _exit_code(results: list[base.RunnerResult], *, force_success: bool) -> int:
    """Returns zero unless a high finding is present and success is not forced."""
    if force_success:
        return 0
    for result in results:
        if _has_high_finding(result):
            return 1
    return 0


def _has_high_finding(result: base.RunnerResult) -> bool:
    """Returns whether a ran result carries a finding at the high level."""
    if result.status is not base.RunnerStatus.RAN or result.sarif is None:
        return False
    for run in result.sarif.get("runs", []):
        for sarif_result in run.get("results", []):
            if sarif_result.get("level") == _HIGH_LEVEL:
                return True
    return False


def _utc_now() -> dt.datetime:
    """Returns the current time in Coordinated Universal Time."""
    return dt.datetime.now(dt.timezone.utc)


def _find_tools_lock() -> Path:
    """Finds tools.lock by searching up from this module and the working directory.

    Returns:
        The path of the first tools.lock found.

    Raises:
        ForePassError: If no tools.lock is found.
    """
    searched: list[Path] = list(Path(__file__).resolve().parents)
    searched.append(Path.cwd())
    for base_dir in searched:
        candidate = base_dir / "tools.lock"
        if candidate.is_file():
            return candidate
    raise ForePassError(
        "Could not find tools.lock. Run ForePass from the repository, or add a tools.lock."
    )
