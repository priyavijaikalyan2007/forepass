# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f1c253c9-fefb-45b9-af0a-f2d59a5ca1d4
# Created: 2026

# COMPONENT: ForePassProcess
# PURPOSE: The subprocess boundary. It runs an external command and captures its output.
# RELATES: [[ForePassPackage]] [[ForePassRunner]]
# FLOW: Runner -> CommandRunner.run(args) -> CommandResult
# SECURITY: Passes arguments as a sequence and never uses a shell.

"""The subprocess boundary for ForePass.

A runner does not call subprocess directly. It depends on a CommandRunner, so a
test can inject a double and the real boundary stays in one place. The default
runner passes arguments as a sequence and never uses a shell, as the Python
security guide requires. A missing command and a timeout become literate errors.
"""

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from forepass.core.errors import ForePassError


class CommandNotFoundError(ForePassError):
    """Raised when the command's executable is not on the system."""


class CommandTimeoutError(ForePassError):
    """Raised when a command does not finish within its time limit."""


@dataclass(frozen=True)
class CommandResult:
    """The outcome of one external command.

    Attributes:
        exit_code: The process exit status.
        stdout: The captured standard output.
        stderr: The captured standard error.
    """

    exit_code: int
    stdout: str
    stderr: str


@runtime_checkable
class CommandRunner(Protocol):
    """Runs an external command and returns its result."""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> CommandResult:
        """Runs the command and returns its result."""
        ...


class SubprocessRunner:
    """The default command runner, built on the standard library subprocess."""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> CommandResult:
        """Runs an external command without a shell and captures its output.

        Args:
            args: The command and its arguments, as a sequence.
            timeout: The time limit in seconds, or None for no limit.

        Returns:
            The command result with the exit code and the captured output.

        Raises:
            ForePassError: If the argument sequence is empty.
            CommandNotFoundError: If the executable is not found.
            CommandTimeoutError: If the command exceeds the time limit.
        """
        argv = list(args)
        if not argv:
            raise ForePassError("A command needs at least one argument.")

        try:
            # A byte that is not UTF-8, such as one of a file's name, becomes U+FFFD, so it cannot stop a run (#526).
            completed = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as error:
            raise CommandNotFoundError(f"The command '{argv[0]}' was not found on the system.") from error
        except subprocess.TimeoutExpired as error:
            _stop_container(argv)
            raise CommandTimeoutError(
                f"The command '{argv[0]}' did not finish within {timeout} seconds."
            ) from error

        return CommandResult(
            exit_code=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )


def _stop_container(argv: Sequence[str]) -> None:
    """Stops the container of a timed-out `run` command by its name, since killing the client leaves it running."""
    if len(argv) < 2 or argv[1] != "run" or "--name" not in argv:
        return
    index = list(argv).index("--name")
    if index + 1 >= len(argv):
        return
    try:
        subprocess.run([argv[0], "kill", argv[index + 1]], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        # The run already failed for its time limit. A failed stop leaves the container, and the error stays.
        pass
