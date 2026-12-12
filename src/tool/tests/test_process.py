# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 14089aca-8264-4707-8693-415e8c0abecb
# Created: 2026

# COMPONENT: ForePassProcessTests
# PURPOSE: Verifies the subprocess boundary: exit codes, output capture, and errors.
# RELATES: [[ForePassProcess]]
# FLOW: pytest -> SubprocessRunner.run -> CommandResult or a literate error

"""Tests for the ForePass subprocess boundary."""

import sys

import pytest

from forepass.core import process
from forepass.core.errors import ForePassError


def test_runner_captures_stdout_and_zero_exit() -> None:
    # Arrange
    runner = process.SubprocessRunner()

    # Act
    result = runner.run([sys.executable, "-c", "print('hello')"])

    # Assert
    assert result.exit_code == 0
    assert "hello" in result.stdout


def test_runner_reports_a_nonzero_exit_code() -> None:
    runner = process.SubprocessRunner()
    result = runner.run([sys.executable, "-c", "import sys; sys.exit(3)"])
    assert result.exit_code == 3


def test_runner_captures_stderr() -> None:
    runner = process.SubprocessRunner()
    result = runner.run([sys.executable, "-c", "import sys; sys.stderr.write('oops')"])
    assert "oops" in result.stderr


def test_missing_command_raises_command_not_found() -> None:
    runner = process.SubprocessRunner()
    with pytest.raises(process.CommandNotFoundError):
        runner.run(["forepass-no-such-executable-12345"])


def test_timeout_raises_command_timeout() -> None:
    runner = process.SubprocessRunner()
    with pytest.raises(process.CommandTimeoutError):
        runner.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)


def test_empty_command_raises() -> None:
    runner = process.SubprocessRunner()
    with pytest.raises(ForePassError):
        runner.run([])


def test_subprocess_runner_is_a_command_runner() -> None:
    assert isinstance(process.SubprocessRunner(), process.CommandRunner)
