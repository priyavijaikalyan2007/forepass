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

import subprocess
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


def test_output_that_is_not_utf8_becomes_a_replacement_character() -> None:
    # A file's name can hold any byte on Linux, and a command can print it (#526).
    runner = process.SubprocessRunner()
    script = "import sys; sys.stdout.buffer.write(b'a\\xffb'); sys.stderr.buffer.write(b'\\xfe')"
    result = runner.run([sys.executable, "-c", script])
    assert result.stdout == "a\ufffdb" and result.stderr == "\ufffd"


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


def test_a_timed_out_container_run_stops_the_container_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        calls.append(list(argv))
        if argv[1] == "run":
            raise subprocess.TimeoutExpired(argv, 1)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(process.CommandTimeoutError):
        process.SubprocessRunner().run(["docker", "run", "--rm", "--name", "forepass-abc", "image"], timeout=1)
    assert calls[-1] == ["docker", "kill", "forepass-abc"]
    calls.clear()
    with pytest.raises(process.CommandTimeoutError):
        process.SubprocessRunner().run(["docker", "run", "image"], timeout=1)
    assert len(calls) == 1
