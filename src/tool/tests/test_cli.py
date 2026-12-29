# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 54b425fd-9f20-4930-ad93-2e1431c41d4b
# Created: 2026

# COMPONENT: ForePassCliTests
# PURPOSE: Verifies the command-line contract of the ForePass entry point.
# RELATES: [[ForePassCli]]
# FLOW: pytest -> forepass.cli.main -> exit code and messages

"""Tests for the ForePass command-line entry point."""

from pathlib import Path

import pytest

from forepass import __version__, cli


def test_version_flag_prints_version_and_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    # Arrange, Act
    exit_code = cli.main(["--version"])

    # Assert
    captured = capsys.readouterr()
    assert exit_code == 0
    assert __version__ in captured.out


def test_no_subcommand_prints_help_and_returns_two(capsys: pytest.CaptureFixture[str]) -> None:
    # Arrange, Act
    exit_code = cli.main([])

    # Assert
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "usage" in captured.err.lower()


def test_known_but_unimplemented_command_returns_two(capsys: pytest.CaptureFixture[str]) -> None:
    # Arrange, Act
    exit_code = cli.main(["cloud", "gcp:example"])

    # Assert
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "not implemented" in captured.err.lower()


def test_code_with_a_missing_folder_reports_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    # Arrange, Act
    exit_code = cli.main(["code", "/no/such/forepass/folder"])

    # Assert
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "not a directory" in captured.err.lower()


def test_unknown_command_returns_two() -> None:
    # Arrange, Act
    exit_code = cli.main(["no-such-command"])

    # Assert
    assert exit_code == 2


def test_code_accepts_the_inline_suppression_option() -> None:
    args = cli.build_parser().parse_args(["code", ".", "--allow-inline-suppressions", "forepass"])
    assert args.allow_inline_suppressions == "forepass"


def test_code_accepts_the_global_config_option() -> None:
    args = cli.build_parser().parse_args(["code", ".", "--global-config", "team.toml"])
    assert args.global_config == "team.toml"


def test_code_reports_a_missing_global_config_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["code", str(tmp_path), "--global-config", str(tmp_path / "missing.toml")]) == 1
    assert "does not exist" in capsys.readouterr().err


def test_code_refuses_an_unknown_inline_suppression_mode(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["code", ".", "--allow-inline-suppressions", "sometimes"]) == 2


def test_code_returns_status_3_when_a_needed_check_did_not_complete(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from types import SimpleNamespace

    from forepass.tracks import code

    outcome = SimpleNamespace(layout=SimpleNamespace(run_dir=tmp_path), results=[], exit_code=code.EXIT_INCOMPLETE)
    monkeypatch.setattr(code, "run_code_track", lambda **_kwargs: outcome)
    assert cli.main(["code", str(tmp_path)]) == 3
    assert "exits with status 3" in capsys.readouterr().out


def test_code_returns_status_4_when_a_check_waits_for_a_setting(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from types import SimpleNamespace

    from forepass.tracks import code

    outcome = SimpleNamespace(layout=SimpleNamespace(run_dir=tmp_path), results=[], exit_code=code.EXIT_UNCONFIGURED)
    monkeypatch.setattr(code, "run_code_track", lambda **_kwargs: outcome)
    assert cli.main(["code", str(tmp_path)]) == 4
    out = capsys.readouterr().out
    assert "exits with status 4" in out and 'unconfigured_checks = "exit-0"' in out
