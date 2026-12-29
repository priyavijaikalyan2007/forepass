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


# ---- The options that set the exit status (#516) ----

@pytest.mark.parametrize(("options", "level"), [
    ([], "high"),
    (["--finding-level", "high"], "high"),
    (["--force-fail-on-findings"], "high"),
    (["--force-fail-on-findings", "--finding-level", "medium"], "medium"),
    (["--force-fail-on-findings", "--finding-level", "low"], "low"),
])
@pytest.mark.parametrize(("command", "module", "function"), [
    ("code", "code", "run_code_track"), ("mutate", "mutate", "run_mutate_track"), ("fuzz", "fuzz", "run_fuzz_track"),
])
def test_each_track_gets_the_fail_level_of_the_command_line(
    tmp_path, monkeypatch: pytest.MonkeyPatch, options: list, level: str, command: str, module: str, function: str
) -> None:
    import importlib
    from types import SimpleNamespace

    track = importlib.import_module(f"forepass.tracks.{module}")
    seen: dict = {}

    def fake(**kwargs):
        seen.update(kwargs)
        return SimpleNamespace(layout=SimpleNamespace(run_dir=tmp_path), results=[], exit_code=0)

    monkeypatch.setattr(track, function, fake)
    assert cli.main([command, str(tmp_path), *options]) == 0
    assert seen["finding_level"] == level


@pytest.mark.parametrize(("options", "words"), [
    (["--finding-level", "medium"], "needs --force-fail-on-findings"),
    (["--finding-level", "low"], "needs --force-fail-on-findings"),
    (["--force-fail-on-findings", "--force-success"], "not both"),
])
def test_options_that_disagree_on_the_exit_status_are_a_command_line_error(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], options: list, words: str
) -> None:
    from forepass.tracks import code

    monkeypatch.setattr(code, "run_code_track", lambda **_kwargs: pytest.fail("the track ran"))
    assert cli.main(["code", str(tmp_path), *options]) == 2
    assert words in capsys.readouterr().err


def test_an_unknown_fail_level_is_a_command_line_error() -> None:
    assert cli.main(["code", ".", "--force-fail-on-findings", "--finding-level", "medium-high"]) == 2


@pytest.mark.parametrize(("module", "function"), [("mutate", "run_mutate_track"), ("fuzz", "run_fuzz_track")])
def test_mutate_and_fuzz_pass_the_fail_level_to_the_java_test_track(
    tmp_path, monkeypatch: pytest.MonkeyPatch, module: str, function: str
) -> None:
    import importlib

    track = importlib.import_module(f"forepass.tracks.{module}")
    seen: dict = {}
    monkeypatch.setattr(track, "run_java_test_track", lambda **kwargs: seen.update(kwargs))
    getattr(track, function)(target=str(tmp_path), finding_level="low")
    assert seen["finding_level"] == "low"


def code_exit_incomplete() -> int:
    from forepass.tracks import code

    return code.EXIT_INCOMPLETE


def test_the_java_test_track_exits_on_the_fail_level(tmp_path) -> None:
    import datetime as dt

    from forepass.core import process, sarif, tool_lock
    from forepass.core.configuration import Configuration
    from forepass.runners import base
    from forepass.runners.code_security import jazzer, pit
    from forepass.tracks import java_tests

    target = tmp_path / "t"
    (target / "src").mkdir(parents=True)
    (target / "src/P.java").write_text("class P {}\n", encoding="utf-8")
    crash = sarif.Finding(rule_id=jazzer.RULE_CRASH, message="A crash.", uri="src/P.java", start_line=1,
                          level="warning")

    class _Scripted:
        name = "fuzz"
        tool_id = jazzer.TOOL_ID

        def run(self, context: base.RunnerContext) -> base.RunnerResult:
            return base.RunnerResult(tool_id=jazzer.TOOL_ID, status=base.RunnerStatus.RAN,
                                     sarif=sarif.build_log(jazzer.TOOL_ID, [crash]))

    class _NoCommands:
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            return process.CommandResult(exit_code=1, stdout="", stderr="")

    statuses = []
    for minute, level in enumerate(("high", "medium")):
        outcome = java_tests.run_java_test_track(
            track="fuzz", target=str(target), output_root=str(tmp_path / f"out-{level}"), finding_level=level,
            make_runner=lambda *_args: _Scripted(), resolve_slice=lambda _config: pit.Slice(),
            command_runner=_NoCommands(), lock=tool_lock.ToolLock(tools={}), config=Configuration(raw={}),
            clock=lambda m=minute: dt.datetime(2026, 12, 23, 12, m, tzinfo=dt.timezone.utc))
        statuses.append(outcome.exit_code)
    # The crash is a warning, so only the medium level fails the run with 1. At high, the run exits 3, since the
    # fake build of this test does not complete.
    assert statuses == [code_exit_incomplete(), 1]


def test_an_exit_of_1_names_the_fail_level(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from types import SimpleNamespace

    from forepass.tracks import code

    outcome = SimpleNamespace(layout=SimpleNamespace(run_dir=tmp_path), results=[], exit_code=1)
    monkeypatch.setattr(code, "run_code_track", lambda **_kwargs: outcome)
    assert cli.main(["code", str(tmp_path), "--force-fail-on-findings", "--finding-level", "low"]) == 1
    assert "exits with status 1: a new finding is at the fail level, low, or above" in capsys.readouterr().out
