# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 82004028-11b6-4adb-a869-9c11c1e0fcb7
# Created: 2026

# COMPONENT: ForePassBanditTests
# PURPOSE: Verifies the Bandit runner and its converter, including no secret leakage.
# RELATES: [[ForePassBanditRunner]]
# FLOW: pytest -> BanditRunner.run with a fake command runner -> RunnerResult

"""Tests for the Bandit runner and its converter.

The canned output matches the real Bandit 1.9.4 scan shape: a results list of
records with test_id, test_name, issue_severity, issue_confidence, issue_text,
filename, line_number, and a code field. The converter never reads the code
field and uses a fixed message for the hardcoded-password tests, so no secret
value reaches a report.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.runners import base
from forepass.runners.code_security import bandit, bandit_json

# A results list in the real Bandit 1.9.4 shape. The B105 record embeds the
# literal in issue_text and code, as the real tool does, so the no-leak test is
# meaningful.
_CANNED_OUTPUT = json.dumps(
    {
        "errors": [],
        "results": [
            {
                "code": "3 def run(cmd):\n4     subprocess.call(cmd, shell=True)\n",
                "filename": "/scan/app.py",
                "issue_confidence": "HIGH",
                "issue_severity": "HIGH",
                "issue_text": "subprocess call with shell=True identified, security issue.",
                "line_number": 4,
                "test_id": "B602",
                "test_name": "subprocess_popen_with_shell_equals_true",
            },
            {
                "code": '1 password = "hunter2"\n',
                "filename": "/scan/app.py",
                "issue_confidence": "MEDIUM",
                "issue_severity": "LOW",
                "issue_text": "Possible hardcoded password: 'hunter2'",
                "line_number": 1,
                "test_id": "B105",
                "test_name": "hardcoded_password_string",
            },
        ],
    }
)

_LOCK = tool_lock.loads(
    '[tools.bandit]\nversion = "1.9.4"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/bandit:1.9.4"\n'
)


class _FakeCommandRunner:
    def __init__(self, result: process.CommandResult | None = None, raises: Exception | None = None) -> None:
        self._result = result or process.CommandResult(exit_code=0, stdout="", stderr="")
        self._raises = raises
        self.argv: list[str] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.argv = list(args)
        if self._raises is not None:
            raise self._raises
        return self._result


def _context(tmp_path: Path) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=tmp_path, layout=layout)


def _runner(command_runner: _FakeCommandRunner) -> bandit.BanditRunner:
    return bandit.BanditRunner(
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        command_runner=command_runner,
    )


def test_converter_parses_the_results_list() -> None:
    findings = bandit_json.to_findings(_CANNED_OUTPUT)
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["bandit.B602"].uri == "app.py"
    assert by_rule["bandit.B602"].start_line == 4
    assert by_rule["bandit.B602"].level == "error"  # HIGH severity
    assert by_rule["bandit.B105"].level == "note"  # LOW severity


def test_converter_does_not_leak_a_hardcoded_literal() -> None:
    findings = bandit_json.to_findings(_CANNED_OUTPUT)
    for finding in findings:
        assert "hunter2" not in finding.message


def test_converter_reports_confidence_in_the_message() -> None:
    findings = bandit_json.to_findings(_CANNED_OUTPUT)
    by_rule = {f.rule_id: f for f in findings}
    assert "high" in by_rule["bandit.B602"].message.lower()


def test_runner_identity() -> None:
    runner = _runner(_FakeCommandRunner())
    assert runner.name == "bandit"
    assert isinstance(runner, base.Runner)


def test_run_converts_output_to_sarif(tmp_path: Path) -> None:
    # Bandit exits 1 when it finds issues, with the JSON on stdout.
    fake = _FakeCommandRunner(process.CommandResult(exit_code=1, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 2


def test_run_builds_a_recursive_json_command_without_a_workdir(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout='{"results":[]}', stderr=""))
    _runner(fake).run(_context(tmp_path))
    argv = fake.argv
    assert "forepass/bandit:1.9.4" in argv
    assert "-r" in argv and "/scan" in argv
    assert argv[argv.index("-f") + 1] == "json"
    assert argv[argv.index("--network") + 1] == "none"
    # A self-built image is a local tag, so the runtime never pulls it from a registry.
    assert argv[argv.index("--pull") + 1] == "never"
    # The scan sets no working directory. The ini test checks the .bandit guard.
    assert "--workdir" not in argv
    # Heavy directories are excluded with a glob form that avoids substring matches.
    exclude = argv[argv.index("-x") + 1]
    assert "*/node_modules/*" in exclude and "*/.git/*" in exclude


def test_run_skips_with_a_build_hint_when_the_image_is_missing(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(
        process.CommandResult(
            exit_code=125, stdout="",
            stderr="docker: Error response from daemon: No such image: forepass/bandit:1.9.4")
    )
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "build" in result.message.lower()


def test_run_skips_when_the_runtime_is_absent(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(raises=process.CommandNotFoundError("docker not found"))
    assert _runner(fake).run(_context(tmp_path)).status is base.RunnerStatus.SKIPPED


def _argv_in_mode(tmp_path: Path, mode: str) -> list[str]:
    import dataclasses

    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout='{"results":[]}', stderr=""))
    _runner(fake).run(dataclasses.replace(_context(tmp_path), inline_suppressions=mode))
    return fake.argv


def test_the_default_mode_honors_the_tool_comments(tmp_path: Path) -> None:
    argv = _argv_in_mode(tmp_path, "always")
    assert not any(flag in argv for flag in ['--ignore-nosec'])


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_turns_off_the_tool_comments(tmp_path: Path, mode: str) -> None:
    argv = _argv_in_mode(tmp_path, mode)
    assert all(flag in argv for flag in ['--ignore-nosec'])



def test_run_passes_its_own_ini_so_a_target_bandit_file_is_never_read(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    context = _context(tmp_path)
    _runner(fake).run(context)
    argv = fake.argv
    assert argv[argv.index("--ini") + 1] == "/forepass-inputs/bandit.ini"
    ini = context.layout.run_dir / "scan-inputs" / "bandit.ini"
    assert ini.read_text(encoding="utf-8").splitlines()[-1] == "[bandit]"
    assert any(part.endswith(":/forepass-inputs:ro") for part in argv)


def test_run_skips_the_assert_rule_in_test_files_only(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    context = _context(tmp_path)
    _runner(fake).run(context)
    argv = fake.argv
    assert argv[argv.index("-c") + 1] == "/forepass-inputs/bandit.yaml"
    config = (context.layout.run_dir / "scan-inputs" / "bandit.yaml").read_text(encoding="utf-8")
    assert config.splitlines()[1:] == [
        "assert_used:",
        "  skips: ['*/tests/*', '*/test/*', '*/test_*.py', '*_test.py', '*/conftest.py']",
    ]
