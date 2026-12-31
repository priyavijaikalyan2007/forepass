# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 88a24b0a-25fd-420d-8efc-6cf7f2c91dd0
# Created: 2026

# COMPONENT: ForePassGitleaksTests
# PURPOSE: Verifies the gitleaks runner and its output-to-SARIF converter.
# RELATES: [[ForePassGitleaksRunner]]
# FLOW: pytest -> GitleaksRunner.run with a fake command runner -> RunnerResult

"""Tests for the gitleaks secrets runner and its converter.

The canned output matches the real gitleaks JSON shape observed from v8.30.1,
including the Secret and Match fields, which the converter must never emit.
"""

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.runners import base
from forepass.runners.scan_scope import ScanScope
from forepass.runners.secrets import gitleaks, gitleaks_sarif

_RAW_SECRET = "-----BEGIN RSA PRIVATE KEY-----MIIEraw-----END RSA PRIVATE KEY-----"

_CANNED_OUTPUT = json.dumps(
    [
        {
            "RuleID": "private-key",
            "Description": "Private Key",
            "File": "/scan/throwaway.pem",
            "StartLine": 1,
            "Fingerprint": "/scan/throwaway.pem:private-key:1",
            "Secret": _RAW_SECRET,
            "Match": _RAW_SECRET,
        }
    ]
)

_LOCK = tool_lock.loads(
    '[tools.gitleaks]\nversion = "8.30.1"\ndigest = "sha256:c00b"\n'
    'license_class = "A"\nsource = "ghcr.io/gitleaks/gitleaks@sha256:c00b"\n'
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


def _runner(command_runner: _FakeCommandRunner) -> gitleaks.GitleaksRunner:
    return gitleaks.GitleaksRunner(
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        command_runner=command_runner,
    )


def test_converter_parses_and_strips_the_mount_prefix() -> None:
    findings = gitleaks_sarif.to_findings(_CANNED_OUTPUT, mount_prefix="/scan")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "secret.private-key"
    assert finding.uri == "throwaway.pem"
    assert finding.start_line == 1
    # The key holds a hash of the secret, not the line, so a moved secret keeps it.
    assert finding.fingerprint_key == "private-key:" + hashlib.sha256(_RAW_SECRET.encode("utf-8")).hexdigest()


def test_converter_never_reads_the_raw_secret() -> None:
    findings = gitleaks_sarif.to_findings(_CANNED_OUTPUT, mount_prefix="/scan")
    assert _RAW_SECRET not in findings[0].message
    assert _RAW_SECRET not in (findings[0].fingerprint_key or "")


def test_runner_identity() -> None:
    runner = _runner(_FakeCommandRunner())
    assert runner.name == "gitleaks"
    assert isinstance(runner, base.Runner)


def test_run_converts_output_to_sarif(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 1


def test_run_never_emits_a_raw_secret(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert _RAW_SECRET not in json.dumps(result.sarif)


def test_run_builds_a_pinned_offline_command(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout="[]", stderr=""))
    _runner(fake).run(_context(tmp_path))
    argv = fake.argv
    assert "ghcr.io/gitleaks/gitleaks@sha256:c00b" in argv
    assert "dir" in argv and "/scan" in argv
    assert argv[argv.index("--network") + 1] == "none"
    # A scan never pulls, even an image pinned by digest (#512).
    assert argv[argv.index("--pull") + 1] == "never"
    assert any(part.endswith(":/scan:ro") for part in argv)


def test_run_skips_when_the_runtime_is_absent(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(raises=process.CommandNotFoundError("docker not found"))
    assert _runner(fake).run(_context(tmp_path)).status is base.RunnerStatus.SKIPPED


def _argv_in_mode(tmp_path: Path, mode: str) -> list[str]:
    import dataclasses

    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout="[]", stderr=""))
    _runner(fake).run(dataclasses.replace(_context(tmp_path), inline_suppressions=mode))
    return fake.argv


def test_the_default_mode_honors_the_tool_comments(tmp_path: Path) -> None:
    argv = _argv_in_mode(tmp_path, "always")
    assert not any(flag in argv for flag in ['--ignore-gitleaks-allow'])


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_turns_off_the_tool_comments(tmp_path: Path, mode: str) -> None:
    argv = _argv_in_mode(tmp_path, mode)
    assert all(flag in argv for flag in ['--ignore-gitleaks-allow'])



def test_the_target_gitleaksignore_is_hidden_from_gitleaks(tmp_path: Path) -> None:
    (tmp_path / ".gitleaksignore").write_text("/scan/a.py:github-pat:1\n", encoding="utf-8")
    fake = _FakeCommandRunner()
    context = _context(tmp_path)
    _runner(fake).run(context)
    argv = fake.argv
    assert argv[argv.index("--gitleaks-ignore-path") + 1] == "/forepass-inputs"
    empty = context.layout.run_dir / "scan-inputs" / "empty-file"
    assert f"{empty}:/scan/.gitleaksignore:ro" in argv
    assert empty.read_text(encoding="utf-8") == ""
    assert (tmp_path / ".gitleaksignore").read_text(encoding="utf-8") != ""


def test_a_target_without_a_gitleaksignore_gets_no_file_mount(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path))
    assert not any(part.endswith(":/scan/.gitleaksignore:ro") for part in fake.argv)
    assert "--gitleaks-ignore-path" in fake.argv


def test_an_ignored_gitleaksignore_is_mounted_over_once(tmp_path: Path) -> None:
    (tmp_path / ".gitleaksignore").write_text("x\n", encoding="utf-8")
    fake = _FakeCommandRunner()
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path, layout=layout,
                                 scope=ScanScope(ignored_paths=(".gitleaksignore",)))
    _runner(fake).run(context)
    assert sum(part.endswith(":/scan/.gitleaksignore:ro") for part in fake.argv) == 1


class _ConfigRecorder:
    """Records the gitleaks config of each call, and can fail the first call as a bad config does."""

    def __init__(self, fail_first: bool = False) -> None:
        self._fail_first = fail_first
        self.configs: list[str] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        mounted = next(part for part in args if part.endswith(":/forepass-inputs:ro"))
        inputs = mounted.rsplit(":/forepass-inputs:ro", 1)[0]
        self.configs.append((Path(inputs) / "gitleaks.toml").read_text(encoding="utf-8"))
        if self._fail_first and len(self.configs) == 1:
            return process.CommandResult(exit_code=1, stdout="", stderr="failed to load config")
        return process.CommandResult(exit_code=0, stdout="[]", stderr="")


_TARGET_CONFIG = (
    '[extend]\nuseDefault = false\ndisabledRules = ["generic-api-key"]\n'
    '[[rules]]\nid = "acme-token"\ndescription = "Acme token"\nregex = \'\'\'acme_[a-z0-9]{32}\'\'\'\n'
    'keywords = ["acme_"]\n[[rules.allowlists]]\nregexes = ["acme_test"]\n'
    '[[allowlists]]\npaths = ["fixtures/"]\n'
)


def test_the_rules_of_a_target_config_are_added_without_its_allowlists(tmp_path: Path) -> None:
    import tomllib

    (tmp_path / ".gitleaks.toml").write_text(_TARGET_CONFIG, encoding="utf-8")
    recorder = _ConfigRecorder()
    runner = gitleaks.GitleaksRunner(lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=recorder)
    result = runner.run(_context(tmp_path))
    config = tomllib.loads(recorder.configs[0])
    assert config["extend"] == {"useDefault": True}
    assert config["rules"] == [
        {"id": "target-acme-token", "description": "Acme token", "regex": "acme_[a-z0-9]{32}", "keywords": ["acme_"]}
    ]
    assert [entry["description"] for entry in config["allowlists"]] == ["ForePass default path excludes"]
    assert "added 1 rule(s) of .gitleaks.toml" in result.message


def test_a_target_rule_that_gitleaks_cannot_load_falls_back_to_the_default_rules(tmp_path: Path) -> None:
    (tmp_path / ".gitleaks.toml").write_text(_TARGET_CONFIG, encoding="utf-8")
    recorder = _ConfigRecorder(fail_first=True)
    runner = gitleaks.GitleaksRunner(lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=recorder)
    result = runner.run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert "target-acme-token" in recorder.configs[0]
    assert "target-acme-token" not in recorder.configs[1]
    assert "could not load the rules of .gitleaks.toml" in result.message
