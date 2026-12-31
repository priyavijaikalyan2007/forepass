# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7cf4f71e-6398-4372-8bb7-e5886ab5d191
# Created: 2026

# COMPONENT: ForePassTruffleHogTests
# PURPOSE: Verifies the TruffleHog runner and its output-to-SARIF converter.
# RELATES: [[ForePassTruffleHogRunner]]
# FLOW: pytest -> TruffleHogRunner.run with a fake command runner -> RunnerResult

"""Tests for the TruffleHog secrets runner and its converter.

The command runner is a double, so these tests need no container. They feed
canned TruffleHog JSONL and verify the conversion, the run command, and that a
raw secret never reaches the output.
"""

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, sarif, tool_lock
from forepass.core.errors import ForePassError
from forepass.runners import base
from forepass.runners.secrets import trufflehog, trufflehog_sarif

_RAW_SECRET = "AKIAIOSFODNN7EXAMPLE"

_CANNED_OUTPUT = "\n".join(
    [
        '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/src/config.py","line":12}}},'
        '"DetectorName":"AWS","Verified":true,"Raw":"' + _RAW_SECRET + '","Redacted":"AKIA****************"}',
        "",
        "progress: not json at all",
        '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/app/secrets.py","line":3}}},'
        '"DetectorName":"GCP","Verified":false,"Raw":"ya29.secret","Redacted":"ya29.****"}',
    ]
)

_LOCK = tool_lock.loads(
    '[tools.trufflehog]\n'
    'version = "3.100.1"\n'
    'digest = "sha256:9c7a"\n'
    'license_class = "A"\n'
    'source = "ghcr.io/trufflesecurity/trufflehog@sha256:9c7a"\n'
)


class _FakeCommandRunner:
    """A command runner double that records its argv and returns a canned result."""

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


def _runner(command_runner: _FakeCommandRunner) -> trufflehog.TruffleHogRunner:
    return trufflehog.TruffleHogRunner(
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        command_runner=command_runner,
    )


# ---- The converter ----

def test_converter_parses_findings_and_strips_the_mount_prefix() -> None:
    findings = trufflehog_sarif.to_findings(_CANNED_OUTPUT, mount_prefix="/scan")
    assert len(findings) == 2
    first = findings[0]
    assert first.rule_id == "secret.aws"
    assert first.uri == "src/config.py"
    assert first.start_line == 12
    assert first.level == "error"  # verified


def test_converter_marks_an_unverified_finding_as_a_warning() -> None:
    findings = trufflehog_sarif.to_findings(_CANNED_OUTPUT, mount_prefix="/scan")
    gcp = findings[1]
    assert gcp.rule_id == "secret.gcp"
    assert gcp.level == "warning"


def test_converter_keys_on_a_hash_of_the_secret_never_the_secret() -> None:
    findings = trufflehog_sarif.to_findings(_CANNED_OUTPUT, mount_prefix="/scan")
    for finding in findings:
        assert _RAW_SECRET not in (finding.fingerprint_key or "")
        assert _RAW_SECRET not in finding.message
    assert findings[0].fingerprint_key == "AWS:" + hashlib.sha256(_RAW_SECRET.encode("utf-8")).hexdigest()


def _github_record(line: int, raw: str) -> str:
    return json.dumps({"SourceMetadata": {"Data": {"Filesystem": {"file": "/scan/a.py", "line": line}}},
                       "DetectorName": "Github", "Verified": False, "Raw": raw, "Redacted": ""})


def test_two_tokens_in_one_file_keep_their_fingerprints_when_a_line_is_added_above() -> None:
    # TruffleHog leaves Redacted empty for a GitHub token, so the key must not rest on it.
    def fingerprints(first: str, second: str, shift: int) -> dict[str, str]:
        output = "\n".join([_github_record(2 + shift, first), _github_record(5 + shift, second)])
        log = sarif.build_log("trufflehog", trufflehog_sarif.to_findings(output, mount_prefix="/scan"))
        results = log["runs"][0]["results"]
        return {str(item["locations"][0]["physicalLocation"]["region"]["startLine"] - shift):
                item["partialFingerprints"][sarif.FINGERPRINT_KEY] for item in results}

    before = fingerprints("ghp_tokenA", "ghp_tokenB", 0)
    after = fingerprints("ghp_tokenA", "ghp_tokenB", 3)
    assert before == after
    assert len(set(before.values())) == 2
    # A new token above both gives one new fingerprint and keeps the other two.
    records = [_github_record(1, "ghp_tokenC"), _github_record(5, "ghp_tokenA"), _github_record(8, "ghp_tokenB")]
    output = "\n".join(records)
    log = sarif.build_log("trufflehog", trufflehog_sarif.to_findings(output, mount_prefix="/scan"))
    added = {item["partialFingerprints"][sarif.FINGERPRINT_KEY] for item in log["runs"][0]["results"]}
    assert set(before.values()) < added and len(added) == 3


# ---- The runner ----

def test_runner_identity(tmp_path: Path) -> None:
    runner = _runner(_FakeCommandRunner())
    assert runner.name == "trufflehog"
    assert runner.tool_id == "trufflehog"
    assert isinstance(runner, base.Runner)


def test_run_converts_output_to_sarif(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 2


def test_run_never_emits_a_raw_secret(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert _RAW_SECRET not in json.dumps(result.sarif)


def test_run_builds_a_hardened_pinned_command(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout="", stderr=""))
    _runner(fake).run(_context(tmp_path))
    argv = fake.argv
    assert argv[0] == "docker"
    assert "ghcr.io/trufflesecurity/trufflehog@sha256:9c7a" in argv
    assert "filesystem" in argv and "/scan" in argv and "--json" in argv
    # Network is off by default, so verification is disabled.
    assert "--no-verification" in argv
    assert argv[argv.index("--network") + 1] == "none"
    # A scan never pulls, even an image pinned by digest (#512).
    assert argv[argv.index("--pull") + 1] == "never"
    assert any(part.endswith(":/scan:ro") for part in argv)


def test_run_skips_when_the_runtime_is_absent(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(raises=process.CommandNotFoundError("docker not found"))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED


def test_run_fails_when_the_container_errors(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=1, stdout="", stderr="no such image"))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.FAILED


def _argv_in_mode(tmp_path: Path, mode: str) -> list[str]:
    import dataclasses

    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout="", stderr=""))
    _runner(fake).run(dataclasses.replace(_context(tmp_path), inline_suppressions=mode))
    return fake.argv


def test_the_default_mode_honors_the_tool_comments(tmp_path: Path) -> None:
    argv = _argv_in_mode(tmp_path, "always")
    assert not any(flag in argv for flag in ['--no-ignore-tag'])


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_turns_off_the_tool_comments(tmp_path: Path, mode: str) -> None:
    argv = _argv_in_mode(tmp_path, mode)
    assert all(flag in argv for flag in ['--no-ignore-tag'])


@pytest.mark.parametrize(("raw", "kept"), [
    ({}, True),
    ({"trufflehog_word_filter": "keep"}, True),
    ({"trufflehog_word_filter": "drop"}, False),
    # A grant verifies each secret, and a secret that fails its check is still unverified, so the setting holds.
    ({"network": {"trufflehog": "bridge"}}, True),
])
def test_the_word_filter_setting_keeps_the_findings_that_the_word_lists_would_drop(
        tmp_path: Path, raw: dict, kept: bool) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout="", stderr=""))
    runner = trufflehog.TruffleHogRunner(lock=_LOCK, config=configuration.Configuration(raw=raw), command_runner=fake)
    runner.run(_context(tmp_path))
    assert ("--results=verified,unknown,unverified,filtered_unverified" in fake.argv) is kept


def test_any_other_word_filter_value_stops_the_run() -> None:
    with pytest.raises(ForePassError, match="trufflehog_word_filter"):
        configuration.Configuration(raw={"trufflehog_word_filter": "maybe"}).trufflehog_word_filter()


def test_the_documented_grant_gives_the_bridge_network_and_verification(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    runner = trufflehog.TruffleHogRunner(
        lock=_LOCK, config=configuration.Configuration(raw={"network": {"trufflehog": "bridge"}}), command_runner=fake
    )
    runner.run(_context(tmp_path))
    assert fake.argv[fake.argv.index("--network") + 1] == "bridge" and "--no-verification" not in fake.argv


@pytest.mark.parametrize("value", ["host", "container:other", "false", True])
def test_any_other_grant_never_reaches_the_container(tmp_path: Path, value: object) -> None:
    # The grant was the container's network itself, so "host" would have shared the host's network (#511).
    fake = _FakeCommandRunner()
    runner = trufflehog.TruffleHogRunner(
        lock=_LOCK, config=configuration.Configuration(raw={"network": {"trufflehog": value}}), command_runner=fake
    )
    with pytest.raises(ForePassError, match='It takes "bridge", "none"'):
        runner.run(_context(tmp_path))
    assert fake.argv == []
