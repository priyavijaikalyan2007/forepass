# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 398ba1b3-b70a-42a4-94d6-adedac2d9b2d
# Created: 2026

# COMPONENT: ForePassDetectSecretsTests
# PURPOSE: Verifies the detect-secrets runner and its converter.
# RELATES: [[ForePassDetectSecretsRunner]]
# FLOW: pytest -> DetectSecretsRunner.run with a fake command runner -> RunnerResult

"""Tests for the detect-secrets runner and its converter.

The canned output matches the real detect-secrets 1.5.0 scan shape: a results
map of filename to a list of findings with type, line_number, hashed_secret, and
is_verified. The converter uses the hashed secret, never a raw secret.
"""

import json
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.runners import base, exclusions
from forepass.runners.secrets import detect_secrets, detect_secrets_sarif

_CANNED_OUTPUT = json.dumps(
    {
        "version": "1.5.0",
        "results": {
            "throwaway.pem": [
                {"type": "Private Key", "filename": "throwaway.pem", "hashed_secret": "1348b1", "is_verified": False,
                 "line_number": 1}
            ],
            "config.py": [
                {"type": "Secret Keyword", "filename": "config.py", "hashed_secret": "ab99cd", "is_verified": True,
                 "line_number": 3}
            ],
        },
    }
)

_LOCK = tool_lock.loads(
    '[tools.detect-secrets]\nversion = "1.5.0"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/detect-secrets:1.5.0"\n'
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


def _runner(command_runner: _FakeCommandRunner) -> detect_secrets.DetectSecretsRunner:
    return detect_secrets.DetectSecretsRunner(
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        command_runner=command_runner,
    )


def test_converter_parses_the_results_map() -> None:
    findings = detect_secrets_sarif.to_findings(_CANNED_OUTPUT)
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["secret.private-key"].uri == "throwaway.pem"
    assert by_rule["secret.private-key"].start_line == 1
    assert by_rule["secret.private-key"].level == "warning"
    assert by_rule["secret.secret-keyword"].level == "error"  # verified


def test_converter_fingerprints_on_the_hashed_secret() -> None:
    findings = detect_secrets_sarif.to_findings(_CANNED_OUTPUT)
    keys = {f.fingerprint_key for f in findings}
    assert any("1348b1" in (key or "") for key in keys)


def test_runner_identity() -> None:
    runner = _runner(_FakeCommandRunner())
    assert runner.name == "detect-secrets"
    assert isinstance(runner, base.Runner)


def test_run_converts_output_to_sarif(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 2


def test_run_builds_an_all_files_command_in_the_target_workdir(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout='{"results":{}}', stderr=""))
    _runner(fake).run(_context(tmp_path))
    argv = fake.argv
    assert "forepass/detect-secrets:1.5.0" in argv
    assert "scan" in argv and "--all-files" in argv
    assert argv[argv.index("--workdir") + 1] == "/scan"
    assert argv[argv.index("--network") + 1] == "none"
    # A self-built image is a local tag, so the runtime never pulls it from a registry.
    assert argv[argv.index("--pull") + 1] == "never"
    # Heavy directories are excluded so a real repo does not stall the scan.
    exclude = argv[argv.index("--exclude-files") + 1]
    assert "node_modules" in exclude and ".git" in exclude


def test_run_skips_with_a_build_hint_when_the_image_is_missing(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(
        process.CommandResult(
            exit_code=125, stdout="",
            stderr="docker: Error response from daemon: No such image: forepass/detect-secrets:1.5.0")
    )
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "build" in result.message.lower()


def test_run_skips_when_the_runtime_is_absent(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(raises=process.CommandNotFoundError("docker not found"))
    assert _runner(fake).run(_context(tmp_path)).status is base.RunnerStatus.SKIPPED


def _argv_in_mode(tmp_path: Path, mode: str) -> list[str]:
    import dataclasses

    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout='{"results":{}}', stderr=""))
    _runner(fake).run(dataclasses.replace(_context(tmp_path), inline_suppressions=mode))
    return fake.argv


def test_the_default_mode_honors_the_tool_comments(tmp_path: Path) -> None:
    argv = _argv_in_mode(tmp_path, "always")
    assert not any(flag in argv
                   for flag in ['--disable-filter', 'detect_secrets.filters.allowlist.is_line_allowlisted'])


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_turns_off_the_tool_comments(tmp_path: Path, mode: str) -> None:
    argv = _argv_in_mode(tmp_path, mode)
    assert all(flag in argv for flag in ['--disable-filter', 'detect_secrets.filters.allowlist.is_line_allowlisted'])



_HEX = "a3f1" * 16


@pytest.mark.parametrize(
    "line",
    [
        f"FROM python:3.12-slim@sha256:{_HEX}",
        f'digest = "sha256:{_HEX}"',
        f"ARG BATS_SHA256={_HEX}",
        f'    amd64) asset="opengrep_linux_x86"; sha="{_HEX}"; ;; \\',
        f'    "{_HEX}",',
        f'  "b.md": {{"checksum": "{_HEX}"}}',
        '      "commit\\_sha": "a1b2c3d4e5f6",',
        f'fingerprint = "{_HEX}"',
        f"{_HEX}  dist/tool.tar.gz",
        f'RUN echo "{_HEX}  bats.tgz" | sha256sum -c -',
    ],
)
def test_a_digest_or_checksum_line_is_excluded(line: str) -> None:
    assert any(re.search(pattern, line) for pattern in exclusions.DIGEST_LINE_PATTERNS)


@pytest.mark.parametrize(
    "line",
    [
        f'shared_secret = "{_HEX}"',
        f'api_key = "{_HEX}"',
        f"token: {_HEX}",
        f'password = "{_HEX}"  # sha256',
        'sha = "not-hex-at-all"',
        f'"password_fingerprint_salt": "x{_HEX}"',
    ],
)
def test_a_secret_beside_a_hash_word_is_still_scanned(line: str) -> None:
    assert not any(re.search(pattern, line) for pattern in exclusions.DIGEST_LINE_PATTERNS)


def test_run_passes_each_digest_pattern_to_detect_secrets(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path))
    passed = [fake.argv[index + 1] for index, part in enumerate(fake.argv) if part == "--exclude-lines"]
    assert passed == list(exclusions.DIGEST_LINE_PATTERNS)
