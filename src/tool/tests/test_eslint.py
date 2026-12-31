# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 3c0ff02d-c08b-43c2-9ab8-8091fd5093b5
# Created: 2026

# COMPONENT: ForePassEslintTests
# PURPOSE: Verifies the ESLint runner and its converter, including no secret leakage.
# RELATES: [[ForePassEslintRunner]]
# FLOW: pytest -> EslintRunner.run with a fake command runner -> RunnerResult

"""Tests for the ESLint runner and its converter.

The canned output matches the real ESLint 10 JSON shape: an array of results,
each with a filePath, a messages list, and a source field. The source field
carries the full file text, including any secret, so the no-leak test is
meaningful. The converter never reads it.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.runners import base
from forepass.runners.code_security import eslint, eslint_json

# An ESLint JSON array in the real 10.x shape. The source field embeds a secret,
# as the real tool does, and the second result is a fatal parse error with a
# null ruleId, which the converter drops.
_CANNED_OUTPUT = json.dumps(
    [
        {
            "filePath": "/scan/src/app.js",
            "messages": [
                {
                    "ruleId": "security/detect-eval-with-expression",
                    "severity": 1,
                    "message": "eval with argument of type Identifier",
                    "line": 3,
                    "column": 3,
                },
                {
                    "ruleId": "no-unsanitized/property",
                    "severity": 2,
                    "message": "Unsafe assignment to innerHTML",
                    "line": 4,
                    "column": 3,
                },
            ],
            "source": 'const token = "SUPERSECRET_abc123";\neval(x);\n',
        },
        {
            "filePath": "/scan/src/broken.ts",
            "messages": [
                {"ruleId": None, "fatal": True, "severity": 2, "message": "Parsing error.", "line": 1, "column": 1}
            ],
            "source": "not valid typescript",
        },
    ]
)

_LOCK = tool_lock.loads(
    '[tools.eslint]\nversion = "10.16.0"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/eslint:10.16.0"\n'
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


def _runner(command_runner: _FakeCommandRunner) -> eslint.EslintRunner:
    return eslint.EslintRunner(
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        command_runner=command_runner,
    )


def test_converter_parses_the_results_array() -> None:
    findings = eslint_json.to_findings(_CANNED_OUTPUT)
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["security/detect-eval-with-expression"].uri == "src/app.js"
    assert by_rule["security/detect-eval-with-expression"].level == "warning"  # severity 1
    assert by_rule["no-unsanitized/property"].level == "error"  # severity 2
    assert by_rule["no-unsanitized/property"].start_line == 4


def test_a_fatal_parse_error_is_no_finding_and_its_file_is_not_checked(tmp_path: Path) -> None:
    findings = eslint_json.to_findings(_CANNED_OUTPUT)
    # The null-ruleId parse error is not a security finding.
    assert all(f.rule_id for f in findings)
    assert len(findings) == 2
    # ESLint did not check a file that it could not parse, so an earlier finding in it is not fixed (#503).
    fake = _FakeCommandRunner(process.CommandResult(exit_code=1, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert result.unchecked_paths == eslint_json.unparsed_paths(_CANNED_OUTPUT) != frozenset()
    assert "could not parse 1 file(s)" in result.message


def test_converter_never_reads_the_source_field() -> None:
    findings = eslint_json.to_findings(_CANNED_OUTPUT)
    for finding in findings:
        assert "SUPERSECRET" not in finding.message
        assert "SUPERSECRET" not in finding.uri


def test_runner_identity() -> None:
    runner = _runner(_FakeCommandRunner())
    assert runner.name == "eslint"
    assert isinstance(runner, base.Runner)


def test_run_converts_output_to_sarif(tmp_path: Path) -> None:
    # ESLint exits 1 when it finds an error, with the JSON on stdout.
    fake = _FakeCommandRunner(process.CommandResult(exit_code=1, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 2
    # The secret from the source field reaches no result.
    assert "SUPERSECRET" not in json.dumps(result.sarif)


def test_run_builds_a_config_locked_command_in_the_target_workdir(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout="[]", stderr=""))
    _runner(fake).run(_context(tmp_path))
    argv = fake.argv
    assert "forepass/eslint:10.16.0" in argv
    # The target config is ignored in favor of the ForePass config. The default
    # inline mode honors the target's eslint-disable comments, per decision D29.
    assert "--no-config-lookup" in argv
    assert "--no-inline-config" not in argv
    assert argv[argv.index("-c") + 1] == "/forepass/eslint.config.mjs"
    assert argv[argv.index("-f") + 1] == "json"
    assert argv[argv.index("--workdir") + 1] == "/scan"
    assert argv[argv.index("--network") + 1] == "none"
    # A self-built image is a local tag, so the runtime never pulls it from a registry.
    assert argv[argv.index("--pull") + 1] == "never"
    # Heavy directories are excluded.
    assert any(a == "**/node_modules/**" for a in argv)


def test_run_skips_with_a_build_hint_when_the_image_is_missing(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(
        process.CommandResult(
            exit_code=125, stdout="",
            stderr="docker: Error response from daemon: No such image: forepass/eslint:10.16.0")
    )
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "build" in result.message.lower()


def test_run_skips_when_the_runtime_is_absent(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(raises=process.CommandNotFoundError("docker not found"))
    assert _runner(fake).run(_context(tmp_path)).status is base.RunnerStatus.SKIPPED


def _argv_in_mode(tmp_path: Path, mode: str) -> list[str]:
    import dataclasses

    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout="[]", stderr=""))
    _runner(fake).run(dataclasses.replace(_context(tmp_path), inline_suppressions=mode))
    return fake.argv


def test_the_default_mode_honors_eslint_disable_comments(tmp_path: Path) -> None:
    assert "--no-inline-config" not in _argv_in_mode(tmp_path, "always")


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_ignores_inline_config(tmp_path: Path, mode: str) -> None:
    assert "--no-inline-config" in _argv_in_mode(tmp_path, mode)

