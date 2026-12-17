# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 13aac082-7740-42f0-84e6-f17eb9838160
# Created: 2026

# COMPONENT: ForePassRuffTests
# PURPOSE: Verifies the Ruff runner and its converter.
# RELATES: [[ForePassRuffRunner]] [[ForePassRuffConverter]]
# FLOW: pytest -> RuffRunner.run with a fake command runner -> RunnerResult

"""Tests for the Ruff runner and its converter.

The canned output matches the real Ruff 0.17.6 JSON shape: a list of records
with code, message, filename, and location. A file that Ruff cannot parse
gives records with the code "invalid-syntax".
"""

import json
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.normalizer import categories
from forepass.runners import base, exclusions
from forepass.runners.code_security import ruff, ruff_json


def _record(code: str, filename: str, row: int, message: str = "m") -> dict:
    return {
        "cell": None,
        "code": code,
        "end_location": {"column": 13, "row": row},
        "filename": filename,
        "fix": None,
        "location": {"column": 12, "row": row},
        "message": message,
        "name": "rule-name",
        "noqa_row": row,
        "severity": "error",
        "url": "https://docs.astral.sh/ruff/rules/rule-name",
    }


_CANNED_OUTPUT = json.dumps(
    [
        _record("F632", "/scan/app.py", 3, "Use `==` to compare constant literals"),
        _record("PLR0124", "/scan/pkg/util.py", 7, "Name compared with itself, consider replacing `x == x`"),
        _record("invalid-syntax", "/scan/broken.py", 1, "Expected `)`, found newline"),
        _record("invalid-syntax", "/scan/broken.py", 2, "Expected a statement"),
    ]
)

_LOCK = tool_lock.loads(
    '[tools.ruff]\nversion = "0.17.6"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/ruff:0.17.6"\n'
)


class _FakeCommandRunner:
    def __init__(self, result: process.CommandResult | None = None, raises: Exception | None = None) -> None:
        self._result = result or process.CommandResult(exit_code=0, stdout="[]", stderr="")
        self._raises = raises
        self.argv: list[str] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.argv = list(args)
        if self._raises is not None:
            raise self._raises
        return self._result


def _context(tmp_path: Path, mode: str = "always") -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=tmp_path, layout=layout, inline_suppressions=mode)


def _runner(command_runner: _FakeCommandRunner) -> ruff.RuffRunner:
    return ruff.RuffRunner(lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=command_runner)


def test_converter_prefixes_each_rule_and_strips_the_mount() -> None:
    findings = ruff_json.to_findings(_CANNED_OUTPUT)
    assert [(f.rule_id, f.uri, f.start_line) for f in findings] == [
        ("ruff.F632", "app.py", 3),
        ("ruff.PLR0124", "pkg/util.py", 7),
    ]


def test_a_pyflakes_rule_is_an_error_and_another_rule_is_a_warning() -> None:
    levels = {f.rule_id: f.level for f in ruff_json.to_findings(_CANNED_OUTPUT)}
    assert levels == {"ruff.F632": "error", "ruff.PLR0124": "warning"}


def test_a_file_that_does_not_parse_is_counted_not_reported() -> None:
    assert ruff_json.unparsed_files(_CANNED_OUTPUT) == 1


@pytest.mark.parametrize("stdout", ["", "not json", "{}", "[1, 2]"])
def test_malformed_output_gives_no_findings(stdout: str) -> None:
    assert ruff_json.to_findings(stdout) == []


def test_run_converts_output_to_sarif(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 2
    assert "could not parse 1 file(s)" in result.message


def test_run_isolates_ruff_from_the_target_settings(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path))
    argv = fake.argv
    image = argv.index("forepass/ruff:0.17.6")
    tool_args = argv[image + 1:]
    assert tool_args[:5] == ["check", "--isolated", "--no-cache", "--exit-zero", "--no-respect-gitignore"]
    assert tool_args[tool_args.index("--select") + 1] == ",".join(ruff.LOGIC_RULES)
    assert tool_args[tool_args.index("--extend-exclude") + 1] == ",".join(exclusions.DEFAULT_EXCLUDE_DIRS)
    assert tool_args[-1] == "/scan"
    assert "--network" in argv and argv[argv.index("--network") + 1] == "none"
    assert any(part.endswith(":/scan:ro") for part in argv)
    assert "--ignore-noqa" not in tool_args


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_ignores_the_noqa_comments(tmp_path: Path, mode: str) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path, mode))
    assert "--ignore-noqa" in fake.argv


def test_a_missing_image_is_a_skip_with_a_build_hint(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=125, stdout="", stderr="Unable to find image 'forepass/ruff:0.17.6'"))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/ruff/build.sh" in result.message


def test_a_nonzero_exit_is_a_failure(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=2, stdout="", stderr="error: bad option"))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "bad option" in result.message


def test_a_missing_runtime_is_a_skip(tmp_path: Path) -> None:
    result = _runner(_FakeCommandRunner(raises=process.CommandNotFoundError("docker"))).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED


def test_each_logic_rule_is_a_rule_code_and_listed_once() -> None:
    assert len(ruff.LOGIC_RULES) == len(set(ruff.LOGIC_RULES)) == 129
    assert all(re.fullmatch(r"[A-Z]+[0-9]+", code) for code in ruff.LOGIC_RULES)


def test_each_ruff_finding_is_category_19() -> None:
    assert categories.CategoryMap().category_of("ruff", "ruff.F632") == "19"


def test_the_image_pins_the_locked_version() -> None:
    root = Path(__file__).resolve().parents[3]
    dockerfile = (root / "containers" / "ruff" / "Dockerfile").read_text(encoding="utf-8")
    lock = tool_lock.load(root / "tools.lock").get("ruff")
    assert f"ruff=={lock.version}" in dockerfile
    assert f'tag="{lock.source}"' in (root / "containers" / "ruff" / "build.sh").read_text(encoding="utf-8")
