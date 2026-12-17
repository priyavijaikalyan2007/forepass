# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6f3ecdc6-46a3-4e56-a3e5-218423824894
# Created: 2026

# COMPONENT: ForePassDclintTests
# PURPOSE: Verifies the dclint runner, its rule set, its converter, and its strict-mode copy.
# RELATES: [[ForePassDclintRunner]]
# FLOW: pytest -> DclintRunner.run with a fake command runner -> RunnerResult

"""Tests for the dclint runner.

The canned output has the shape of the real JSON of dclint 3.1.0.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, suppression_comments
from forepass.runners.code_security import dclint

_DIGEST = "sha256:dd6e0faa9fa8856a643a1e55476077d555b8e9c946cc481f8fbee203662c3e77"
_LOCK = tool_lock.loads(
    f'[tools.dclint]\nversion = "3.1.0"\ndigest = "{_DIGEST}"\nlicense_class = "A"\n'
    f'source = "zavoloklom/dclint@{_DIGEST}"\n'
)
_COMPOSE = 'version: "3.8"\nservices:\n  web:\n    image: nginx\n  api:\n    image: a:latest # dclint disable-line\n'


def _message(rule: str, line: int, kind: str = "error") -> dict:
    return {"rule": rule, "type": kind, "message": f"{rule} message", "line": line, "column": 1}


_OUTPUT = json.dumps(
    [
        {
            "filePath": "src/compose.yaml",
            "messages": [
                _message("no-version-field", 1, "warning"),
                _message("service-image-require-explicit-tag", 4),
                _message("services-alphabetical-order", 2, "warning"),
            ],
        }
    ]
)


class _FakeCommandRunner:
    """Records each command, and the scratch copy, which the runner removes after the scan."""

    def __init__(self, stdout: str = _OUTPUT, exit_code: int = 1, stderr: str = "") -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self.calls: list[list[str]] = []
        self.copies: dict[str, str] = {}

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        source = next(item.split(":")[0] for item in args if item.endswith(":/scan:ro"))
        for path in Path(source).rglob("*.yaml"):
            self.copies[path.name] = path.read_text(encoding="utf-8")
        return self._result


def _run(tmp_path: Path, fake: _FakeCommandRunner, mode: str = "always") -> base.RunnerResult:
    target = tmp_path / "t"
    target.mkdir(exist_ok=True)
    (target / "compose.yaml").write_text(_COMPOSE, encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout, inline_suppressions=mode, scope=scan_scope.ScanScope())
    return dclint.DclintRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(context)


def test_only_the_two_rules_that_no_other_runner_covers_are_on() -> None:
    assert {rule for rule, level in dclint.DCLINT_RULES.items() if level} == {
        "no-version-field",
        "service-image-require-explicit-tag",
    }


def test_the_run_is_offline_on_a_copy_with_the_forepass_config_only(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.RAN
    (argv,) = fake.calls
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("-c") + 1] == "/forepass-inputs/dclint.json"
    assert "src/compose.yaml" in argv
    config = json.loads((tmp_path / "out" / "run-1" / "scan-inputs" / "dclint.json").read_text(encoding="utf-8"))
    assert config == {"rules": dclint.DCLINT_RULES}
    assert "# dclint disable-line" in fake.copies["compose.yaml"]
    assert not (tmp_path / "out" / "run-1" / "scratch" / "dclint").exists()


def test_a_strict_mode_scans_a_copy_without_the_comments(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _run(tmp_path, fake, mode="never")
    assert "dclint" not in fake.copies["compose.yaml"]
    assert fake.copies["compose.yaml"].count("\n") == _COMPOSE.count("\n")


def test_the_findings_keep_only_the_chosen_rules_with_their_rows(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner())
    found = {(item["ruleId"], item["level"]) for item in result.sarif["runs"][0]["results"]}
    assert found == {("dclint.no-version-field", "note"), ("dclint.service-image-require-explicit-tag", "error")}
    category_map = categories.CategoryMap()
    assert category_map.category_of("dclint", "dclint.service-image-require-explicit-tag") == "2"
    assert category_map.category_of("dclint", "dclint.no-version-field") == "6"


def test_output_that_is_not_json_fails(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(stdout="boom", exit_code=2, stderr="crash"))
    assert result.status is base.RunnerStatus.FAILED


def test_a_dclint_comment_and_config_file_are_suppressions() -> None:
    hits = list(suppression_comments.scan_lines(["    image: a:latest # dclint disable-line", "# dclint disable-file"]))
    assert [(hit.tool, hit.marker, hit.has_reason) for hit in hits] == [
        ("dclint", "dclint disable-line", False),
        ("dclint", "dclint disable-file", False),
    ]
    assert suppression_comments._SUPPRESSION_FILES[".dclintrc"] == "dclint"
