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
        self.overlays: dict[str, str] = {}

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.argv = list(args)
        for part in args:
            source, _, rest = part.partition(":")
            if "/scratch/ruff/" in source and rest.endswith(":ro"):
                self.overlays[rest.removesuffix(":ro")] = Path(source).read_text(encoding="utf-8")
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
    assert ruff_json.unparsed_paths(_CANNED_OUTPUT) == frozenset({"broken.py"})


@pytest.mark.parametrize("stdout", ["", "not json", "{}"])
def test_output_that_is_not_ruffs_json_array_is_unreadable(stdout: str) -> None:
    # Ruff writes a JSON array even when it finds nothing, so anything else is not a clean check (#503).
    with pytest.raises(base.UnreadableOutput):
        ruff_json.to_findings(stdout)


def test_records_that_are_not_objects_give_no_findings() -> None:
    assert ruff_json.to_findings("[1, 2]") == []


def test_run_converts_output_to_sarif(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_CANNED_OUTPUT, stderr=""))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 2
    assert "could not parse 1 file(s)" in result.message
    assert result.unchecked_paths == frozenset({"broken.py"})


def test_run_keeps_ruff_offline_with_the_forepass_rule_set(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path))
    argv = fake.argv
    image = argv.index("forepass/ruff:0.17.6")
    tool_args = argv[image + 1:]
    assert tool_args[:4] == ["check", "--no-cache", "--exit-zero", "--no-respect-gitignore"]
    assert tool_args[tool_args.index("--select") + 1] == ",".join(ruff.LOGIC_RULES)
    assert tool_args[tool_args.index("--extend-exclude") + 1] == ",".join(exclusions.DEFAULT_EXCLUDE_DIRS)
    assert tool_args[-1] == "/scan"
    assert "--network" in argv and argv[argv.index("--network") + 1] == "none"
    assert any(part.endswith(":/scan:ro") for part in argv)
    assert "--ignore-noqa" not in tool_args


def test_each_ruff_config_is_replaced_by_one_that_keeps_only_the_python_version(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nrequires-python = ">=3.10"\n[tool.ruff.lint]\nignore = ["F632"]\n', encoding="utf-8"
    )
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "ruff.toml").write_text('target-version = "py312"\nexclude = ["gen"]\n', encoding="utf-8")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "pyproject.toml").write_text("not = toml = at all\n", encoding="utf-8")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "ruff.toml").write_text("ignore = ['F']\n", encoding="utf-8")
    fake = _FakeCommandRunner()
    context = _context(tmp_path)
    result = _runner(fake).run(context)
    assert fake.overlays == {
        "/scan/pyproject.toml": '[tool.ruff]\ntarget-version = "py310"\n',
        "/scan/svc/ruff.toml": 'target-version = "py312"\n',
        "/scan/docs/pyproject.toml": "",
    }
    assert "checked 2 folder(s) for the Python version that each declares" in result.message
    assert not (context.layout.run_dir / "scratch").exists()


def test_a_linked_ruff_config_gets_its_copy_over_the_file_it_points_to(tmp_path: Path) -> None:
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / "base.toml").write_text('[lint]\nper-file-ignores = {"*" = ["PLR0124"]}\n',
                                                    encoding="utf-8")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "ruff.toml").symlink_to("../configs/base.toml")
    outside = tmp_path.parent / f"{tmp_path.name}-outside.toml"
    outside.write_text("ignore = ['F']\n", encoding="utf-8")
    (tmp_path / "app2").mkdir()
    (tmp_path / "app2" / "ruff.toml").symlink_to(outside)
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path))
    assert fake.overlays == {"/scan/configs/base.toml": ""}


def test_syntax_that_the_declared_version_does_not_have_is_a_finding() -> None:
    stdout = json.dumps(
        [
            {"code": "invalid-syntax", "filename": "/scan/a.py", "location": {"row": 2, "column": 5},
             "message": "Cannot use `match` statement on Python 3.9 (syntax was added in Python 3.10)"},
            {"code": "invalid-syntax", "filename": "/scan/b.py", "location": {"row": 1, "column": 1},
             "message": "Expected an expression"},
        ]
    )
    (finding,) = ruff_json.to_findings(stdout)
    assert (finding.rule_id, finding.uri, finding.start_line, finding.level) == (
        "ruff.unsupported-syntax", "a.py", 2, "error")
    assert finding.message.startswith("Cannot use `match` statement on Python 3.9")
    assert ruff_json.unparsed_files(stdout) == 1


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_ignores_the_noqa_comments(tmp_path: Path, mode: str) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path, mode))
    assert "--ignore-noqa" in fake.argv


def test_a_missing_image_is_a_skip_with_a_build_hint(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(
        process.CommandResult(exit_code=125, stdout="", stderr="Unable to find image 'forepass/ruff:0.17.6'"))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/ruff/build.sh" in result.message


def test_a_nonzero_exit_is_a_failure(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=2, stdout="", stderr="error: bad option"))
    result = _runner(fake).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "bad option" not in result.message and "exited with status" in result.message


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
    # The image's requirements pin Ruff by version and hash (#319).
    requirements = (root / "containers" / "ruff" / "requirements.txt").read_text(encoding="utf-8")
    lock = tool_lock.load(root / "tools.lock").get("ruff")
    assert f"ruff=={lock.version} \\" in requirements
    assert f'tag="{lock.source}"' in (root / "containers" / "ruff" / "build.sh").read_text(encoding="utf-8")
