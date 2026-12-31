# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d7f5b3f0-ebb5-40e9-9df5-8892ffa666ba
# Created: 2026

# COMPONENT: ForePassSqlfluffTests
# PURPOSE: Verifies the SQLFluff runner, its converter, and its settings copies.
# RELATES: [[ForePassSqlfluffRunner]] [[ForePassSqlfluffConverter]] [[ForePassToolSettings]]
# FLOW: pytest -> SqlfluffRunner.run with a fake command runner -> RunnerResult

"""Tests for the SQLFluff runner and its converter.

The canned output has the shape of real SQLFluff 4.6.0 JSON output: a list of
records with a filepath and a list of violations.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, tool_settings
from forepass.runners.code_security import sqlfluff, sqlfluff_json

_DIGEST = "sha256:1b2922dfbca4b62ab7a560af69e9691abb2c120edd2832d724370bae18451dfa"
_IMAGE = f"sqlfluff/sqlfluff@{_DIGEST}"


def _violation(code: str, line: int, description: str = "d") -> dict:
    return {"code": code, "start_line_no": line, "start_line_pos": 1, "description": description, "name": "x"}


_CANNED_OUTPUT = json.dumps(
    [
        {"filepath": "src/db/logic.sql", "violations": [
            _violation("CV05", 5, 'Comparisons with NULL should use "IS" or "IS NOT".'),
            _violation("AM09", 4),
            _violation("ST03", 10),
        ]},
        {"filepath": "src/db/broken.sql", "violations": [_violation("PRS", 2, "Found unparsable section")]},
        {"filepath": "src/db/clean.sql", "violations": []},
    ]
)

_LOCK = tool_lock.loads(
    f'[tools.sqlfluff]\nversion = "4.6.0"\ndigest = "{_DIGEST}"\nlicense_class = "A"\nsource = "{_IMAGE}"\n'
)


class _FakeCommandRunner:
    """Records the command and the scratch files, which the runner removes after the scan."""

    def __init__(self, stdout: str = "[]", exit_code: int = 0, stderr: str = "",
                 raises: Exception | None = None) -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self._raises = raises
        self.argv: list[str] = []
        self.copies: dict[str, str] = {}

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.argv = list(args)
        workdir = Path(next(part for part in args if part.endswith(":/work:ro")).rsplit(":/work:ro", 1)[0])
        self.copies = {
            path.relative_to(workdir).as_posix(): path.read_text(encoding="utf-8")
            for path in workdir.rglob("*")
            if path.is_file()
        }
        if self._raises is not None:
            raise self._raises
        return self._result


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "db").mkdir(parents=True)
    (target / "legacy").mkdir()
    (target / "node_modules" / "x").mkdir(parents=True)
    (target / "db" / "logic.sql").write_text("SELECT id FROM users WHERE email = NULL;  -- noqa: CV05\n",
                                             encoding="utf-8")
    (target / "db" / "directive.sql").write_text(
        "-- sqlfluff:exclude_rules:AM09\n-- sqlfluff:dialect:postgres\nSELECT id FROM t LIMIT 1;\n", encoding="utf-8"
    )
    (target / "legacy" / "old.SQL").write_text("SELECT TOP 1 id FROM t;\n", encoding="utf-8")
    (target / "node_modules" / "x" / "vendored.sql").write_text("SELECT 1;\n", encoding="utf-8")
    (target / ".sqlfluff").write_text("[sqlfluff]\ndialect = postgres\ntemplater = jinja\nexclude_rules = CV05\n",
                                      encoding="utf-8")
    (target / "legacy" / ".sqlfluff").write_text("[sqlfluff]\ndialect = tsql\n", encoding="utf-8")
    (target / "setup.cfg").write_text("[flake8]\nignore = E1\n", encoding="utf-8")
    (target / ".sqlfluffignore").write_text("db/\n", encoding="utf-8")
    return target


def _context(target: Path, tmp_path: Path, mode: str = "always") -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, inline_suppressions=mode, scope=scan_scope.ScanScope())


def _runner(fake: _FakeCommandRunner, raw: dict | None = None) -> sqlfluff.SqlfluffRunner:
    return sqlfluff.SqlfluffRunner(lock=_LOCK, config=configuration.Configuration(raw=raw or {}), command_runner=fake)


def _category(rule_id: str) -> str | None:
    return categories.CategoryMap().category_of("sqlfluff", rule_id)


def test_converter_names_each_rule_and_leaves_out_parse_failures() -> None:
    findings = sqlfluff_json.to_findings(_CANNED_OUTPUT, path_prefix="src/")
    assert [(f.rule_id, f.uri, f.start_line, f.level) for f in findings] == [
        ("sqlfluff.CV05", "db/logic.sql", 5, "error"),
        ("sqlfluff.AM09", "db/logic.sql", 4, "warning"),
        ("sqlfluff.ST03", "db/logic.sql", 10, "warning"),
    ]
    assert sqlfluff_json.unparsed_files(_CANNED_OUTPUT) == 1
    assert sqlfluff_json.unparsed_paths(_CANNED_OUTPUT, "src/") == frozenset({"db/broken.sql"})


def test_a_redundancy_rule_is_a_note_by_default() -> None:
    levels = {f.rule_id: f.level for f in sqlfluff_json.to_findings(_CANNED_OUTPUT, category_of=_category)}
    assert levels["sqlfluff.ST03"] == "note"
    assert levels["sqlfluff.AM09"] == "warning"


@pytest.mark.parametrize(("rule", "category"), [
    ("sqlfluff.CV05", "19"), ("sqlfluff.AM09", "19"), ("sqlfluff.AM01", "6"), ("sqlfluff.ST03", "6"),
])
def test_each_rule_maps_to_its_category(rule: str, category: str) -> None:
    assert _category(rule) == category


@pytest.mark.parametrize("stdout", [
    "", "not json", "{}", "[1]", '[{"filepath": "a.sql", "violations": [{"code": 5}]}]',
])
def test_malformed_output_gives_no_findings(stdout: str) -> None:
    assert sqlfluff_json.to_findings(stdout) == []


def test_the_walk_finds_the_sql_files_in_scope(tmp_path: Path) -> None:
    assert sqlfluff.sql_files(_target(tmp_path), scan_scope.ScanScope()) == [
        "db/directive.sql", "db/logic.sql", "legacy/old.SQL",
    ]


def test_run_scans_a_copy_offline_with_the_forepass_rules(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(stdout=_CANNED_OUTPUT)
    context = _context(_target(tmp_path), tmp_path)
    result = _runner(fake).run(context)
    assert result.status is base.RunnerStatus.RAN
    assert "checked 3 SQL file(s) and reported 3 finding(s)" in result.message
    assert "could not parse part of 1 file(s)" in result.message
    argv = fake.argv
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--workdir") + 1] == "/work"
    tool_args = argv[argv.index(_IMAGE) + 1:]
    rules = sorted(categories.SQLFLUFF_LOGIC_RULES | categories.SQLFLUFF_MAINTAINABILITY_RULES)
    assert tool_args[tool_args.index("--rules") + 1] == ",".join(rules)
    assert "--disable-noqa" not in tool_args
    assert tool_args[-3:] == ["src/db/directive.sql", "src/db/logic.sql", "src/legacy/old.SQL"]
    assert not (context.layout.run_dir / "scratch").exists()


def test_the_settings_reach_sqlfluff_only_as_kept_copies(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _runner(fake, {"sql_dialect": "mysql"}).run(_context(_target(tmp_path), tmp_path))
    assert fake.copies[".sqlfluff"] == sqlfluff.default_config("mysql")
    assert fake.copies["src/.sqlfluff"] == "[sqlfluff]\ndialect = postgres\n"
    assert fake.copies["src/legacy/.sqlfluff"] == "[sqlfluff]\ndialect = tsql\n"
    assert "src/setup.cfg" not in fake.copies
    assert "src/.sqlfluffignore" not in fake.copies
    assert "used the SQLFluff settings of .sqlfluff, legacy/.sqlfluff" in result.message


def test_the_default_mode_keeps_the_comments_and_directives(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert fake.copies["src/db/directive.sql"].startswith("-- sqlfluff:exclude_rules:AM09\n")


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_turns_off_noqa_and_removes_the_hiding_directives(tmp_path: Path, mode: str) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(_target(tmp_path), tmp_path, mode))
    assert "--disable-noqa" in fake.argv
    assert fake.copies["src/db/directive.sql"] == "--\n-- sqlfluff:dialect:postgres\nSELECT id FROM t LIMIT 1;\n"


def test_each_directive_but_the_dialect_is_removed_in_a_strict_mode() -> None:
    text = ("-- sqlfluff:disable_noqa:False\n-- sqlfluff:large_file_skip_char_limit:1\n-- sqlfluff:dialect:tsql\n"
            "SELECT 1;\n")
    assert sqlfluff.strip_directives(text) == "--\n--\n-- sqlfluff:dialect:tsql\nSELECT 1;\n"


def test_the_root_placeholder_templater_moves_to_the_top(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / ".sqlfluff").write_text(
        "[sqlfluff]\ndialect = postgres\ntemplater = placeholder\n[sqlfluff:templater:placeholder]\n"
        "param_style = colon\nparam_regex = (\nuser_id = 7\n",
        encoding="utf-8",
    )
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(target, tmp_path))
    assert fake.copies[".sqlfluff"] == sqlfluff.default_config(
        "postgres", "templater = placeholder\n\n[sqlfluff:templater:placeholder]\nparam_style = colon\nuser_id = 7\n"
    )


def test_an_unknown_param_style_keeps_the_raw_templater() -> None:
    content, review = tool_settings.sqlfluff_config(
        ".sqlfluff", "[sqlfluff]\ntemplater = placeholder\n[sqlfluff:templater:placeholder]\nparam_style = nosuch\n"
    )
    assert content == "[sqlfluff]\n"
    assert review.kept == ()


def test_settings_that_sqlfluff_rejects_fall_back_to_the_defaults(tmp_path: Path) -> None:
    calls: list[dict[str, str]] = []

    class _Rejecting(_FakeCommandRunner):
        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            super().run(args, timeout=timeout)
            calls.append(dict(self.copies))
            if len(calls) == 1:
                return process.CommandResult(exit_code=2, stdout="", stderr="config error")
            return process.CommandResult(exit_code=0, stdout="[]", stderr="")

    rejecting = _Rejecting()
    mounts: list[str] = []
    original = rejecting.run

    def run(args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        mounts.append(next(part for part in args if part.endswith(":/work:ro")))
        return original(args, timeout=timeout)

    rejecting.run = run  # type: ignore[method-assign]
    context = _context(_target(tmp_path), tmp_path)
    result = _runner(rejecting).run(context)
    assert result.status is base.RunnerStatus.RAN
    assert "src/legacy/.sqlfluff" in calls[0]
    assert "src/legacy/.sqlfluff" not in calls[1]
    # A container can see a folder made again at the same path as empty, so the second scan reads a new folder (#533).
    assert len(mounts) == 2 and mounts[0] != mounts[1]
    assert not (context.layout.run_dir / "scratch").exists()
    assert "rejected the target's SQLFluff settings, so it ran with the ForePass defaults" in result.message


def test_a_placeholder_templater_is_kept_and_jinja_is_dropped() -> None:
    content, review = tool_settings.sqlfluff_config(
        "pyproject.toml",
        '[tool.sqlfluff.core]\ndialect = "postgres"\ntemplater = "placeholder"\nrules = "CV05"\n'
        '[tool.sqlfluff.templater.placeholder]\nparam_style = "colon"\n',
    )
    assert content == ('[tool.sqlfluff.core]\ndialect = "postgres"\ntemplater = "placeholder"\n'
                       '[tool.sqlfluff.templater.placeholder]\n"param_style" = "colon"\n')
    assert review == tool_settings.Review("sqlfluff", kept=("dialect", "templater"), hiding=("rules",))
    content, _ = tool_settings.sqlfluff_config(".sqlfluff", "[sqlfluff]\ndialect = nosuch\ntemplater = jinja\n")
    assert content == "[sqlfluff]\n"


def test_an_unknown_dialect_setting_is_a_failure(tmp_path: Path) -> None:
    result = _runner(_FakeCommandRunner(), {"sql_dialect": "cobol"}).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "'cobol'" in result.message


def test_a_target_with_no_sql_is_a_skip(tmp_path: Path) -> None:
    target = tmp_path / "empty"
    target.mkdir()
    result = _runner(_FakeCommandRunner()).run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "no SQL file" in result.message


def test_a_missing_image_is_a_skip_with_a_pull_hint(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(stdout="", exit_code=125, stderr="Unable to find image")
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert f"docker pull {_IMAGE}" in result.message


def test_a_bad_exit_is_a_failure(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(stdout="", exit_code=2, stderr="User Error: bad option")
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "bad option" not in result.message and "exited with status" in result.message


def test_the_lock_pins_the_image_by_digest() -> None:
    root = Path(__file__).resolve().parents[3]
    lock = tool_lock.load(root / "tools.lock").get("sqlfluff")
    assert lock.version == "4.6.0"
    assert lock.source == f"sqlfluff/sqlfluff@{lock.digest}"
