# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: cc00da83-ff47-44f0-bdf4-f8ccd6fdeee4
# Created: 2026

# COMPONENT: ForePassPlpgsqlCheckTests
# PURPOSE: Verifies the plpgsql_check runner, its converter, and its settings.
# RELATES: [[ForePassPlpgsqlCheckRunner]] [[ForePassPlpgsqlCheckConverter]] [[ForePassConfiguration]]
# FLOW: pytest -> PlpgsqlCheckRunner.run with a fake command runner -> RunnerResult

"""Tests for the plpgsql_check runner and its converter.

The canned container output has the shape of a real run of plpgsql_check
2.12.1 on PostgreSQL 17: marked lines, and one JSON line from the check.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, masking, output_layout, process, tool_lock
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, suppression_comments
from forepass.runners.code_security import plpgsql_check, plpgsql_check_report

_BASE_ID = "ac08538c6f8b9904c33c8224c5e5706dbe760aca29db1d096972b4052c22a75d"
_LOCK = tool_lock.loads(
    '[tools.plpgsql_check]\nversion = "2.12.1"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/plpgsql-check:2.12.1"\n'
)

_FUNCTIONS_SQL = """-- Functions.
CREATE OR REPLACE FUNCTION f_unknown_col(p_id int) RETURNS text
LANGUAGE plpgsql AS $$
DECLARE
  v text;
  unused_v int;
BEGIN
  SELECT emial INTO v FROM users WHERE id = p_id;
  RETURN v;
END;
$$;
"""

_BODY = ("\nDECLARE\n  v text;\n  unused_v int;\nBEGIN\n  SELECT emial INTO v FROM users WHERE id = p_id;\n"
         "  RETURN v;\nEND;\n")


def _function(**fields: object) -> dict:
    record = {"schema": "public", "name": "f_unknown_col", "args": "p_id integer", "kind": "f", "prosrc": _BODY}
    record.update({"tables": 0, "issues": [], "error": None})
    record.update(fields)
    return record


def _issue(message: str, level: str = "error", lineno: int | None = 6, **fields: object) -> dict:
    record = {"lineno": lineno, "message": message, "level": level, "sqlstate": "42703", "position": 8}
    record.update(fields)
    return record


def _output(functions: list[dict], applied: Sequence[str] = ("@@apply\t1\t0\t", "@@apply\t2\t0\t")) -> str:
    return "\n".join([*applied, f"@@check\t{json.dumps(functions)}"]) + "\n"


class _FakeCommandRunner:
    """Answers the two image checks, then the container run, and records each command."""

    def __init__(self, stdout: str = "", *, base_present: bool = True, built: bool = True) -> None:
        self._stdout = stdout
        self._base_present = base_present
        self._built = built
        self.calls: list[list[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        argv = list(args)
        self.calls.append(argv)
        if argv[1:3] == ["image", "inspect"]:
            present = self._built if argv[-1].startswith("forepass/") else self._base_present
            if not present:
                return process.CommandResult(exit_code=1, stdout="", stderr="Error: No such image")
            return process.CommandResult(exit_code=0, stdout=f"sha256:{_BASE_ID}\n", stderr="")
        return process.CommandResult(exit_code=0, stdout=self._stdout, stderr="")


def _target(tmp_path: Path, order: str = "db/001.sql\ndb/002.sql\n") -> Path:
    target = tmp_path / "target"
    (target / "db").mkdir(parents=True)
    (target / "db" / "001.sql").write_text("CREATE TABLE users (id int, email text);\n", encoding="utf-8")
    (target / "db" / "002.sql").write_text(_FUNCTIONS_SQL, encoding="utf-8")
    (target / "order.txt").write_text(order, encoding="utf-8")
    return target


def _context(target: Path, tmp_path: Path, mode: str = "always") -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, inline_suppressions=mode, scope=scan_scope.ScanScope())


def _runner(fake: _FakeCommandRunner, **raw: object) -> plpgsql_check.PlpgsqlCheckRunner:
    settings = {"sql_schema_order": "order.txt", **raw}
    return plpgsql_check.PlpgsqlCheckRunner(
        lock=_LOCK, config=configuration.Configuration(raw=settings), command_runner=fake
    )


# The settings.


def test_the_postgres_image_defaults_to_postgres_17_and_takes_a_name() -> None:
    assert configuration.Configuration(raw={}).postgres_image() == "postgres:17"
    config = configuration.Configuration(raw={"postgres_image": "pgvector/pgvector:pg17"})
    assert config.postgres_image() == "pgvector/pgvector:pg17"


@pytest.mark.parametrize("value", ["", "-rm", "a b", 3, "image;rm"])
def test_a_postgres_image_that_is_not_an_image_name_is_refused(value: object) -> None:
    with pytest.raises(ForePassError, match="postgres_image"):
        configuration.Configuration(raw={"postgres_image": value}).postgres_image()


def test_the_schema_settings_are_a_relative_path_and_a_command() -> None:
    config = configuration.Configuration(raw={"sql_schema_order": "./db/order.txt", "sql_schema_command": " make db "})
    assert config.sql_schema_order() == "db/order.txt"
    assert config.sql_schema_command() == "make db"
    with pytest.raises(ForePassError, match="not a path inside the target"):
        configuration.Configuration(raw={"sql_schema_order": "../order.txt"}).sql_schema_order()
    with pytest.raises(ForePassError, match="sql_schema_command"):
        configuration.Configuration(raw={"sql_schema_command": "  "}).sql_schema_command()


@pytest.mark.parametrize("key", ["sql_schema_order", "sql_schema_command"])
@pytest.mark.parametrize("layer", [configuration.Layer.GLOBAL, configuration.Layer.FOLDER])
def test_the_schema_settings_belong_to_the_per_target_file_only(key: str, layer: configuration.Layer) -> None:
    with pytest.raises(ForePassError, match="Only the per-target file may set it"):
        configuration.merge_layers([(layer, {key: "x"})])
    assert configuration.merge_layers([(configuration.Layer.TARGET, {key: "x"})]) == {key: "x"}


# The order file.


def test_the_order_file_lists_paths_and_skips_comments(tmp_path: Path) -> None:
    target = _target(tmp_path, "# Apply in this order.\n\n./db/001.sql\ndb/002.sql\n")
    assert plpgsql_check.read_order_file(target, "order.txt") == ["db/001.sql", "db/002.sql"]


@pytest.mark.parametrize("entry", ["/etc/passwd", "../outside.sql", "db/missing.sql", "db"])
def test_an_order_file_entry_outside_the_target_or_missing_is_refused(tmp_path: Path, entry: str) -> None:
    target = _target(tmp_path, f"db/001.sql\n{entry}\n")
    with pytest.raises(ForePassError, match=r"Line 2 of order\.txt"):
        plpgsql_check.read_order_file(target, "order.txt")


def test_an_empty_or_missing_order_file_is_refused(tmp_path: Path) -> None:
    target = _target(tmp_path, "# nothing\n")
    with pytest.raises(ForePassError, match="lists no schema file"):
        plpgsql_check.read_order_file(target, "order.txt")
    with pytest.raises(ForePassError, match="not a readable file"):
        plpgsql_check.read_order_file(target, "none.txt")


# The runner.


def test_a_target_without_a_plpgsql_function_or_a_setting_skips(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / "db" / "002.sql").write_text("SELECT 1;\n", encoding="utf-8")
    runner = plpgsql_check.PlpgsqlCheckRunner(
        lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=_FakeCommandRunner()
    )
    result = runner.run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "no SQL file that defines a PL/pgSQL function" in result.message


def test_a_set_schema_setting_runs_without_a_plpgsql_file(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / "db" / "002.sql").write_text("SELECT 1;\n", encoding="utf-8")
    fake = _FakeCommandRunner(_output([_function()]))
    result = _runner(fake).run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.RAN


def test_without_an_order_or_a_command_the_runner_skips_and_says_how(tmp_path: Path) -> None:
    target = _target(tmp_path)
    fake = _FakeCommandRunner()
    runner = plpgsql_check.PlpgsqlCheckRunner(lock=_LOCK, config=configuration.Configuration(raw={}),
                                              command_runner=fake)
    result = runner.run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "Set sql_schema_order or sql_schema_command" in result.message
    assert fake.calls == []
    assert base.awaits_setting(result)


def test_the_setting_plpgsql_check_false_disables_the_check(tmp_path: Path) -> None:
    # The user's written choice, so the skip gives no exit status 4 (#518), even with a schema order set.
    fake = _FakeCommandRunner()
    result = _runner(fake, plpgsql_check=False).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED and result.declined and not base.awaits_setting(result)
    assert "plpgsql_check = false" in result.message and fake.calls == []


def test_both_an_order_and_a_command_fail(tmp_path: Path) -> None:
    result = _runner(_FakeCommandRunner(), sql_schema_command="make db").run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "Set only one" in result.message


def test_a_missing_base_image_is_never_pulled(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(base_present=False)
    result = _runner(fake, postgres_image="pgvector/pgvector:pg17").run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "never pulls it" in result.message
    assert "containers/plpgsql_check/build.sh pgvector/pgvector:pg17" in result.message
    assert all(call[1:3] == ["image", "inspect"] for call in fake.calls)


def test_an_image_not_built_on_the_base_says_how_to_build_it(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(built=False)
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "is not built" in result.message
    assert fake.calls[1][-1] == f"forepass/plpgsql-check:2.12.1-{_BASE_ID[:12]}"


def test_the_container_is_hardened_offline_and_runs_as_postgres(tmp_path: Path) -> None:
    target = _target(tmp_path)
    fake = _FakeCommandRunner(_output([_function()]))
    result = _runner(fake).run(_context(target, tmp_path, mode="never"))
    assert result.status is base.RunnerStatus.RAN
    argv = fake.calls[-1]
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--user") + 1] == "postgres"
    assert argv[argv.index("--pull") + 1] == "never"
    # timeout is the first process, so the container stops itself before the run's limit.
    assert argv[argv.index("--entrypoint") + 1] == "timeout"
    image = argv.index(f"forepass/plpgsql-check:2.12.1-{_BASE_ID[:12]}")
    assert argv[image + 1 : image + 4] == ["-s", "KILL", "1700"]
    assert "--read-only" in argv and "no-new-privileges" in argv
    assert f"{target.resolve()}:/scan:ro" in argv
    assert argv[argv.index("sh", argv.index("-c")) + 1 :] == [
        "order",
        "",
        "/forepass-inputs/plpgsql-schema-order.txt",
        "false",
    ]
    inputs = tmp_path / "out" / "run-1" / "scan-inputs"
    assert (inputs / "plpgsql-schema-order.txt").read_text(encoding="utf-8") == "db/001.sql\ndb/002.sql\n"
    assert (inputs / "plpgsql-check.sql").read_text(encoding="utf-8") == plpgsql_check.CHECK_SQL


def test_the_mode_always_honors_the_comment_options(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(_output([_function()]))
    _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert fake.calls[-1][-1] == "true"
    assert "honor boolean := current_setting('forepass.honor_comments')::boolean" in plpgsql_check.CHECK_SQL
    assert "use_incomment_options => $4" in plpgsql_check.CHECK_SQL
    assert "session_replication_role = replica" in plpgsql_check.CHECK_SQL
    assert "CREATE EXTENSION plpgsql_check SCHEMA forepass_check" in plpgsql_check.CHECK_SQL
    assert "%I.plpgsql_check_function_tb" in plpgsql_check.CHECK_SQL
    assert "NOT LIKE 'pg\\_%'" in plpgsql_check.CHECK_SQL


def test_the_command_mode_passes_the_command(tmp_path: Path) -> None:
    target = _target(tmp_path)
    fake = _FakeCommandRunner("@@command\t0\t\n" + f"@@check\t{json.dumps([])}\n")
    runner = plpgsql_check.PlpgsqlCheckRunner(
        lock=_LOCK,
        config=configuration.Configuration(raw={"sql_schema_command": "bash scripts/apply-schema.sh"}),
        command_runner=fake,
    )
    result = runner.run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert fake.calls[-1][-4:-2] == ["command", "bash scripts/apply-schema.sh"]
    assert "The schema command succeeded." in result.message


def test_a_finding_points_at_the_line_in_the_file(tmp_path: Path) -> None:
    target = _target(tmp_path)
    function = _function(
        issues=[_issue('column "emial" does not exist'),
                _issue('unused variable "unused_v"', "warning", 4, sqlstate="00000")]
    )
    result = _runner(_FakeCommandRunner(_output([function]))).run(_context(target, tmp_path))
    results = result.sarif["runs"][0]["results"]
    located = {(item["ruleId"], item["locations"][0]["physicalLocation"]["region"]["startLine"]) for item in results}
    assert located == {("plpgsql_check.undefined-column", 8), ("plpgsql_check.unused-variable", 6)}
    levels = {item["ruleId"]: item["level"] for item in results}
    assert levels == {"plpgsql_check.undefined-column": "error", "plpgsql_check.unused-variable": "note"}
    assert "checked 1 PL/pgSQL function(s)" in result.message and "2 of 2 schema file(s) applied" in result.message


def test_a_failed_start_or_a_missing_extension_fails(tmp_path: Path) -> None:
    target = _target(tmp_path)
    result = _runner(_FakeCommandRunner("@@fail\textension\tcould not open extension control file\n")).run(
        _context(target, tmp_path)
    )
    assert result.status is base.RunnerStatus.FAILED
    assert "has no plpgsql_check extension" in result.message
    result = _runner(_FakeCommandRunner("@@fail\tinitdb\tno space\n")).run(_context(target, tmp_path))
    assert "at the step initdb." in result.message and "no space" not in result.message
    result = _runner(_FakeCommandRunner("@@fail\tcheck\tboom\n")).run(_context(target, tmp_path))
    assert result.message == "plpgsql_check did not finish its check."
    result = _runner(_FakeCommandRunner("")).run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.FAILED


# The converter.


def test_the_parser_reads_only_marked_lines() -> None:
    output = plpgsql_check_report.parse(
        "noise\n@@apply\t1\t3\tpsql:/scan/a.sql:4: ERROR:  boom\n@@apply\tx\t0\t\n@@check\t[{\"name\": \"f\"}]\n"
    )
    assert output.applied == (plpgsql_check_report.Applied(1, 3, "psql:/scan/a.sql:4: ERROR:  boom"),)
    assert output.checked and output.functions == ({"name": "f"},)
    assert not plpgsql_check_report.parse("@@check\tnot json\n").checked


@pytest.mark.parametrize(
    ("message", "level", "sqlstate", "rule"),
    [
        ("column u.emial does not exist", "error", "42703", "plpgsql_check.undefined-column"),
        ("function no_such_helper(integer, unknown) does not exist", "error", "42883",
         "plpgsql_check.undefined-function"),
        ("operator does not exist: text > integer", "error", "42883", "plpgsql_check.undefined-function"),
        ('record "new" has no field "emails"', "error", "42703", "plpgsql_check.undefined-column"),
        ("control reached end of function without RETURN", "warning extra", "2F005",
         "plpgsql_check.function-executed-no-return-statement"),
        ("odd", "error", "XX999", "plpgsql_check.sqlstate-xx"),
        ('unused variable "unused_v"', "warning", "00000", "plpgsql_check.unused-variable"),
        ("unreachable code", "warning extra", "00000", "plpgsql_check.unreachable-code"),
        ("text type variable is not sanitized", "security", "00000",
         "plpgsql_check.security-text-type-variable-is-not-sanitized"),
    ],
)
def test_a_rule_is_the_error_condition_or_the_warning_without_its_names(
    message: str, level: str, sqlstate: str, rule: str
) -> None:
    assert plpgsql_check_report.rule_slug(message, level, sqlstate) == rule


def test_a_key_shaped_value_is_masked_and_a_file_name_stays() -> None:
    text = ("seed failed for AKIAZ7Q4KX2M9TPLWR3N in 20261022_0001_rbac_rows.sql,"
            " id 3f2b1c4d-aaaa-bbbb-cccc-1234567890ab")
    masked = masking.mask_secrets(text)
    assert "AKIAZ7Q4KX2M9TPLWR3N" not in masked and "[masked]" in masked
    assert "20261022_0001_rbac_rows.sql" in masked and "3f2b1c4d-aaaa-bbbb-cccc-1234567890ab" in masked


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("matching: {languageVersion=25}", "matching: {languageVersion=25}"),
        ("API_KEY=AKIAZ7Q4KX2M9TPLWR3N", "API_KEY=[masked]"),
        ("token dGVzdHRva2VuMTIzNDU2Nzg5MA==", "token [masked]"),
        # A value shorter than 16 characters is still masked, as the old rule masked the whole run.
        ("password=Xk92mPq7Lw3", "password=[masked]"),
        ("https://repo.example/x?token=abc123def4567", "https://repo.example/x?token=[masked]"),
        ("key2=abcdefghijklmnop", "[masked]=[masked]"),
        ("otp=123456789012345", "otp=[masked]"),
    ],
)
def test_a_name_and_value_split_at_an_inner_equals_sign_and_never_show_more(text: str, shown: str) -> None:
    assert masking.mask_secrets(text) == shown


def test_the_error_text_of_a_schema_file_is_not_repeated() -> None:
    # A masked value could still be private, so the note repeats none of psql's text (#513).
    output = plpgsql_check_report.parse("@@apply\t1\t3\tpsql:/scan/db/001.sql:1: ERROR:  token AKIAZ7Q4KX2M9TPLWR3N\n")
    (finding,) = plpgsql_check_report.to_findings(output, files=[], applied_files=["db/001.sql"])
    assert "AKIAZ7Q4KX2M9TPLWR3N" not in finding.message and "token" not in finding.message
    assert "psql reports an error." in finding.message


def test_the_categories_of_the_rules() -> None:
    category_map = categories.CategoryMap()
    assert category_map.category_of("plpgsql_check", "plpgsql_check.undefined-column") == "19"
    assert category_map.category_of("plpgsql_check", "plpgsql_check.unused-variable") == "6"
    assert category_map.category_of("plpgsql_check", "plpgsql_check.parameter-is-never-read") == "6"
    assert category_map.category_of("plpgsql_check", "plpgsql_check.unreachable-code") == "6"
    rule = "plpgsql_check.security-text-type-variable-is-not-sanitized"
    assert category_map.category_of("plpgsql_check", rule) == "1"


def test_the_body_is_found_after_its_dollar_quote_in_the_last_file_applied() -> None:
    later = plpgsql_check_report.SourceFile("db/009.sql",
                                            "-- x\nCREATE OR REPLACE FUNCTION f() AS $fn$" + _BODY + "$fn$;\n")
    earlier = plpgsql_check_report.SourceFile("db/002.sql", _FUNCTIONS_SQL)
    assert plpgsql_check_report.locate(_function(), [later, earlier]) == ("db/009.sql", 2, True)
    assert plpgsql_check_report.locate(_function(prosrc="other"), [earlier]) == ("db/002.sql", 2, False)
    assert plpgsql_check_report.locate(_function(name="nowhere", prosrc="x"), [earlier]) == ("", None, False)


def test_a_failed_schema_file_is_a_note_at_its_line() -> None:
    output = plpgsql_check_report.parse(
        "@@apply\t1\t3\tpsql:/scan/db/001.sql:4: ERROR:  relation \"x\" does not exist\n")
    (finding,) = plpgsql_check_report.to_findings(output, files=[], applied_files=["db/001.sql"])
    assert finding.rule_id == plpgsql_check_report.SCHEMA_FILE_FAILED_RULE
    assert (finding.uri, finding.start_line, finding.level) == ("db/001.sql", 4, "note")
    # psql's error can quote the schema, so the note names its kind and not its text (#513).
    assert "psql reports a name of an object that does not exist." in finding.message
    assert '"x"' not in finding.message


def test_a_function_that_cannot_be_checked_is_a_note() -> None:
    output = plpgsql_check_report.Output(functions=(_function(error="no trigger uses this trigger function."),),
                                         checked=True)
    files = [plpgsql_check_report.SourceFile("db/002.sql", _FUNCTIONS_SQL)]
    (finding,) = plpgsql_check_report.to_findings(output, files=files)
    assert finding.rule_id == plpgsql_check_report.NOT_CHECKED_RULE
    assert finding.level == "note" and finding.uri == "db/002.sql"
    assert "No trigger uses this trigger function, so it has no table to check." in finding.message


def test_an_issue_of_some_trigger_tables_only_is_a_note_and_one_of_all_stays() -> None:
    both = [_issue('column "x" does not exist', table="a"), _issue('column "x" does not exist', table="b")]
    one = [_issue('record "new" has no field "y"', lineno=7, table="a")]
    output = plpgsql_check_report.Output(functions=(_function(tables=2, issues=both + one),), checked=True)
    findings = plpgsql_check_report.to_findings(output, files=[])
    assert [(item.rule_id, item.level) for item in findings] == [
        ("plpgsql_check.undefined-column", "error"),
        ("plpgsql_check.undefined-column", "note"),
    ]
    assert "only for a, one of the 2 tables" in findings[1].message


def test_a_missing_relation_that_the_function_creates_as_a_temporary_table_is_a_note() -> None:
    body = "\nBEGIN\n  CREATE TEMP TABLE chosen ON COMMIT DROP AS SELECT 1;\n  PERFORM * FROM chosen;\nEND;\n"
    issues = [
        _issue('relation "chosen" does not exist', lineno=4, sqlstate="42P01"),
        _issue('relation "other" does not exist', lineno=4, sqlstate="42P01"),
    ]
    output = plpgsql_check_report.Output(functions=(_function(prosrc=body, issues=issues),), checked=True)
    findings = plpgsql_check_report.to_findings(output, files=[])
    assert [item.level for item in findings] == ["note", "error"]
    assert "creates chosen as a temporary table itself" in findings[0].message


# The suppression comments of plpgsql_check.


def test_the_comment_options_and_a_disabling_pragma_are_suppression_comments() -> None:
    lines = [
        "-- @plpgsql_check_options: without_warnings",
        "PERFORM plpgsql_check_pragma('disable:check'); -- the dynamic SQL is checked by tests",
        "PERFORM plpgsql_check_pragma('table: chosen(id int)');",
    ]
    hits = list(suppression_comments.scan_lines(lines))
    assert [(hit.tool, hit.marker, hit.line, hit.has_reason) for hit in hits] == [
        ("plpgsql_check", "@plpgsql_check_options", 1, False),
        ("plpgsql_check", "plpgsql_check_pragma", 2, True),
    ]


def test_a_list_for_the_schema_order_names_the_one_path_that_it_takes() -> None:
    with pytest.raises(ForePassError, match="expects one path inside the target"):
        configuration.Configuration(raw={"sql_schema_order": ["db/001.sql"]}).sql_schema_order()
