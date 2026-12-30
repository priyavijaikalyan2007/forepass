# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5a9bd3b7-d621-4ce6-bfde-daf1b3202d4d
# Created: 2026

# COMPONENT: ForePassJsonSchemaTests
# PURPOSE: Checks the schema checker, and that run.json and tools-check.json hold only what their schemas allow (#529).
# RELATES: [[ForePassJsonSchema]] [[ForePassRunRecord]] [[ForePassToolsCheck]]
# FLOW: pytest -> json_schema.faults and check -> run_record.build and tools_check._finish
# SECURITY: Writes only under pytest's temporary folder.

"""Tests of the JSON Schemas of ForePass's own JSON files."""

import datetime as dt
import json
from pathlib import Path

import pytest

from forepass.core import json_schema
from forepass.reports import run_record
from forepass.tracks import tools_check, tools_reviewed
from tool_outputs import full_lock

_SCHEMAS = sorted(path.name for path in json_schema.SCHEMA_DIR.glob("*.schema.json"))
_HASH = "a" * 64


# ---- The checker ----
@pytest.mark.parametrize(("value", "schema", "fault"), [
    (True, {"type": "integer"}, "$ is not of type integer"),
    (1, {"type": "boolean"}, "$ is not of type boolean"),
    (1, {"const": True}, "$ is not const"),
    (True, {"enum": [1]}, "$ is not one of enum"),
    (1.5, {"type": "integer"}, "$ is not of type integer"),
    (None, {"type": ["string", "integer"]}, "$ is not of type string/integer"),
    ("x", {"pattern": "^[0-9]+$"}, "$ does not match pattern"),
    ("", {"minLength": 1}, "$ is shorter than minLength"),
    ("2026-02-30", {"format": "date"}, "$ is not a date"),
    ("20261230", {"format": "date"}, "$ is not a date"),
    (-1, {"minimum": 0}, "$ is less than minimum"),
    ([], {"minItems": 1}, "$ has fewer than minItems"),
    ([1, "x"], {"items": {"type": "integer"}}, "$[1] is not of type integer"),
    ([1], {"items": False}, "$[0] is not allowed"),
    ({}, {"required": ["a"]}, "$ lacks the required a"),
    ({"a": 1}, {"properties": {"a": {"type": "string"}}}, "$.a is not of type string"),
    ({"b": 1}, {"properties": {}, "additionalProperties": False}, "$ has a key that is not allowed"),
    ({"b": "x"}, {"additionalProperties": {"type": "integer"}}, "$ has a key that is not of type integer"),
    ({"x": 1}, {"propertyNames": {"pattern": "^[0-9]+$"}}, "$ has a key that does not match pattern"),
    ("x", {"anyOf": [{"type": "null"}, {"type": "integer"}]}, "$ matches none of anyOf"),
    ("x", {"$defs": {"n": {"type": "null"}}, "$ref": "#/$defs/n"}, "$ is not of type null"),
])
def test_each_keyword_finds_its_fault(value: object, schema: dict, fault: str) -> None:
    assert json_schema.faults(value, schema) == [fault]


@pytest.mark.parametrize(("value", "schema"), [
    (1, {"type": "integer", "minimum": 1, "enum": [1], "const": 1}),
    (2.0, {"type": "number"}),
    ("2028-02-29", {"type": "string", "format": "date"}),
    (None, {"anyOf": [{"type": "null"}, {"type": "integer"}]}),
    ({"a": [1]}, {"properties": {"a": {"items": {"type": "integer"}, "minItems": 1}}, "required": ["a"]}),
    ({"1": {}}, {"propertyNames": {"pattern": "^[0-9]+$"}, "additionalProperties": {"type": "object"}}),
])
def test_a_value_that_keeps_each_keyword_has_no_fault(value: object, schema: dict) -> None:
    assert json_schema.faults(value, schema) == []


def test_a_fault_never_names_a_key_that_the_schema_does_not(tmp_path: Path) -> None:
    # A key can be target text, such as a file suffix.
    found = json_schema.faults({".s3cr3t": "x"}, {"additionalProperties": {"type": "integer"}})
    assert found and all(".s3cr3t" not in fault for fault in found)


@pytest.mark.parametrize("schema", [
    {"type": "string", "format": "date-time"},
    {"oneOf": [{"type": "null"}]},
    {"properties": {"a": {"maxLength": 3}}},
    {"items": {"if": {}}},
    {"$ref": "other.json"},
    {"additionalProperties": []},
])
def test_a_schema_with_a_keyword_that_forepass_does_not_check_is_refused(tmp_path: Path, schema: dict,
                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "x.schema.json").write_text(json.dumps(schema), encoding="utf-8")
    monkeypatch.setattr(json_schema, "SCHEMA_DIR", tmp_path)
    json_schema.load.cache_clear()
    try:
        with pytest.raises(json_schema.SchemaError):
            json_schema.load("x.schema.json")
    finally:
        json_schema.load.cache_clear()


@pytest.mark.parametrize("name", _SCHEMAS)
def test_each_schema_of_forepass_uses_only_the_keywords_that_it_checks(name: str) -> None:
    schema = json_schema.load(name)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == f"https://forepass.outcrop.us/schemas/{name}"
    assert "File GUID: " in schema["$comment"]


def test_check_names_the_schema_and_says_that_it_is_a_defect() -> None:
    with pytest.raises(ValueError, match="forepass-run.schema.json does not allow, which is a defect of ForePass"):
        json_schema.check({"schema": "forepass-run/1"}, run_record.SCHEMA_FILE)


@pytest.mark.parametrize(("entry", "loads"), [
    ({"fingerprint": "b" * 64, "reason": "R.", "review_date": "2027-03-01"}, True),
    ({"fingerprint": "B" * 64, "reason": "R.", "review_date": "2027-03-01"}, False),
    ({"fingerprint": "b" * 64, "reason": " ", "review_date": "2027-03-01"}, False),
    ({"fingerprint": "b" * 64, "reason": "R.", "review_date": "2027-02-30"}, False),
    ({"fingerprint": "b" * 64, "reason": "R.", "review_date": "2027-03-01", "owner": "x"}, False),
    ({"fingerprint": "b" * 64, "reason": "R."}, False),
])
def test_the_risk_schema_and_the_risk_loader_agree(entry: dict, loads: bool) -> None:
    # Two checks of one structure: the schema, for a user's editor, and the loader, which needs no schema library.
    from forepass.core import risk_register
    from forepass.core.errors import ForePassError

    document = {"risk": [entry]}
    assert (json_schema.faults(document, json_schema.load("forepass-risks.schema.json")) == []) is loads
    try:
        risk_register.loads_json(json.dumps(document))
        loaded = True
    except ForePassError:
        loaded = False
    assert loaded is loads


# ---- run.json ----
def _record(tmp_path: Path, **inputs: object) -> dict:
    (tmp_path / "run").mkdir(exist_ok=True)
    run_inputs = run_record.RunInputs(
        started_at=dt.datetime(2026, 12, 30, 12, tzinfo=dt.timezone.utc), target_path=tmp_path, lock=full_lock(),
        **inputs,
    )
    text = run_record.build(run_inputs, run_id="run-20261230T120000Z-2", run_dir=tmp_path / "run", results=[])
    return json.loads(text)


@pytest.mark.parametrize("baseline", [
    None,
    {"how": "automatic", "run_id": "run-20261229T100000Z"},
    {"how": "explicit", "path": "/runs/findings.sarif"},
    {"how": "store", "location": "git:history:runs/latest"},
    {"how": "store", "location": "https://store.example/runs/latest/findings.sarif"},
    {"how": "explicit", "location": "s3://example-forepass/runs/latest"},
    {"how": "store", "location": "gs://example-forepass/keep/old.sarif"},
])
def test_each_form_of_the_baseline_is_in_the_schema(tmp_path: Path, baseline: dict | None) -> None:
    assert _record(tmp_path, baseline=baseline)["baseline"] == baseline


@pytest.mark.parametrize("baseline", [
    {"how": "store", "location": "https://store.example/f.sarif?X-Amz-Signature=0"},
    {"how": "store", "location": "ftp://store.example/f.sarif"},
    {"how": "automatic", "path": "/runs/findings.sarif"},
    {"how": "explicit", "run_id": "run-20261229T100000Z"},
    {"how": "later", "path": "x"},
    {"how": "store", "path": "x", "location": "git:a:b"},
])
def test_a_baseline_record_that_the_schema_does_not_allow_is_never_written(tmp_path: Path, baseline: dict) -> None:
    with pytest.raises(ValueError, match=r"\$.baseline matches none of anyOf"):
        _record(tmp_path, baseline=baseline)


def test_each_optional_part_of_run_json_is_in_the_schema(tmp_path: Path) -> None:
    record = _record(
        tmp_path, run_slice={"modules": ["core"], "classes": ["org.a.*"]}, track="mutate",
        images=[{"image": "forepass/pit:1", "id": "sha256:" + _HASH, "started_by": ["pit"], "build_context": _HASH}],
        suppressed=[{"fingerprint": _HASH, "rule": "r", "tool": "ruff", "path": "a.py", "origin": "configuration",
                     "entry": 0}],
        suppression_entries=[{"rule": "r", "tool": "ruff", "version": "0.1", "message": "m", "paths": ["a.py"],
                              "source": "forepass.toml"}],
    )
    assert record["slice"] == {"modules": ["core"], "classes": ["org.a.*"]}


def test_a_field_that_the_code_adds_and_the_schema_lacks_stops_the_record(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=r"\$.images\[0\] has a key that is not allowed"):
        _record(tmp_path, images=[{"image": "i", "id": "d", "started_by": ["s"], "new": 1}])


# ---- tools-check.json ----
def test_each_part_of_tools_check_json_is_in_the_schema(tmp_path: Path) -> None:
    advisory = tools_check.Item(kind="advisory", subject="a part", detail="Fixed in 2.", parts=("a",),
                                ids=("GHSA-aaaa-bbbb-cccc", "CVE-2026-1"), fixed="2", newest="2")
    watch = tools_check.Item(kind="license-changed", subject="b", detail="d", state="MIT")
    review = tools_reviewed.Review(parts=("a",), version="1", advisory="CVE-2026-1", reason="Not reachable.",
                                   reviewed=dt.date(2026, 12, 30), review_by=dt.date(2027, 1, 30))
    outcome = tools_check.Outcome(
        items=[advisory], listed=[watch], reviewed=[(advisory, review)],
        unchecked=[tools_check.Unchecked(subject="c", source="osv", reason="r")],
        uncovered=[tools_check.Unchecked(subject="d", source="nvd", reason="r")], checked={"osv": 3},
    )
    tools_check._finish(outcome, str(tmp_path / "out"))
    data = json.loads((tmp_path / "out" / tools_check.DATA_NAME).read_text(encoding="utf-8"))
    assert data["exit_code"] == tools_check.EXIT_FOUND
    assert all(data[key] for key in ("items", "listed", "reviewed", "unchecked", "uncovered", "checked"))
    assert json_schema.faults(data, json_schema.load(tools_check.SCHEMA_FILE)) == []


def test_tools_check_json_that_the_schema_does_not_allow_is_never_written(tmp_path: Path) -> None:
    outcome = tools_check.Outcome(unchecked=[tools_check.Unchecked(subject="", source="osv", reason="r")])
    with pytest.raises(ValueError, match=r"\$.unchecked\[0\].subject is shorter than minLength"):
        tools_check._finish(outcome, str(tmp_path / "out"))
    assert not (tmp_path / "out" / tools_check.DATA_NAME).exists()
