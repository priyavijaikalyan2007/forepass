# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ca1ec248-b783-438f-9499-df9f4f77359a
# Created: 2026

# COMPONENT: ForePassJsonSchema
# PURPOSE: Checks a JSON value against one of ForePass's own JSON Schemas, before ForePass writes the file (#529).
# RELATES: [[ForePassRunRecord]] [[ForePassToolsCheck]]
# FLOW: run_record.build or tools_check._finish -> check(value, name) -> nothing, or ValueError naming each fault
# SECURITY: Reads only the schemas in src/tool/forepass/schemas. A fault names a JSON path and a keyword, and never
#           a value, since a value can be target text.

"""A checker for the part of JSON Schema 2020-12 that ForePass's schemas use.

ForePass has no schema library, so this module reads the keywords that its own
schemas use, and refuses any other keyword. A schema can then never seem to
say more than this module checks.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Mapping
from functools import cache
from pathlib import Path

from forepass.core import prose

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
# The keywords that only describe, and that the check does not read.
_NOTES = frozenset({"$schema", "$id", "$comment", "title", "description"})
# The keywords that the check reads.
KEYWORDS = frozenset({
    "type", "properties", "required", "additionalProperties", "propertyNames", "items", "enum", "const", "pattern",
    "minimum", "minLength", "minItems", "anyOf", "$ref", "$defs", "format",
})
# The formats that the check reads. JSON Schema makes a format a note by default, so ForePass checks each one it uses.
_FORMATS = frozenset({"date"})
_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_TYPES = {
    "object": lambda value: isinstance(value, dict),
    "array": lambda value: isinstance(value, list),
    "string": lambda value: isinstance(value, str),
    # JSON has no separate type for true and false, but Python's bool is an int, so it is ruled out here.
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "number": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
    "boolean": lambda value: isinstance(value, bool),
    "null": lambda value: value is None,
}


class SchemaError(ValueError):
    """A schema uses a keyword or a form that this module does not check."""


@cache
def load(name: str) -> dict:
    """Returns a schema of src/tool/forepass/schemas by its file name, checked for keywords this module reads.

    Raises:
        SchemaError: If the schema uses a keyword that this module does not check.
    """
    schema = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    _check_schema(schema, "#")
    return schema


def faults(value: object, schema: Mapping) -> list[str]:
    """Returns each place where a value breaks a schema, as a JSON path and the keyword, or an empty list."""
    found: list[str] = []
    _walk(value, schema, schema, "$", found)
    return found


def check(value: object, name: str) -> None:
    """Checks a value that ForePass is about to write against its schema.

    Raises:
        ValueError: If the value breaks the schema. That is a defect of ForePass, so the message says so.
    """
    # The check reads the value as the file will hold it, so a tuple is an array and each key is text.
    found = faults(json.loads(json.dumps(value)), load(name))
    if found:
        raise ValueError(
            f"ForePass built a file that its schema {name} does not allow, which is a defect of ForePass."
            f" {prose.sentences(found[:10])}"
        )


def _check_schema(schema: object, where: str) -> None:
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        raise SchemaError(f"The schema at {where} is not an object or a boolean.")
    unknown = sorted(set(schema) - KEYWORDS - _NOTES)
    if unknown:
        raise SchemaError(f"The schema at {where} uses {', '.join(unknown)}, which ForePass does not check.")
    if "format" in schema and schema["format"] not in _FORMATS:
        raise SchemaError(f"The schema at {where} uses a format that ForePass does not check.")
    ref = schema.get("$ref")
    if ref is not None and not (isinstance(ref, str) and ref.startswith("#/$defs/")):
        raise SchemaError(f"The schema at {where} has a $ref that does not name one of its $defs.")
    for key in ("properties", "$defs"):
        for name, child in schema.get(key, {}).items():
            _check_schema(child, f"{where}/{key}/{name}")
    for key in ("additionalProperties", "propertyNames", "items"):
        if key in schema:
            _check_schema(schema[key], f"{where}/{key}")
    for index, child in enumerate(schema.get("anyOf", [])):
        _check_schema(child, f"{where}/anyOf/{index}")


def _walk(value: object, schema: object, root: Mapping, path: str, found: list[str]) -> None:
    if schema is True:
        return
    if schema is False:
        found.append(f"{path} is not allowed")
        return
    assert isinstance(schema, Mapping)
    if "$ref" in schema:
        _walk(value, root["$defs"][schema["$ref"][len("#/$defs/"):]], root, path, found)
    if "anyOf" in schema:
        if not any(not _faults_under(value, option, root, path) for option in schema["anyOf"]):
            found.append(f"{path} matches none of anyOf")
    kinds = schema.get("type")
    if kinds is not None:
        names = [kinds] if isinstance(kinds, str) else list(kinds)
        if not any(_TYPES[name](value) for name in names):
            found.append(f"{path} is not of type {'/'.join(names)}")
            return
    if "enum" in schema and not any(_same(value, item) for item in schema["enum"]):
        found.append(f"{path} is not one of enum")
    if "const" in schema and not _same(value, schema["const"]):
        found.append(f"{path} is not const")
    if isinstance(value, str):
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            found.append(f"{path} does not match pattern")
        if schema.get("format") == "date" and not _is_date(value):
            found.append(f"{path} is not a date")
        if len(value) < schema.get("minLength", 0):
            found.append(f"{path} is shorter than minLength")
    if _TYPES["number"](value) and "minimum" in schema and value < schema["minimum"]:
        found.append(f"{path} is less than minimum")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            found.append(f"{path} has fewer than minItems")
        if "items" in schema:
            for index, item in enumerate(value):
                _walk(item, schema["items"], root, f"{path}[{index}]", found)
    if isinstance(value, dict):
        _walk_object(value, schema, root, path, found)


def _walk_object(value: dict, schema: Mapping, root: Mapping, path: str, found: list[str]) -> None:
    properties = schema.get("properties", {})
    for name in schema.get("required", []):
        if name not in value:
            found.append(f"{path} lacks the required {name}")
    for name, item in value.items():
        # A key can be target text, such as a file suffix, so a fault names its place and not the key itself.
        where = f"{path}.{name}" if name in properties else f"{path} has a key that"
        if "propertyNames" in schema:
            _walk(name, schema["propertyNames"], root, f"{path} has a key that", found)
        if name in properties:
            _walk(item, properties[name], root, where, found)
        elif "additionalProperties" in schema:
            _walk(item, schema["additionalProperties"], root, where, found)


def _faults_under(value: object, schema: object, root: Mapping, path: str) -> list[str]:
    """Returns the faults of a value under one option of anyOf."""
    found: list[str] = []
    _walk(value, schema, root, path, found)
    return found


def _is_date(text: str) -> bool:
    """Returns whether a text is a calendar date, such as 2026-12-30, as RFC 3339 gives full-date."""
    if _DATE.match(text) is None:
        return False
    try:
        dt.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _same(left: object, right: object) -> bool:
    """Compares two JSON values, where true is not 1, as JSON Schema says."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    return left == right
