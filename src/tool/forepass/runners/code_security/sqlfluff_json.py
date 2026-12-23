# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5a4aec25-34a0-4fb0-bf3c-c14ec94d8198
# Created: 2026

# COMPONENT: ForePassSqlfluffConverter
# PURPOSE: Converts SQLFluff JSON output into ForePass findings.
# RELATES: [[ForePassSqlfluffRunner]] [[ForePassSarif]]
# FLOW: SQLFluff stdout -> to_findings -> list of sarif.Finding

"""The SQLFluff output converter.

SQLFluff writes a JSON list with one record per file. Each record has a
`filepath` and a list of `violations`, each with a `code`, a line, and a
description. A rule takes the form "sqlfluff.AM09". A violation of code "PRS"
is a part of the file that SQLFluff could not parse, so it checked that part no
further. It is not a finding, and the runner counts such files.
"""

import dataclasses
import json
import re
from collections.abc import Callable
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer.categories import NOTE_CATEGORIES, SQLFLUFF_RULE_PREFIX

# The rules whose finding is an error, because the query is wrong whenever it
# runs. Each other rule is a warning.
_ERROR_RULES = frozenset({"AL04", "AM07", "CV05", "RF07"})
_PARSE_CODE = "PRS"
_RULE_CODE = re.compile(r"^[A-Z]{2}\d{2}$")


def to_findings(
    stdout: str,
    *,
    path_prefix: str = "",
    source_root: Path | None = None,
    category_of: Callable[[str], str | None] | None = None,
    note_categories: frozenset[str] = NOTE_CATEGORIES,
) -> list[sarif.Finding]:
    """Converts SQLFluff JSON output into findings.

    Args:
        stdout: The SQLFluff standard output, a JSON list.
        path_prefix: The prefix of each file path in the output, stripped so
            the report shows a target-relative path.
        source_root: The target root, read to key each finding on its source
            line, so the fingerprint survives a line move. None keeps no key.
        category_of: Returns the category of a rule. A rule in a note category
            is a note. None keeps each level.
        note_categories: The categories reported as notes.

    Returns:
        The findings parsed from the output. Malformed output yields no findings.
    """
    findings = []
    for record in records(stdout):
        path = record.get("filepath")
        violations = record.get("violations")
        if not isinstance(path, str) or not path or not isinstance(violations, list):
            continue
        uri = path.removeprefix("./").removeprefix(path_prefix).lstrip("/")
        for violation in violations:
            finding = _finding(violation, uri)
            if finding is None:
                continue
            if category_of is not None and category_of(finding.rule_id) in note_categories:
                finding = dataclasses.replace(finding, level="note")
            findings.append(finding)
    return line_keys.with_line_keys(findings, source_root)


def records(stdout: str) -> list[dict]:
    """Parses the output and returns its records, or an empty list."""
    try:
        value = json.loads(stdout.strip() or "[]")
    except json.JSONDecodeError:
        return []
    return [record for record in value if isinstance(record, dict)] if isinstance(value, list) else []


def is_json_list(stdout: str) -> bool:
    """Returns whether the output is a JSON list, which SQLFluff writes even with no file."""
    try:
        return isinstance(json.loads(stdout.strip()), list)
    except json.JSONDecodeError:
        return False


def unparsed_files(stdout: str) -> int:
    """Returns how many files hold a part that SQLFluff could not parse."""
    return len(unparsed_paths(stdout))


def unparsed_paths(stdout: str, path_prefix: str = "") -> frozenset[str]:
    """Returns the target-relative paths of the files that hold a part that SQLFluff could not parse."""
    return frozenset(
        record["filepath"].removeprefix("./").removeprefix(path_prefix).lstrip("/")
        for record in records(stdout)
        if isinstance(record.get("filepath"), str) and record["filepath"]
        and isinstance(record.get("violations"), list)
        and any(isinstance(item, dict) and item.get("code") == _PARSE_CODE for item in record["violations"])
    )


def _finding(violation: object, uri: str) -> sarif.Finding | None:
    """Builds a finding from one violation, or None for a parse failure or a malformed record."""
    if not isinstance(violation, dict):
        return None
    code = violation.get("code")
    if not isinstance(code, str) or not _RULE_CODE.match(code):
        return None
    description = violation.get("description")
    line = violation.get("start_line_no")
    return sarif.Finding(
        rule_id=f"{SQLFLUFF_RULE_PREFIX}{code}",
        message=description if isinstance(description, str) and description else code,
        uri=uri,
        start_line=line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else None,
        level="error" if code in _ERROR_RULES else "warning",
    )
