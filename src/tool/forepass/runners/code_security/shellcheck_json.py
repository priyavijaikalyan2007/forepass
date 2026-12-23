# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: eb72d7c8-f1b0-4330-b0c8-9ee684dbd8a9
# Created: 2026

# COMPONENT: ForePassShellCheckConverter
# PURPOSE: Converts ShellCheck json1 output into ForePass findings.
# RELATES: [[ForePassShellCheckRunner]] [[ForePassSarif]] [[ForePassLineKeys]]
# FLOW: ShellCheck stdout -> to_findings -> list of sarif.Finding

"""The ShellCheck output converter.

ShellCheck writes one JSON object, in the format "json1", whose "comments" list
holds one record per check. Each record has a file, a line, a level, a numeric
code, and a message. A rule identifier takes the form "shellcheck.SC2050",
because hadolint reports the same codes for the RUN lines of a Dockerfile.

ShellCheck stops checking a file at a syntax error that it cannot recover from.
Such a file is counted, so the run can say that ShellCheck checked it only in
part.

A finding in a note category, such as an unused variable in category 6, is a
note, per decision D33, unless the setting `note_categories` leaves it out.
"""

import json
from collections.abc import Callable
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer.categories import NOTE_CATEGORIES, SHELLCHECK_RULE_PREFIX

# The levels that the runner reports. The option --severity=warning keeps out
# "info" and "style", so any other level is dropped.
_LEVELS = {"error": "error", "warning": "warning"}

# The parser codes that mean ShellCheck stopped parsing a file.
_PARSE_STOPPED = frozenset({1070, 1072, 1073, 1088, 1089})


def to_findings(
    stdout: str,
    *,
    mount_prefix: str,
    source_root: Path | None = None,
    category_of: Callable[[str], str | None] | None = None,
    note_categories: frozenset[str] = NOTE_CATEGORIES,
) -> list[sarif.Finding]:
    """Converts ShellCheck json1 output into findings.

    Args:
        stdout: The ShellCheck standard output, one JSON object.
        mount_prefix: The path at which the files were mounted, stripped from
            each file path so the report shows a target-relative path.
        source_root: The target root, read to key each finding on its source
            line, so the fingerprint survives a line move. None keeps no key.
        category_of: Returns the category of a rule. A rule in a note category
            is a note. None keeps the level of each check.
        note_categories: The categories reported as notes, from the setting
            `note_categories`.

    Returns:
        The findings parsed from the output. Malformed output yields no findings.
    """
    findings = [
        finding
        for record in _records(stdout)
        if (finding := _finding_from_record(record, mount_prefix, category_of, note_categories)) is not None
    ]
    return line_keys.with_line_keys(findings, source_root)


def is_json1(stdout: str) -> bool:
    """Returns whether the output is a json1 object, which ShellCheck writes even with no finding."""
    try:
        value = json.loads(stdout.strip())
    except json.JSONDecodeError:
        return False
    return isinstance(value, dict) and isinstance(value.get("comments"), list)


def unparsed_files(stdout: str) -> int:
    """Returns how many files ShellCheck stopped parsing, so it checked them only in part."""
    return len(unparsed_paths(stdout))


def unparsed_paths(stdout: str, mount_prefix: str = "") -> frozenset[str]:
    """Returns the target-relative paths of the files that ShellCheck stopped parsing."""
    return frozenset(
        _strip_prefix(record["file"], mount_prefix)
        for record in _records(stdout)
        if record.get("code") in _PARSE_STOPPED and isinstance(record.get("file"), str) and record["file"]
    )


def _records(stdout: str) -> list[dict]:
    """Parses the output and returns its records, or an empty list."""
    try:
        value = json.loads(stdout.strip() or "{}")
    except json.JSONDecodeError:
        return []
    comments = value.get("comments") if isinstance(value, dict) else None
    return [record for record in comments if isinstance(record, dict)] if isinstance(comments, list) else []


def _finding_from_record(
    record: dict,
    mount_prefix: str,
    category_of: Callable[[str], str | None] | None,
    note_categories: frozenset[str],
) -> sarif.Finding | None:
    """Builds a finding from one record, or None when it lacks a code, a file, or a reported level."""
    code = record.get("code")
    file_path = record.get("file")
    level = _LEVELS.get(record.get("level"))
    if isinstance(code, bool) or not isinstance(code, int) or level is None:
        return None
    if not isinstance(file_path, str) or not file_path:
        return None
    rule = f"SC{code}"
    rule_id = f"{SHELLCHECK_RULE_PREFIX}{rule}"
    if category_of is not None and category_of(rule_id) in note_categories:
        level = "note"
    message = record.get("message")
    return sarif.Finding(
        rule_id=rule_id,
        message=message if isinstance(message, str) and message else rule,
        uri=_strip_prefix(file_path, mount_prefix),
        start_line=_line_number(record),
        level=level,
    )


def _line_number(record: dict) -> int | None:
    """Returns a positive one-based line number, or None when absent."""
    line = record.get("line")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None


def _strip_prefix(path: str, prefix: str) -> str:
    """Removes the mount prefix and any leading slash from a path."""
    trimmed = path[len(prefix):] if path.startswith(prefix) else path
    return trimmed.lstrip("/")
