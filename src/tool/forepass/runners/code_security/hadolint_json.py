# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2d307a61-1fbe-4626-be7b-a7ec8024f205
# Created: 2026

# COMPONENT: ForePassHadolintConverter
# PURPOSE: Converts hadolint JSON output into ForePass findings.
# RELATES: [[ForePassHadolintRunner]] [[ForePassShellCheckConverter]] [[ForePassSarif]]
# FLOW: hadolint stdout -> to_findings -> list of sarif.Finding

"""The hadolint output converter.

hadolint writes a JSON list with one record per result. Each record has a
code, a file, a line, a level, and a message. A hadolint rule takes the form
"hadolint.DL3008". hadolint also runs ShellCheck on each RUN instruction, and
such a result keeps its ShellCheck identifier, such as "shellcheck.SC2066", so
it maps as in a shell script.

The runner reports each error and warning, as the ShellCheck runner does. A
result at the level "info" or "style" is dropped. A Dockerfile that does not
parse gives the code DL1000, and hadolint checks no more of it, so the runner
counts it.
"""

import dataclasses
import json
import re
from collections.abc import Callable
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer.categories import HADOLINT_RULE_PREFIX, NOTE_CATEGORIES, SHELLCHECK_RULE_PREFIX

_LEVELS = {"error": "error", "warning": "warning"}
_PARSE_ERROR = "DL1000"
_CODE = re.compile(r"^(?:DL|SC)\d{4}$")


def to_findings(
    stdout: str,
    *,
    source_root: Path | None = None,
    category_of: Callable[[str], str | None] | None = None,
    note_categories: frozenset[str] = NOTE_CATEGORIES,
) -> list[sarif.Finding]:
    """Converts hadolint JSON output into findings.

    Args:
        stdout: The hadolint standard output, a JSON list.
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
        finding = _finding_from_record(record)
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
    """Returns whether the output is a JSON list, which hadolint writes even with no result."""
    try:
        return isinstance(json.loads(stdout.strip()), list)
    except json.JSONDecodeError:
        return False


def unparsed_files(stdout: str) -> int:
    """Returns how many Dockerfiles hadolint could not parse, so it did not check them."""
    return len(unparsed_paths(stdout))


def unparsed_paths(stdout: str) -> frozenset[str]:
    """Returns the target-relative paths of the Dockerfiles that hadolint could not parse."""
    return frozenset(
        record["file"].removeprefix("./").lstrip("/")
        for record in records(stdout)
        if record.get("code") == _PARSE_ERROR and isinstance(record.get("file"), str) and record["file"]
    )


def _finding_from_record(record: dict) -> sarif.Finding | None:
    """Builds a finding from one record, or None when it lacks a code or a file, or is below a warning."""
    code = record.get("code")
    file_path = record.get("file")
    level = _LEVELS.get(record.get("level"))
    if not isinstance(code, str) or not _CODE.match(code) or level is None:
        return None
    if not isinstance(file_path, str) or not file_path:
        return None
    prefix = SHELLCHECK_RULE_PREFIX if code.startswith("SC") else HADOLINT_RULE_PREFIX
    message = record.get("message")
    text = message if isinstance(message, str) and message else code
    if code.startswith("SC"):
        text = f"In a RUN instruction: {text}"
    return sarif.Finding(
        rule_id=f"{prefix}{code}",
        message=text,
        uri=file_path.removeprefix("./").lstrip("/"),
        start_line=_line_number(record),
        level=level,
    )


def _line_number(record: dict) -> int | None:
    """Returns a positive one-based line number, or None when absent."""
    line = record.get("line")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None
