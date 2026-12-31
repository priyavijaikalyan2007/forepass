# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 1330f85d-7be6-4fd2-bb44-eb4fa00cdadc
# Created: 2026

# COMPONENT: ForePassActionlintConverter
# PURPOSE: Converts actionlint JSON output into ForePass findings.
# RELATES: [[ForePassActionlintRunner]] [[ForePassShellCheckConverter]] [[ForePassSarif]]
# FLOW: actionlint stdout -> to_findings -> list of sarif.Finding

"""The actionlint output converter.

actionlint writes a JSON list with one record per error. Each record has a
message, a file path, a line, and a kind, which names the actionlint rule, such
as "if-cond". The rule identifier is "actionlint.<kind>", with three changes:

- A ShellCheck result on a run: step keeps the ShellCheck identifier, such as
  "shellcheck.SC2066", and its level, so it maps the same way as in a shell
  script. A result at the level "info" or "style" is dropped, as the ShellCheck
  runner drops it.
- A pyflakes result for an unused name is "actionlint.pyflakes-unused". Each
  other pyflakes result is "actionlint.pyflakes".
- An expression that puts untrusted input into a script is
  "actionlint.untrusted-input", because it is a script injection.

actionlint has no levels. A ShellCheck result keeps its own level. Each other
result is an error, except an unused name and a deprecated command, which are
warnings. A finding in a note category is a note, per decision D33.
"""

import dataclasses
import json
import re
from collections.abc import Callable
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer.categories import NOTE_CATEGORIES, SHELLCHECK_RULE_PREFIX

RULE_PREFIX = "actionlint."

_SHELLCHECK = re.compile(
    r"^shellcheck reported issue in this script: SC(?P<code>\d+):(?P<level>\w+):\d+:\d+: (?P<text>.*)$", re.DOTALL)
_PYFLAKES = re.compile(r"^pyflakes reported issue in this script: (?P<text>.*)$", re.DOTALL)
_PYFLAKES_UNUSED = ("imported but unused", "is assigned to but never used", "redefinition of unused")
_UNTRUSTED = "is potentially untrusted"
_SHELLCHECK_LEVELS = {"error": "error", "warning": "warning"}
_WARNING_KINDS = frozenset({"deprecated-commands"})


def to_findings(
    stdout: str,
    *,
    project: str = "",
    source_root: Path | None = None,
    category_of: Callable[[str], str | None] | None = None,
    note_categories: frozenset[str] = NOTE_CATEGORIES,
) -> list[sarif.Finding]:
    """Converts actionlint JSON output into findings.

    Args:
        stdout: The actionlint standard output, a JSON list.
        project: The folder, relative to the target, that actionlint ran in.
            Each file path in the output is relative to it.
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
        finding = _finding_from_record(record, project)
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
    """Returns whether the output is a JSON list, which actionlint writes even with no error."""
    try:
        return isinstance(json.loads(stdout.strip()), list)
    except json.JSONDecodeError:
        return False


def _finding_from_record(record: dict, project: str) -> sarif.Finding | None:
    """Builds a finding from one record, or None when it lacks a file or a kind, or is below a warning."""
    kind = record.get("kind")
    file_path = record.get("filepath")
    message = record.get("message")
    if not isinstance(kind, str) or not kind or not isinstance(file_path, str) or not file_path:
        return None
    text = message if isinstance(message, str) and message else kind
    level = "warning" if kind in _WARNING_KINDS else "error"
    rule_id = f"{RULE_PREFIX}{kind}"
    if kind == "shellcheck":
        match = _SHELLCHECK.match(text)
        if match is None:
            return None
        level = _SHELLCHECK_LEVELS.get(match.group("level"))
        if level is None:
            return None
        rule_id = f"{SHELLCHECK_RULE_PREFIX}SC{match.group('code')}"
        text = f"In a run: step: {match.group('text')}"
    elif kind == "pyflakes":
        match = _PYFLAKES.match(text)
        detail = match.group("text") if match else text
        if any(marker in detail for marker in _PYFLAKES_UNUSED):
            rule_id, level = f"{RULE_PREFIX}pyflakes-unused", "warning"
    elif kind == "expression" and _UNTRUSTED in text:
        rule_id = f"{RULE_PREFIX}untrusted-input"
    return sarif.Finding(
        rule_id=rule_id,
        message=text,
        uri=_target_relative(file_path, project),
        start_line=_line_number(record),
        level=level,
    )


def _line_number(record: dict) -> int | None:
    """Returns a positive one-based line number, or None when absent."""
    line = record.get("line")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None


def _target_relative(path: str, project: str) -> str:
    """Joins the project folder and a path that actionlint reports relative to it."""
    trimmed = path.removeprefix("./").lstrip("/")
    return f"{project}/{trimmed}" if project else trimmed
