# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: bdcda523-2e08-4493-8bde-8a1feb656825
# Created: 2026

# COMPONENT: ForePassRuffConverter
# PURPOSE: Converts Ruff JSON output into ForePass findings.
# RELATES: [[ForePassRuffRunner]] [[ForePassSarif]] [[ForePassLineKeys]]
# FLOW: Ruff stdout -> to_findings -> list of sarif.Finding

"""The Ruff output converter.

Ruff writes a JSON list with one record per violation. Each record has a rule
code, a message, a file, and a row. This converter reads that output and
produces ForePass findings. A rule identifier takes the prefix "ruff.", such as
"ruff.F632", because a Ruff code can match a code of another tool, such as a
Bandit test. A record whose code is not a rule code, such as "invalid-syntax",
is a file that Ruff could not parse. It is not a finding, and the runner counts
it.
"""

import json
import re
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.runners import base

RULE_PREFIX = "ruff."

# The rules in Ruff's own default set, the Pyflakes rules, are errors. Each
# other rule is a warning, so a new finding of one does not fail a run.
_ERROR_PREFIXES = ("F",)

# A rule code, such as F632 or PLR0124. Ruff marks a parse failure with a name.
_RULE_CODE = re.compile(r"^[A-Z]+[0-9]+$")

# A syntax error that Ruff reports because the syntax is newer, or older, than
# the Python version that the target declares, such as "Cannot use `match`
# statement on Python 3.9 (syntax was added in Python 3.10)". The file parses,
# so it is a finding, not a parse failure.
_VERSION_SYNTAX = re.compile(r"on Python 3\.\d+ \(syntax was (?:added|removed) in Python 3\.\d+\)")
UNSUPPORTED_SYNTAX_RULE = f"{RULE_PREFIX}unsupported-syntax"


def to_findings(stdout: str, *, mount_prefix: str = "/scan", source_root: Path | None = None) -> list[sarif.Finding]:
    """Converts Ruff JSON output into findings.

    Args:
        stdout: The Ruff standard output, a JSON list.
        mount_prefix: The path at which the target was mounted, stripped from
            each file path so the report shows a target-relative path.
        source_root: The target root, read to key each finding on its source
            line, so the fingerprint survives a line move. None keeps no key.

    Returns:
        The findings parsed from the output. Malformed output yields no findings.
    """
    findings = [
        finding
        for record in _records(stdout)
        if (finding := _finding_from_record(record, mount_prefix)) is not None
    ]
    return line_keys.with_line_keys(findings, source_root)


def unparsed_files(stdout: str) -> int:
    """Returns how many files Ruff could not parse, from the records without a code."""
    return len(unparsed_paths(stdout))


def unparsed_paths(stdout: str, mount_prefix: str = "/scan") -> frozenset[str]:
    """Returns the target-relative paths of the files that Ruff could not parse."""
    return frozenset(
        _strip_prefix(record["filename"], mount_prefix)
        for record in _records(stdout)
        if isinstance(record.get("filename"), str) and record["filename"]
        and not _is_rule_code(record.get("code")) and not _is_version_syntax(record)
    )


def _records(stdout: str) -> list[dict]:
    """Parses the output as the JSON array that Ruff writes even when it finds nothing.

    Raises:
        base.UnreadableOutput: If the output is empty or is not a JSON array (#503).
    """
    try:
        value = json.loads(stdout.strip())
    except json.JSONDecodeError as error:
        raise base.UnreadableOutput("The output is not JSON.") from error
    if not isinstance(value, list):
        raise base.UnreadableOutput("The output is not a JSON array.")
    return [record for record in value if isinstance(record, dict)] if isinstance(value, list) else []


def _finding_from_record(record: dict, mount_prefix: str) -> sarif.Finding | None:
    """Builds a finding from one Ruff record, or None when it has no rule code or no file."""
    code = record.get("code")
    file_path = record.get("filename")
    if not isinstance(file_path, str) or not file_path:
        return None
    message = record.get("message")
    if _is_version_syntax(record):
        return sarif.Finding(
            rule_id=UNSUPPORTED_SYNTAX_RULE,
            message=f"{message} The target declares this Python version.",
            uri=_strip_prefix(file_path, mount_prefix),
            start_line=_line_number(record),
            level="error",
        )
    if not _is_rule_code(code):
        return None
    return sarif.Finding(
        rule_id=f"{RULE_PREFIX}{code}",
        message=message if isinstance(message, str) and message else code,
        uri=_strip_prefix(file_path, mount_prefix),
        start_line=_line_number(record),
        level="error" if code.startswith(_ERROR_PREFIXES) else "warning",
        # Ruff names the page of its rule in url (#514).
        properties=sarif.help_properties(record.get("url"), "docs.astral.sh"),
    )


def _is_version_syntax(record: dict) -> bool:
    """Returns whether a record is syntax that the declared Python version does not have."""
    message = record.get("message")
    return (record.get("code") == "invalid-syntax" and isinstance(message, str)
            and _VERSION_SYNTAX.search(message) is not None)


def _is_rule_code(code: object) -> bool:
    """Returns whether a record's code names a rule, not a parse failure."""
    return isinstance(code, str) and _RULE_CODE.match(code) is not None


def _line_number(record: dict) -> int | None:
    """Returns a positive one-based line number, or None when absent."""
    location = record.get("location")
    row = location.get("row") if isinstance(location, dict) else None
    if isinstance(row, bool):
        return None
    return row if isinstance(row, int) and row > 0 else None


def _strip_prefix(path: str, prefix: str) -> str:
    """Removes the mount prefix and any leading slash from a path."""
    trimmed = path[len(prefix):] if path.startswith(prefix) else path
    return trimmed.lstrip("/")
