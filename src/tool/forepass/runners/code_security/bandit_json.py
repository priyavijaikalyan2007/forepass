# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 352231f0-2208-4fbe-a6b1-d2ba0d6a0b59
# Created: 2026

# COMPONENT: ForePassBanditConverter
# PURPOSE: Converts the Bandit JSON output into ForePass findings.
# RELATES: [[ForePassBanditRunner]] [[ForePassSarif]]
# FLOW: Bandit stdout -> to_findings -> list of sarif.Finding
# SECURITY: Never reads the code field, and uses a fixed message for the password tests.

"""The Bandit output converter.

Bandit writes a JSON object with a results list. Each record has a test
identifier, a severity, a confidence, a file, a line, and an issue text. This
converter reads those fields and produces ForePass findings.

Two Bandit fields can carry a secret value: the code field holds the source
lines, and the issue text of the hardcoded-password tests embeds the literal.
This converter never reads the code field, and for those tests it uses a fixed
message instead of the issue text, so no secret value reaches a report.
"""

import json
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.runners import base

# Bandit severity maps to the SARIF level.
_LEVEL_BY_SEVERITY = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

# The hardcoded-password tests whose issue text embeds the literal value.
_PASSWORD_TESTS = frozenset({"B105", "B106", "B107"})
_PASSWORD_MESSAGE = "Possible hardcoded password."


def to_findings(stdout: str, *, mount_prefix: str = "/scan", source_root: Path | None = None) -> list[sarif.Finding]:
    """Converts the Bandit JSON output into findings.

    Args:
        stdout: The Bandit standard output, a JSON object with a results list.
        mount_prefix: The path at which the target was mounted, stripped from
            each file path so the report is target-relative.
        source_root: The target root, read to key each finding on its source
            line, so the fingerprint survives a line move. None keeps no key.

    Returns:
        The findings parsed from the output. Malformed output yields no findings.
    """
    results = _results(stdout)
    findings: list[sarif.Finding] = []
    for record in results:
        if isinstance(record, dict):
            finding = _finding_from_record(record, mount_prefix)
            if finding is not None:
                findings.append(finding)
    return line_keys.with_line_keys(findings, source_root)


def _results(stdout: str) -> list:
    """Parses the output and returns its results list. Bandit writes its report even when it finds nothing.

    Raises:
        base.UnreadableOutput: If the output is empty, is not JSON, or has no list of results (#503).
    """
    try:
        document = json.loads(stdout.strip())
    except json.JSONDecodeError as error:
        raise base.UnreadableOutput("The output is not JSON.") from error
    results = document.get("results") if isinstance(document, dict) else None
    if not isinstance(results, list):
        raise base.UnreadableOutput("The report has no list of results.")
    return results


def _finding_from_record(record: dict, mount_prefix: str) -> sarif.Finding | None:
    """Builds a finding from one Bandit record, or None when it has no file."""
    file_path = record.get("filename")
    if not isinstance(file_path, str) or not file_path:
        return None

    test_id = str(record.get("test_id") or "unknown")
    severity = str(record.get("issue_severity") or "").upper()

    return sarif.Finding(
        rule_id=f"bandit.{test_id}",
        message=_message(record, test_id),
        uri=_strip_prefix(file_path, mount_prefix),
        start_line=_line_number(record),
        level=_LEVEL_BY_SEVERITY.get(severity, "warning"),
        # Bandit names the page of its test in more_info (#514).
        properties=sarif.help_properties(record.get("more_info"), "bandit.readthedocs.io"),
    )


def _message(record: dict, test_id: str) -> str:
    """Returns the finding message, with the confidence, and no secret value.

    For a hardcoded-password test, the issue text embeds the literal, so a fixed
    message replaces it. For any other test, the issue text is safe to show.
    """
    if test_id in _PASSWORD_TESTS:
        base_text = _PASSWORD_MESSAGE
    else:
        text = record.get("issue_text")
        base_text = text if isinstance(text, str) and text else test_id

    confidence = record.get("issue_confidence")
    if isinstance(confidence, str) and confidence:
        return f"{base_text} (confidence: {confidence.lower()})"
    return base_text


def _line_number(record: dict) -> int | None:
    """Returns a positive line number, or None."""
    line = record.get("line_number")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None


def _strip_prefix(path: str, prefix: str) -> str:
    """Removes the mount prefix and any leading ./ or / from a path."""
    trimmed = path[len(prefix):] if path.startswith(prefix) else path
    trimmed = trimmed.lstrip("/")
    return trimmed[2:] if trimmed.startswith("./") else trimmed
