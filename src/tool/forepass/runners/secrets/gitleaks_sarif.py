# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ff2e7c65-6b06-4031-bcc8-e1a5f550b4f1
# Created: 2026

# COMPONENT: ForePassGitleaksConverter
# PURPOSE: Converts gitleaks JSON output into ForePass findings.
# RELATES: [[ForePassGitleaksRunner]] [[ForePassSarif]]
# FLOW: gitleaks stdout -> to_findings -> list of sarif.Finding
# SECURITY: Reads the rule, file, line, and gitleaks fingerprint only. It never reads the secret.

"""The gitleaks output converter.

gitleaks prints a JSON array of findings. Each finding has a RuleID, a File, a
StartLine, and a Fingerprint that does not contain the secret. This converter
reads those fields only. It never reads the Secret or the Match field, so a
secret value never reaches a report.
"""

import json

from forepass.core import sarif


def to_findings(stdout: str, *, mount_prefix: str = "/target") -> list[sarif.Finding]:
    """Converts gitleaks JSON output into findings.

    Args:
        stdout: The gitleaks standard output, a JSON array.
        mount_prefix: The path at which the target was mounted, stripped from the
            file path and the fingerprint so the report is target-relative.

    Returns:
        The findings parsed from the output. Malformed output yields no findings.
    """
    records = _parse(stdout)
    findings: list[sarif.Finding] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        finding = _finding_from_record(record, mount_prefix)
        if finding is not None:
            findings.append(finding)
    return findings


def _parse(stdout: str) -> list:
    """Parses the output as a JSON array, or returns an empty list."""
    text = stdout.strip()
    if not text:
        return []
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return []
    return value if isinstance(value, list) else []


def _finding_from_record(record: dict, mount_prefix: str) -> sarif.Finding | None:
    """Builds a finding from one gitleaks record, or None when it has no file."""
    file_path = record.get("File")
    if not isinstance(file_path, str) or not file_path:
        return None

    rule = str(record.get("RuleID") or "unknown")
    description = record.get("Description")
    message = description if isinstance(description, str) and description else f"{rule} secret detected."
    fingerprint = record.get("Fingerprint")

    return sarif.Finding(
        rule_id=f"secret.{rule}",
        message=message,
        uri=_strip_prefix(file_path, mount_prefix),
        start_line=_line_number(record),
        level="warning",
        fingerprint_key=_strip_prefix(fingerprint, mount_prefix) if isinstance(fingerprint, str) else None,
    )


def _line_number(record: dict) -> int | None:
    """Returns a positive start line, or None."""
    line = record.get("StartLine")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None


def _strip_prefix(path: str, prefix: str) -> str:
    """Removes the mount prefix and any leading slash from a path or fingerprint."""
    trimmed = path[len(prefix):] if path.startswith(prefix) else path
    return trimmed.lstrip("/")
