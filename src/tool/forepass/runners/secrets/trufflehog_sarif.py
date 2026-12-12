# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5a81d703-4444-4979-b1f1-3503c6fb297f
# Created: 2026

# COMPONENT: ForePassTruffleHogConverter
# PURPOSE: Converts TruffleHog JSON lines into ForePass findings.
# RELATES: [[ForePassTruffleHogRunner]] [[ForePassSarif]]
# FLOW: TruffleHog stdout -> to_findings -> list of sarif.Finding
# SECURITY: Reads the redacted value only. It never reads or emits the raw secret.

"""The TruffleHog output converter.

TruffleHog prints one JSON object per finding. This converter reads that output
and produces ForePass findings. It reads the redacted value for the fingerprint,
never the raw secret, so a secret value never reaches a report.
"""

import json

from forepass.core import sarif


def to_findings(stdout: str, *, mount_prefix: str = "/target") -> list[sarif.Finding]:
    """Converts TruffleHog JSON-line output into findings.

    Args:
        stdout: The TruffleHog standard output, one JSON object per line.
        mount_prefix: The path at which the target was mounted, stripped from
            each file path so the report shows a target-relative path.

    Returns:
        The findings parsed from the output. Lines that do not parse are skipped.
    """
    findings: list[sarif.Finding] = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        record = _parse_line(stripped)
        if record is None:
            continue
        finding = _finding_from_record(record, mount_prefix)
        if finding is not None:
            findings.append(finding)
    return findings


def _parse_line(line: str) -> dict | None:
    """Parses one line as a JSON object, or returns None when it does not parse."""
    try:
        value = json.loads(line)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _finding_from_record(record: dict, mount_prefix: str) -> sarif.Finding | None:
    """Builds a finding from one TruffleHog record, or None when it is not a file hit."""
    file_path = _file_path(record)
    if file_path is None:
        return None

    detector = str(record.get("DetectorName") or "unknown")
    verified = bool(record.get("Verified"))
    redacted = record.get("Redacted")
    status = "verified" if verified else "unverified"

    return sarif.Finding(
        rule_id=f"secret.{detector.lower()}",
        message=f"{detector} secret detected ({status}).",
        uri=_strip_prefix(file_path, mount_prefix),
        start_line=_line_number(record),
        level="error" if verified else "warning",
        fingerprint_key=f"{detector}:{redacted}" if isinstance(redacted, str) else None,
    )


def _filesystem_data(record: dict) -> dict:
    """Returns the Filesystem source metadata, or an empty mapping."""
    data = record.get("SourceMetadata")
    for key in ("Data", "Filesystem"):
        data = data.get(key) if isinstance(data, dict) else None
    return data if isinstance(data, dict) else {}


def _file_path(record: dict) -> str | None:
    """Returns the file path of a filesystem finding, or None for another source."""
    file_path = _filesystem_data(record).get("file")
    return file_path if isinstance(file_path, str) and file_path else None


def _line_number(record: dict) -> int | None:
    """Returns a positive one-based line number, or None when absent."""
    line = _filesystem_data(record).get("line")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None


def _strip_prefix(path: str, prefix: str) -> str:
    """Removes the mount prefix and any leading slash from a path."""
    trimmed = path[len(prefix):] if path.startswith(prefix) else path
    return trimmed.lstrip("/")
