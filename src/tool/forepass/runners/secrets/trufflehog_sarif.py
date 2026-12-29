# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5a81d703-4444-4979-b1f1-3503c6fb297f
# Created: 2026

# COMPONENT: ForePassTruffleHogConverter
# PURPOSE: Converts TruffleHog JSON lines into ForePass findings.
# RELATES: [[ForePassTruffleHogRunner]] [[ForePassSarif]] [[ForePassPlaceholderCredentials]]
# FLOW: TruffleHog stdout -> to_findings -> list of sarif.Finding
# SECURITY: Hashes the raw secret in memory for the fingerprint and keeps only the hash. It never emits the secret.

"""The TruffleHog output converter.

TruffleHog prints one JSON object per finding. This converter reads that output
and produces ForePass findings. The fingerprint holds a sha256 hash of the raw
secret, made in memory, so two secrets in one file keep their own fingerprints.
Only the hash is kept, so a secret value never reaches a report.
"""

import hashlib
import json
from pathlib import Path

from forepass.core import sarif
from forepass.runners.secrets import placeholders


def to_findings(stdout: str, *, mount_prefix: str = "/scan", source_root: Path | None = None) -> list[sarif.Finding]:
    """Converts TruffleHog JSON-line output into findings.

    Args:
        stdout: The TruffleHog standard output, one JSON object per line.
        mount_prefix: The path at which the target was mounted, stripped from
            each file path so the report shows a target-relative path.
        source_root: The target root, read to drop a connection string whose
            password is a placeholder. None keeps each finding.

    Returns:
        The findings parsed from the output. A line that does not parse is skipped, and unreadable_lines counts it.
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
    return placeholders.without_placeholder_credentials(findings, source_root)


def unreadable_lines(stdout: str) -> int:
    """Returns how many lines of the output are not a JSON object, which TruffleHog writes for each finding (#503)."""
    return sum(1 for line in stdout.splitlines() if line.strip() and _parse_line(line.strip()) is None)


def _secret_key(detector: str, raw: object) -> str | None:
    """Returns a fingerprint key from the detector and a hash of the secret, or None.

    The Redacted field is empty for many detectors, such as GitHub, so a key on
    it would give each such secret in a file the same key. A hash of the secret
    tells them apart and stays the same when the secret moves. The key holds
    the hash only, never the secret.
    """
    if not isinstance(raw, str) or not raw:
        return None
    return f"{detector}:{hashlib.sha256(raw.encode('utf-8')).hexdigest()}"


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
    status = "verified" if verified else "unverified"

    return sarif.Finding(
        rule_id=f"secret.{detector.lower()}",
        message=f"{detector} secret detected ({status}).",
        uri=_strip_prefix(file_path, mount_prefix),
        start_line=_line_number(record),
        level="error" if verified else "warning",
        fingerprint_key=_secret_key(detector, record.get("Raw")),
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
