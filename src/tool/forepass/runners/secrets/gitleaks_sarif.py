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
# SECURITY: Hashes the secret for the fingerprint key and keeps only the hash. No secret reaches a finding.

"""The gitleaks output converter.

gitleaks prints a JSON array of findings. Each finding has a RuleID, a File, a
StartLine, and the Secret. This converter reads the rule, the file, and the
line. It hashes the Secret for the fingerprint key, as detect-secrets does, and
keeps only the hash. It never reads the Match field. No secret value reaches a
finding or a report.
"""

import hashlib
import json

from forepass.core import sarif
from forepass.runners import base


def to_findings(stdout: str, *, mount_prefix: str = "/scan") -> list[sarif.Finding]:
    """Converts gitleaks JSON output into findings.

    Args:
        stdout: The gitleaks standard output, a JSON array.
        mount_prefix: The path at which the target was mounted, stripped from the
            file path and the fingerprint so the report is target-relative.

    Returns:
        The findings parsed from the output.

    Raises:
        base.UnreadableOutput: If the output is not the JSON array that gitleaks always writes.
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
    """Parses the output as a JSON array, which gitleaks writes even when it finds nothing.

    Raises:
        base.UnreadableOutput: If the output is empty or is not a JSON array (#503).
    """
    try:
        value = json.loads(stdout.strip())
    except json.JSONDecodeError as error:
        raise base.UnreadableOutput("The output is not JSON.") from error
    if not isinstance(value, list):
        raise base.UnreadableOutput("The output is not a JSON array.")
    return value


def _finding_from_record(record: dict, mount_prefix: str) -> sarif.Finding | None:
    """Builds a finding from one gitleaks record, or None when it has no file."""
    file_path = record.get("File")
    if not isinstance(file_path, str) or not file_path:
        return None

    rule = str(record.get("RuleID") or "unknown")
    description = record.get("Description")
    message = description if isinstance(description, str) and description else f"{rule} secret detected."
    secret = record.get("Secret")

    return sarif.Finding(
        rule_id=f"secret.{rule}",
        message=message,
        uri=_strip_prefix(file_path, mount_prefix),
        start_line=_line_number(record),
        level="warning",
        fingerprint_key=_secret_key(rule, secret),
    )


def _secret_key(rule: str, secret: object) -> str | None:
    """Returns a fingerprint key from the rule and a hash of the secret, or None.

    The gitleaks Fingerprint field holds the start line, so a moved secret
    would get a new fingerprint. A hash of the secret stays the same. The key
    holds the hash only, never the secret.
    """
    if not isinstance(secret, str) or not secret:
        return None
    return f"{rule}:{hashlib.sha256(secret.encode('utf-8')).hexdigest()}"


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
