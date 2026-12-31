# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a95100e7-cec4-42e3-890b-c7fb1a9238e9
# Created: 2026

# COMPONENT: ForePassDetectSecretsConverter
# PURPOSE: Converts detect-secrets JSON output into ForePass findings.
# RELATES: [[ForePassDetectSecretsRunner]] [[ForePassSarif]] [[ForePassPlaceholderCredentials]]
# FLOW: detect-secrets stdout -> to_findings -> list of sarif.Finding
# SECURITY: Reads the type, line, and hashed secret only. A connection-string line is read in memory to drop a
#           placeholder.

"""The detect-secrets output converter.

detect-secrets prints a results map of filename to a list of findings. Each
finding has a type, a line number, and a hashed secret. This converter reads
those fields. detect-secrets never stores the raw secret, only its hash, so no
secret value reaches a report.
"""

import json
import re
from pathlib import Path

from forepass.core import sarif
from forepass.runners.secrets import placeholders
from forepass.runners import base

_SLUG_PATTERN = re.compile(r"[^a-z0-9]+")


def to_findings(stdout: str, *, mount_prefix: str = "/scan", source_root: Path | None = None) -> list[sarif.Finding]:
    """Converts detect-secrets JSON output into findings.

    Args:
        stdout: The detect-secrets standard output, a JSON object with a
            "results" map.
        mount_prefix: A path prefix to strip from a filename, in case the scan
            reported an absolute path.
        source_root: The target root, read to drop a connection string whose
            password is a placeholder. None keeps each finding.

    Returns:
        The findings parsed from the output. Malformed output yields no findings.
    """
    results = _results(stdout)
    findings: list[sarif.Finding] = []
    for file_findings in results.values():
        if not isinstance(file_findings, list):
            continue
        for record in file_findings:
            if isinstance(record, dict):
                finding = _finding_from_record(record, mount_prefix)
                if finding is not None:
                    findings.append(finding)
    return placeholders.without_placeholder_credentials(findings, source_root)


def _results(stdout: str) -> dict:
    """Parses the output and returns its results map. detect-secrets writes its report even when it finds nothing.

    Raises:
        base.UnreadableOutput: If the output is empty, is not JSON, or has no map of results (#503).
    """
    try:
        document = json.loads(stdout.strip())
    except json.JSONDecodeError as error:
        raise base.UnreadableOutput("The output is not JSON.") from error
    results = document.get("results") if isinstance(document, dict) else None
    if not isinstance(results, dict):
        raise base.UnreadableOutput("The report has no map of results.")
    return results


def _finding_from_record(record: dict, mount_prefix: str) -> sarif.Finding | None:
    """Builds a finding from one detect-secrets record, or None when it has no file."""
    file_path = record.get("filename")
    if not isinstance(file_path, str) or not file_path:
        return None

    secret_type = str(record.get("type") or "unknown")
    slug = _slug(secret_type)
    verified = bool(record.get("is_verified"))
    hashed = record.get("hashed_secret")
    status = "verified" if verified else "unverified"

    return sarif.Finding(
        rule_id=rule_id(secret_type),
        message=f"{secret_type} detected ({status}).",
        uri=_strip_prefix(file_path, mount_prefix),
        start_line=_line_number(record),
        level="error" if verified else "warning",
        fingerprint_key=f"{slug}:{hashed}" if isinstance(hashed, str) else None,
    )


def rule_id(secret_type: str) -> str:
    """Returns ForePass's rule for a secret type of detect-secrets, such as secret.github-token."""
    return f"secret.{_slug(secret_type)}"


def _slug(text: str) -> str:
    """Returns a lowercase, hyphenated slug of a detector type."""
    return _SLUG_PATTERN.sub("-", text.lower()).strip("-") or "unknown"


def _line_number(record: dict) -> int | None:
    """Returns a positive line number, or None."""
    line = record.get("line_number")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None


def _strip_prefix(path: str, prefix: str) -> str:
    """Removes a mount prefix and any leading ./ or / from a filename."""
    trimmed = path[len(prefix):] if path.startswith(prefix) else path
    trimmed = trimmed.lstrip("/")
    return trimmed[2:] if trimmed.startswith("./") else trimmed
