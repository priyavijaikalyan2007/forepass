# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5daebf5b-a8e6-48bc-944d-2e1c1c294f4e
# Created: 2026

# COMPONENT: ForePassEslintConverter
# PURPOSE: Converts the ESLint JSON output into ForePass findings.
# RELATES: [[ForePassEslintRunner]] [[ForePassSarif]]
# FLOW: ESLint stdout -> to_findings -> list of sarif.Finding
# SECURITY: Never reads the source field, which holds the whole file text, so no secret leaks.

"""The ESLint output converter.

ESLint writes a JSON array, one entry per file, each with a messages list. A
message has a rule identifier, a severity, a message, and a line. This converter
reads those fields.

Each ESLint result also carries a source field with the whole file text, which
can hold a secret. This converter never reads that field. It also drops a
message with no rule identifier, such as a parse error, because that is not a
security finding.
"""

import json
from pathlib import Path

from forepass.core import line_keys, sarif

# ESLint severity maps to the SARIF level. Two is an error, one is a warning.
_LEVEL_BY_SEVERITY = {2: "error", 1: "warning"}


def to_findings(stdout: str, *, mount_prefix: str = "/scan", source_root: Path | None = None) -> list[sarif.Finding]:
    """Converts the ESLint JSON output into findings.

    Args:
        stdout: The ESLint standard output, a JSON array of file results.
        mount_prefix: The path at which the target was mounted, stripped from
            each file path so the report is target-relative.
        source_root: The target root, read to key each finding on its source
            line, so the fingerprint survives a line move. None keeps no key.

    Returns:
        The findings parsed from the output. Malformed output yields no findings.
    """
    results = _results(stdout)
    findings: list[sarif.Finding] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        uri = _strip_prefix(str(result.get("filePath") or ""), mount_prefix)
        if not uri:
            continue
        for message in result.get("messages", []):
            if isinstance(message, dict):
                finding = _finding_from_message(message, uri)
                if finding is not None:
                    findings.append(finding)
    return line_keys.with_line_keys(findings, source_root)


def _results(stdout: str) -> list:
    """Parses the output and returns its result array, or an empty list."""
    text = stdout.strip()
    if not text:
        return []
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return []
    return document if isinstance(document, list) else []


def _finding_from_message(message: dict, uri: str) -> sarif.Finding | None:
    """Builds a finding from one ESLint message, or None when it has no rule."""
    rule_id = message.get("ruleId")
    if not isinstance(rule_id, str) or not rule_id:
        return None

    severity = message.get("severity")
    text = message.get("message")
    return sarif.Finding(
        rule_id=rule_id,
        message=text if isinstance(text, str) and text else rule_id,
        uri=uri,
        start_line=_line_number(message),
        level=_LEVEL_BY_SEVERITY.get(severity, "warning") if isinstance(severity, int) else "warning",
    )


def _line_number(message: dict) -> int | None:
    """Returns a positive line number, or None."""
    line = message.get("line")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None


def _strip_prefix(path: str, prefix: str) -> str:
    """Removes the mount prefix and any leading ./ or / from a path."""
    trimmed = path[len(prefix):] if path.startswith(prefix) else path
    trimmed = trimmed.lstrip("/")
    return trimmed[2:] if trimmed.startswith("./") else trimmed
