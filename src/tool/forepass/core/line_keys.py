# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: bcdd5421-c758-4b7d-aa6c-8ee514253c25
# Created: 2026

# COMPONENT: ForePassLineKeys
# PURPOSE: Gives a code finding a fingerprint key from its source line, so the fingerprint survives a line move.
# RELATES: [[ForePassSarif]] [[ForePassComparison]]
# FLOW: converter findings + target root -> with_line_keys -> findings with a stable fingerprint key
# SECURITY: Reads the target read-only, inside the target root only. The key holds a hash, never the line text.

"""Stable fingerprint keys for code findings.

A code-security tool reports a rule, a file, and a line. Without a key, the
fingerprint holds the line number, so a finding that moves gets a new
fingerprint, and a comparison reports it as fixed and new. This module reads
the flagged line from the target and keys the finding on a hash of that line,
with its whitespace collapsed. A move or a new indent then keeps the
fingerprint. An edit of the flagged line itself gives a new fingerprint.

When the file or the line cannot be read, the finding keeps no key, and the
fingerprint falls back to the message and the line. `sarif.build_log` numbers
two findings that share a key, so identical lines in one file stay apart.
"""

import dataclasses
import hashlib
from collections.abc import Sequence
from pathlib import Path

from forepass.core.sarif import Finding

# A larger source file is skipped. Its findings keep the fallback fingerprint.
_MAX_FILE_BYTES = 8 * 1024 * 1024
_DIGEST_CHARS = 32


def with_line_keys(findings: Sequence[Finding], source_root: Path | None) -> list[Finding]:
    """Adds a line key to each finding that has a line and no key.

    Args:
        findings: The findings of one runner, in any order.
        source_root: The target root that the finding paths are relative to,
            or None to leave the findings as they are.

    Returns:
        The findings in their order, each with a line key where one can be made.
    """
    if source_root is None:
        return list(findings)
    root = source_root.resolve()
    lines_by_uri: dict[str, list[str] | None] = {}
    keyed: list[Finding] = []
    for finding in findings:
        digest = _line_digest(finding, root, lines_by_uri)
        keyed.append(finding if digest is None else dataclasses.replace(finding, fingerprint_key=f"line:{digest}"))
    return keyed


def _line_digest(finding: Finding, root: Path, lines_by_uri: dict[str, list[str] | None]) -> str | None:
    """Returns the hash of the flagged line, or None when no key applies."""
    if finding.fingerprint_key is not None or finding.start_line is None:
        return None
    if finding.uri not in lines_by_uri:
        lines_by_uri[finding.uri] = _read_lines(root, finding.uri)
    lines = lines_by_uri[finding.uri]
    if lines is None or finding.start_line > len(lines):
        return None
    normalized = " ".join(lines[finding.start_line - 1].split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:_DIGEST_CHARS]


def _read_lines(root: Path, uri: str) -> list[str] | None:
    """Reads the lines of a file inside the root, or returns None."""
    try:
        path = (root / uri).resolve()
    except (OSError, RuntimeError):
        return None
    # A path that leaves the root, such as through a link, is never read.
    if not path.is_relative_to(root) or not path.is_file():
        return None
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
