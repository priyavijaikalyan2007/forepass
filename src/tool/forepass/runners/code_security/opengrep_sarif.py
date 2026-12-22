# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a03f86c2-80c8-4d84-9cf5-d35e0a61c1fd
# Created: 2026

# COMPONENT: ForePassOpengrepConverter
# PURPOSE: Converts the Opengrep SARIF output into ForePass findings.
# RELATES: [[ForePassOpengrepRunner]] [[ForePassSarif]]
# FLOW: Opengrep SARIF stdout -> to_findings -> list of sarif.Finding
# SECURITY: Reads the rule, file, line, and message. It escapes nothing here; the writers escape.

"""The Opengrep output converter.

Opengrep writes SARIF. This converter reads that SARIF and produces ForePass
findings, so Opengrep joins the same normalizer and fingerprints as the other
runners. It strips the mount prefix from each path and defaults a missing level
to a warning. A finding in a note category, such as maintainability, is a note.
"""

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer.categories import NOTE_CATEGORIES

_LEVELS = {"error", "warning", "note"}


def to_findings(
    stdout: str,
    *,
    mount_prefix: str = "/scan",
    honor_in_source: bool = True,
    source_root: Path | None = None,
    category_of: Callable[[str], str | None] | None = None,
    note_categories: frozenset[str] = NOTE_CATEGORIES,
    row_of: Callable[[str], str | None] | None = None,
) -> list[sarif.Finding]:
    """Converts the Opengrep SARIF output into findings.

    Opengrep keeps a result that a `nosem` comment hides, and marks it with an
    "inSource" suppression. The default inline mode drops such a result.

    Args:
        stdout: The Opengrep standard output, a SARIF log.
        mount_prefix: The path at which the target was mounted, stripped from
            each file path so the report is target-relative.
        honor_in_source: Whether to drop a result that a `nosem` comment hides.
        source_root: The target root, read to key each finding on its source
            line, so the fingerprint survives a line move. None keeps no key.
        category_of: Returns the category of a rule. A rule in a note category
            is reported as a note. None keeps each level as the rule sets it.
        note_categories: The categories reported as notes, from the setting
            `note_categories`. The default is maintainability and performance.
        row_of: Returns the taxonomy row of a rule, kept in the finding's "forepass/row" property. None keeps no
            row.

    Returns:
        The findings parsed from the SARIF. Malformed output yields no findings.
    """
    runs = _runs(stdout)
    findings: list[sarif.Finding] = []
    for run in runs:
        levels = sarif.rule_levels(run)
        for result in run.get("results", []):
            if isinstance(result, dict):
                if honor_in_source and sarif.suppressed_in_source(result):
                    continue
                finding = _finding_from_result(result, mount_prefix, levels)
                if finding is not None and row_of is not None and (row := row_of(finding.rule_id)):
                    properties = {**(finding.properties or {}), "forepass/row": row}
                    finding = dataclasses.replace(finding, properties=properties)
                if finding is not None:
                    findings.append(_capped(finding, category_of, note_categories))
    return line_keys.with_line_keys(findings, source_root)


def _capped(
    finding: sarif.Finding, category_of: Callable[[str], str | None] | None, note_categories: frozenset[str]
) -> sarif.Finding:
    """Returns the finding as a note when its rule is in a note category."""
    if category_of is None or category_of(finding.rule_id) not in note_categories:
        return finding
    return dataclasses.replace(finding, level="note")


def _runs(stdout: str) -> list:
    """Parses the SARIF log and returns its runs, or an empty list."""
    text = stdout.strip()
    if not text:
        return []
    try:
        log = json.loads(text)
    except json.JSONDecodeError:
        return []
    runs = log.get("runs") if isinstance(log, dict) else None
    return runs if isinstance(runs, list) else []


def _finding_from_result(result: dict, mount_prefix: str, levels: dict[str, str]) -> sarif.Finding | None:
    """Builds a finding from one Opengrep SARIF result, or None when it has no location.

    Opengrep leaves the level off each result, so the level comes from the rule.
    """
    location = _physical_location(result)
    if location is None:
        return None

    uri = location.get("artifactLocation", {}).get("uri")
    if not isinstance(uri, str) or not uri:
        return None

    rule_id = str(result.get("ruleId") or "opengrep.unknown")
    message = result.get("message", {}).get("text")
    level = sarif.result_level(result, levels)

    return sarif.Finding(
        rule_id=rule_id,
        message=message if isinstance(message, str) and message else rule_id,
        uri=_strip_prefix(uri, mount_prefix),
        start_line=_start_line(location),
        level=level if level in _LEVELS else "warning",
    )


def _physical_location(result: dict) -> dict | None:
    """Returns the first physical location of a result, or None."""
    locations = result.get("locations", [])
    if not locations:
        return None
    physical = locations[0].get("physicalLocation")
    return physical if isinstance(physical, dict) else None


def _start_line(location: dict) -> int | None:
    """Returns the start line of a location, or None."""
    line = location.get("region", {}).get("startLine")
    if isinstance(line, bool):
        return None
    return line if isinstance(line, int) and line > 0 else None


def _strip_prefix(path: str, prefix: str) -> str:
    """Removes the mount prefix and any leading slash from a path."""
    trimmed = path[len(prefix):] if path.startswith(prefix) else path
    return trimmed.lstrip("/")
