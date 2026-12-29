# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: c6554af5-fb79-47bc-992b-fd4bf1ea4267
# Created: 2026

# COMPONENT: ForePassDotnetConverter
# PURPOSE: Converts the Roslyn compiler SARIF (ErrorLog) into ForePass findings.
# RELATES: [[ForePassDotnetRunner]] [[ForePassSarif]]
# FLOW: compiler ErrorLog SARIF files -> to_findings_from_dir -> list of sarif.Finding
# SECURITY: Reads the rule, file, line, and message. It never reads a region snippet.

"""The .NET output converter.

The .NET compiler writes SARIF through its ErrorLog property, one file per
project and per target framework. Each file holds the analyzer diagnostics for
that compilation. This converter reads those files and keeps the findings that
belong in a security pre-pass.

It keeps the built-in security analyzer rules (the CA prefix) and the Security
Code Scan rules (the SCS prefix). It keeps the Roslynator rules (the RCS prefix),
the built-in performance rules (the CA18xx range), and the dispose rules. It
lowers them to the note level by default, because they are maintainability,
performance, and resource use, per decision D33. The setting `note_categories`
can keep the compiler's level for them instead. It drops the plain compiler
diagnostics (the CS prefix) and any other prefix, which would otherwise flood a
security report.

A SARIF result region can carry a code snippet, which may hold a secret. This
converter never reads the region snippet, so no source text reaches a report.
"""

import json
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer import categories
from forepass.runners import base

_SARIF_LEVELS = {"error", "warning", "note"}

# The category map decides which rules the runner keeps: the security rules, the
# logic rules, Roslynator, and the performance and dispose rules. A rule in a
# note category is a note unless the setting `note_categories` leaves its
# category out. A rule with no category, such as a plain compiler warning, is
# dropped.
_CATEGORY_MAP = categories.CategoryMap()

_FILE_SCHEME = "file://"


def to_findings_from_dir(
    directory: Path,
    *,
    mount_prefix: str = "/work/src",
    honor_in_source: bool = True,
    source_root: Path | None = None,
    note_categories: frozenset[str] = categories.NOTE_CATEGORIES,
    unreadable: list[str] | None = None,
) -> list[sarif.Finding]:
    """Converts every SARIF file in a directory into findings, deduplicated.

    A build writes one SARIF file per project and per target framework, so the
    same finding can appear in several files. This collapses duplicates by the
    rule, the file, and the line, so a multi-framework build reports each
    finding once.

    Args:
        directory: The folder that holds the compiler SARIF files.
        mount_prefix: The container path at which the scratch source was
            mounted, stripped from each file path.
        honor_in_source: Whether to drop a result that the source suppressed.
        source_root: The target root, read to key each finding on its source
            line, so the fingerprint survives a line move. None keeps no key.
        note_categories: The categories reported as notes, from the setting
            `note_categories`.
        unreadable: A list that gets the name of each SARIF file that does not parse (#503).

    Returns:
        The deduplicated findings from every SARIF file in the folder.
    """
    if not directory.is_dir():
        return []
    seen: set[tuple[str, str, int | None]] = set()
    findings: list[sarif.Finding] = []
    for path in sorted(directory.glob("*.sarif")):
        try:
            text = path.read_text(encoding="utf-8")
            read = to_findings(
                text, mount_prefix=mount_prefix, honor_in_source=honor_in_source, note_categories=note_categories
            )
        except (OSError, UnicodeDecodeError, base.UnreadableOutput):
            if unreadable is not None:
                unreadable.append(path.name)
            continue
        for finding in read:
            key = (finding.rule_id, finding.uri, finding.start_line)
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return line_keys.with_line_keys(findings, source_root)


def to_findings(
    text: str,
    *,
    mount_prefix: str = "/work/src",
    honor_in_source: bool = True,
    note_categories: frozenset[str] = categories.NOTE_CATEGORIES,
) -> list[sarif.Finding]:
    """Converts one compiler SARIF document into findings.

    The compiler applies `#pragma warning disable` and `SuppressMessage` itself,
    and it keeps each such result in its log with an "inSource" suppression. The
    default inline mode drops those results. A stricter mode keeps them.

    Args:
        text: The SARIF log as text.
        mount_prefix: The container path to strip from each file path.
        honor_in_source: Whether to drop a result that the source suppressed.
        note_categories: The categories reported as notes.

    Returns:
        The kept findings.

    Raises:
        base.UnreadableOutput: If the text is not a SARIF log with a list of runs, as the compiler always writes.
    """
    findings: list[sarif.Finding] = []
    for run in _runs(text):
        levels = sarif.rule_levels(run)
        for result in run.get("results", []):
            if isinstance(result, dict):
                if honor_in_source and sarif.suppressed_in_source(result):
                    continue
                finding = _finding_from_result(result, mount_prefix, levels, note_categories)
                if finding is not None:
                    findings.append(finding)
    return findings


def _runs(text: str) -> list:
    """Parses the SARIF log and returns its runs.

    Raises:
        base.UnreadableOutput: If the log is empty, is not JSON, or has no list of runs (#503).
    """
    try:
        log = json.loads(text.strip())
    except json.JSONDecodeError as error:
        raise base.UnreadableOutput("A SARIF log of the compiler is not JSON.") from error
    runs = log.get("runs") if isinstance(log, dict) else None
    if not isinstance(runs, list):
        raise base.UnreadableOutput("A SARIF log of the compiler has no list of runs.")
    return runs


def _finding_from_result(
    result: dict, mount_prefix: str, levels: dict[str, str], note_categories: frozenset[str]
) -> sarif.Finding | None:
    """Builds a finding from one result, or None when it is dropped or has no file."""
    rule_id = result.get("ruleId")
    if not isinstance(rule_id, str) or not rule_id:
        return None

    level = _level_for(rule_id, sarif.result_level(result, levels), note_categories)
    if level is None:
        return None  # a rule prefix we do not report

    location = _physical_location(result)
    if location is None:
        return None
    uri = location.get("artifactLocation", {}).get("uri")
    if not isinstance(uri, str) or not uri:
        return None

    message = result.get("message", {}).get("text")
    return sarif.Finding(
        rule_id=rule_id,
        message=message if isinstance(message, str) and message else rule_id,
        uri=_strip_prefix(uri, mount_prefix),
        start_line=_start_line(location),
        level=level,
    )


def _level_for(rule_id: str, raw_level: object, note_categories: frozenset[str]) -> str | None:
    """Returns the report level for a rule, or None when the rule is dropped."""
    category = _CATEGORY_MAP.category_of("dotnet", rule_id)
    if category is None:
        return None
    if category in note_categories:
        return "note"
    # A category that the setting took off the note list keeps the tool's level.
    return raw_level if raw_level in _SARIF_LEVELS else "warning"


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


def _strip_prefix(path: str, mount_prefix: str) -> str:
    """Removes the file scheme, the mount prefix, and any leading slash."""
    without_scheme = path[len(_FILE_SCHEME):] if path.startswith(_FILE_SCHEME) else path
    without_scheme = without_scheme.lstrip("/")
    prefix = mount_prefix.lstrip("/")
    if without_scheme.startswith(prefix):
        without_scheme = without_scheme[len(prefix):]
    return without_scheme.lstrip("/")
