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
# SECURITY: Reads the rule, file, line, and message through sarif_input, which treats the log as untrusted (#522). A
#           log of the wrong shape raises UnreadableOutput. It escapes nothing here; the writers escape.

"""The Opengrep output converter.

Opengrep writes SARIF. This converter reads that SARIF and produces ForePass
findings, so Opengrep joins the same normalizer and fingerprints as the other
runners. It strips the mount prefix from each path and defaults a missing level
to a warning. A finding in a note category, such as maintainability, is a note.
"""

import dataclasses
import re
from collections.abc import Callable
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer.categories import NOTE_CATEGORIES
from forepass.runners import sarif_input

_LABEL = "The Opengrep log"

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
        The findings parsed from the SARIF.

    Raises:
        base.UnreadableOutput: If the output is empty, is not a SARIF log, or has a result of the wrong shape (#522).
    """
    findings: list[sarif.Finding] = []
    for run in sarif_input.read_runs(stdout, _LABEL):
        levels = sarif.rule_levels(run)
        for result in sarif_input.results_of(run, _LABEL):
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


# Opengrep names the file of a problem as "... at line /scan/src/App.java:12:".
_PROBLEM_PLACE = re.compile(r"at line (?P<path>/[^\s:]+):(?P<line>\d+):")


@dataclasses.dataclass(frozen=True)
class RunProblems:
    """The problems that Opengrep lists for a run, beside its findings (#485).

    Attributes:
        rule_files: Each rule file that did not load, relative to the rule folder, so its rules did not run.
        parse_errors: Each file that Opengrep could not fully parse, as (path, line), so it skipped part of it.
        other_errors: How many other errors the run lists.
    """

    rule_files: tuple[str, ...] = ()
    parse_errors: tuple[tuple[str, int], ...] = ()
    other_errors: int = 0


def run_problems(stdout: str, *, mount_prefix: str, rules_prefix: str) -> RunProblems:
    """Reads the tool's notifications of each run of a SARIF log.

    Args:
        stdout: Opengrep's SARIF output.
        mount_prefix: The target's folder in the container, which each file path starts with.
        rules_prefix: The rule folder in the container, which each rule file path starts with.

    Returns:
        The rule files that did not load, the files that did not fully parse, and a count of the other errors.
    """
    rule_files: list[str] = []
    parse_errors: list[tuple[str, int]] = []
    other = 0
    for run in sarif_input.read_runs(stdout, _LABEL):
        invocations = run.get("invocations") if isinstance(run, dict) else None
        for invocation in invocations if isinstance(invocations, list) else []:
            notes = invocation.get("toolExecutionNotifications") if isinstance(invocation, dict) else None
            for note in notes if isinstance(notes, list) else []:
                if not isinstance(note, dict):
                    continue
                message = note.get("message")
                text = message.get("text", "") if isinstance(message, dict) else ""
                text = text if isinstance(text, str) else ""
                place = _PROBLEM_PLACE.search(text)
                path = place["path"] if place else ""
                if path.startswith(rules_prefix + "/"):
                    name = path.removeprefix(rules_prefix + "/")
                    if name not in rule_files:
                        rule_files.append(name)
                elif text.startswith("Syntax error") and path.startswith(mount_prefix + "/") and place:
                    parse_errors.append((_parsed_path(path, mount_prefix), int(place["line"])))
                elif note.get("level") == "error":
                    other += 1
    return RunProblems(tuple(rule_files), tuple(dict.fromkeys(parse_errors)), other)


def _finding_from_result(result: dict, mount_prefix: str, levels: dict[str, str]) -> sarif.Finding | None:
    """Builds a finding from one Opengrep SARIF result, or None when it names no file.

    Opengrep leaves the level off each result, so the level comes from the rule.

    Raises:
        base.UnreadableOutput: If a field that ForePass reads has the wrong shape, or the path leaves the target.
    """
    location = sarif_input.physical_location(result, _LABEL)
    uri = sarif_input.artifact_uri(location, _LABEL) if location is not None else None
    if location is None or uri is None:
        return None
    rule_id = sarif_input.rule_id(result, _LABEL) or "opengrep.unknown"
    message = sarif_input.message_text(result, _LABEL)
    level = sarif.result_level(result, levels)
    return sarif.Finding(
        rule_id=rule_id,
        message=message or rule_id,
        uri=sarif_input.target_path(uri, mount_prefix, _LABEL),
        start_line=sarif_input.region_line(location, "startLine", _LABEL),
        level=level if level in _LEVELS else "warning",
    )


def _parsed_path(path: str, prefix: str) -> str:
    """Returns the target path of a file that Opengrep could not parse, from a notification's text.

    Raises:
        base.UnreadableOutput: If the path leaves the target.
    """
    return sarif_input.target_path(path, prefix, _LABEL)
