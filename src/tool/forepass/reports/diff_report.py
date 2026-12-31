# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5c7c9de4-7109-428e-aea7-47d8b1aa822d
# Created: 2026

# COMPONENT: ForePassDiffReport
# PURPOSE: Renders diff.md and diff.sarif from compared findings.
# RELATES: [[ForePassComparison]] [[ForePassRunWriter]] [[ForePassDiffCommand]]
# FLOW: NormalizationReport or comparison.compare -> compared findings -> Markdown and SARIF
# SECURITY: Prints the file, line, rule, and tool of a finding, never its message.

"""The diff report writer.

The code track and `forepass diff` both describe a change from an earlier run
with this module. `diff.md` lists each new, updated, unchanged, and fixed
finding by its file, line, rule, and tool. It never prints a message, because a
message can hold the secret that a finding is about. `diff.sarif` holds each
finding with its SARIF baseline state, so a tool can read the change without
parsing prose.
"""

import dataclasses
import json
from collections.abc import Sequence

from forepass.core import sarif
from forepass.normalizer.comparison import ComparedFinding, DiffState, fingerprint_of
from forepass.normalizer.core import FindingState, NormalizationReport
from forepass.reports import escape
from forepass.reports.run_comparison import RunComparison, entry_scope

# The diff.md sections, in order, with the heading word for each state.
_SECTIONS: tuple[tuple[DiffState, str], ...] = (
    (DiffState.NEW, "New"),
    (DiffState.UPDATED, "Updated"),
    (DiffState.ABSENT, "Fixed"),
    (DiffState.UNCHANGED, "Unchanged"),
)

_STATE_OF: dict[FindingState, DiffState] = {
    FindingState.NEW: DiffState.NEW,
    FindingState.EXISTING: DiffState.UNCHANGED,
    FindingState.UPDATED: DiffState.UPDATED,
}


def from_report(report: NormalizationReport) -> list[ComparedFinding]:
    """Converts a normalization report into compared findings.

    Args:
        report: The normalized findings of a run, labeled against its baseline.

    Returns:
        Each present finding with its state, then each fixed finding whose
        earlier result the baseline held.
    """
    compared: list[ComparedFinding] = []
    newly = set(report.newly_accepted)
    for finding in report.findings:
        item = _compared(_STATE_OF[finding.state], finding.tool_name, finding.result, finding.changes)
        compared.append(dataclasses.replace(item, newly_accepted=finding.fingerprint in newly))
    for tool_name, result in report.fixed_entries:
        compared.append(_compared(DiffState.ABSENT, tool_name, result, ()))
    return compared


def render_comparison(compared: RunComparison, *, header: Sequence[str] = ()) -> str:
    """Builds diff.md from a comparison of two runs, as the scan and `forepass diff` both write it (#505).

    Args:
        compared: The comparison.
        header: Lines that name the compared runs, shown under the title.
    """
    lines = list(header)
    if compared.not_checked:
        lines.append(
            f"Not checked: {len(compared.not_checked)} earlier finding(s), since their runner, or the part of it that"
            " found them, did not run in the current run. They are not fixed."
        )
    if compared.suppressed:
        lines.append(
            f"Suppressed: {len(compared.suppressed)} earlier finding(s) are suppressed in the current run, so they"
            " are not fixed. The section below lists them."
        )
    if compared.out_of_scope:
        lines.append(
            f"Out of the scope: {len(compared.out_of_scope)} earlier finding(s) lie in a path that the current run"
            " omitted, so they are not fixed. The section below lists them."
        )
    if compared.outside_slice:
        lines.append(
            f"Outside a slice: {compared.outside_slice} finding(s) lie in a path that only one of the runs covered."
            " The diff omits them."
        )
    lines += compared.limits
    entries = compared.new_entries if compared.new_entries is not None else compared.current_entries
    changed = bool(compared.suppressed or compared.out_of_scope or entries)
    text = render_markdown(
        compared.compared, header=lines, newly=compared.newly_accepted(), other_change=changed
    )
    extra: list[str] = []
    if entries:
        known = compared.new_entries is not None
        title = "New suppression entries" if known else "Suppression entries of the current run"
        # A new entry can hide a finding, so each one shows, even when it matches nothing (D27).
        extra += [f"## {title} ({len(entries)})", ""]
        extra += [
            f"- {_source(entry)}: {_suppression_scope(entry)}. It removed {count} finding(s)."
            for entry, count in entries
        ]
        extra.append("")
    for title, items in (("Suppressed since the baseline", compared.suppressed),
                         ("Out of the scope since the baseline", compared.out_of_scope)):
        if items:
            extra += [f"## {title} ({len(items)})", ""]
            extra += [_line(_compared(DiffState.UNCHANGED, tool, result, ())) for tool, result in _sorted(items)]
            extra.append("")
    return text + ("\n" + "\n".join(extra) if extra else "")


def render_markdown(
    compared: Sequence[ComparedFinding],
    *,
    fixed_without_detail: int = 0,
    header: Sequence[str] = (),
    newly: Sequence[ComparedFinding] | None = None,
    other_change: bool = False,
) -> str:
    """Builds diff.md: a count for each state, then a section for each state.

    Args:
        compared: The compared findings.
        fixed_without_detail: Fixed findings whose earlier result is unknown,
            because the baseline held only fingerprints.
        header: Lines that name the compared runs, shown under the title.
        newly: The newly accepted risks, one for each register entry, or None to take each newly accepted finding.
        other_change: Whether the comparison holds a change that no state shows, such as a new suppression.

    Returns:
        The Markdown text.
    """
    by_state = {state: [item for item in compared if item.state is state] for state, _ in _SECTIONS}
    fixed_count = len(by_state[DiffState.ABSENT]) + fixed_without_detail

    lines = ["# Change from the baseline", ""]
    # Each line of the header is a paragraph of its own, or a list item, so no two notes read as one paragraph.
    for line in header:
        lines += [line, ""]
    lines += ["| State | Count |", "|---|---|"]
    for state, word in _SECTIONS:
        count = fixed_count if state is DiffState.ABSENT else len(by_state[state])
        lines.append(f"| {word.lower()} | {count} |")
    if newly is None:
        newly = sorted((item for item in compared if item.newly_accepted), key=lambda item: (item.uri, item.rule_id))
    lines.append(f"| newly accepted | {len(newly)} |")
    ended = sorted((item for item in compared if item.acceptance_ended), key=lambda item: (item.uri, item.rule_id))
    lines.append(f"| acceptance ended | {len(ended)} |")
    lines.append("")

    quiet = not by_state[DiffState.NEW] and not by_state[DiffState.UPDATED] and fixed_count == 0 and not newly
    if quiet and not ended and not other_change:
        lines += ["No change from the baseline.", ""]

    if ended:
        # A finding whose acceptance ended is active again, and a high one fails the run (#508).
        lines += [f"## Acceptance ended ({len(ended)})", ""]
        lines += [_line(item) for item in ended]
        lines.append("")

    if newly:
        # A new accepted-risk entry is a new way to hide a finding, so the diff names it.
        lines += [f"## Newly accepted risks ({len(newly)})", ""]
        lines += [_line(item) for item in newly]
        lines.append("")

    for state, word in _SECTIONS:
        items = sorted(by_state[state], key=lambda item: (item.uri, item.start_line or 0, item.rule_id))
        count = fixed_count if state is DiffState.ABSENT else len(items)
        if count == 0:
            continue
        lines += [f"## {word} findings ({count})", ""]
        lines += [_line(item) for item in items]
        if state is DiffState.ABSENT and fixed_without_detail:
            lines.append(f"- {fixed_without_detail} more fixed finding(s). The baseline did not record their details.")
        lines.append("")
    return "\n".join(lines)


def _suppression_scope(entry: object) -> str:
    """Describes what a suppression entry covers."""
    return entry_scope(entry, escape.code) if isinstance(entry, dict) else "an entry"


def _source(entry: object) -> str:
    """Returns the file of a suppression entry as a code span, or "settings" for settings that no file gave."""
    source = entry.get("source", "settings") if isinstance(entry, dict) else "settings"
    return "settings" if source == "settings" else escape.code(source)


def _sorted(entries: Sequence[tuple[str, dict]]) -> list[tuple[str, dict]]:
    """Sorts findings by file, line, and rule."""
    return sorted(entries, key=lambda entry: (_location_of(entry[1])[0], _location_of(entry[1])[1] or 0,
                                              str(entry[1].get("ruleId", ""))))


def render_sarif(compared: Sequence[ComparedFinding]) -> str:
    """Builds diff.sarif: one run for each tool, each result with its baselineState."""
    by_tool: dict[str, list[ComparedFinding]] = {}
    for item in compared:
        by_tool.setdefault(item.tool_name, []).append(item)

    runs: list[dict] = []
    for tool_name in sorted(by_tool):
        items = by_tool[tool_name]
        rules = sorted({item.rule_id for item in items})
        runs.append(
            {
                "tool": {"driver": {"name": tool_name, "rules": [{"id": rule} for rule in rules]}},
                "results": [item.result for item in items],
            }
        )
    log = {"version": sarif.SARIF_VERSION, "$schema": sarif.SARIF_SCHEMA, "runs": runs}
    return json.dumps(log, indent=2, sort_keys=True) + "\n"


def _compared(state: DiffState, tool_name: str, result: dict, changes: tuple[str, ...]) -> ComparedFinding:
    """Builds a compared finding from a SARIF result."""
    location = _location_of(result)
    return ComparedFinding(
        state=state,
        tool_name=tool_name,
        rule_id=str(result.get("ruleId", "")),
        uri=location[0],
        start_line=location[1],
        level=str(result.get("level", "warning")),
        fingerprint=fingerprint_of(result),
        result={**result, "baselineState": state.value},
        changes=changes,
    )


def _location_of(result: dict) -> tuple[str, int | None]:
    """Returns the file and the start line of a SARIF result."""
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations or not isinstance(locations[0], dict):
        return "", None
    physical = locations[0].get("physicalLocation", {})
    uri = str(physical.get("artifactLocation", {}).get("uri", ""))
    line = physical.get("region", {}).get("startLine")
    return uri, line if isinstance(line, int) else None


def _line(item: ComparedFinding) -> str:
    """Formats one finding as a list line: level, rule, location, tool, and changes."""
    # The rule, the path, and the tool come from a tool, the target, or a baseline file, so each is escaped (#524).
    where = f"{item.uri}:{item.start_line}" if item.start_line is not None else item.uri
    text = (
        f"- {escape.text(item.level)} {escape.code(item.rule_id)} {escape.code(where)}"
        f" ({escape.text(item.tool_name)})"
    )
    if item.changes:
        text += f": the {_join(item.changes)} changed"
    return text


def _join(words: Sequence[str]) -> str:
    """Joins words with commas and a final "and"."""
    if len(words) == 1:
        return words[0]
    return ", ".join(words[:-1]) + " and " + words[-1]
