# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 06b9b5d2-e4e6-455e-bd5e-c06135349e24
# Created: 2026

# COMPONENT: ForePassComparison
# PURPOSE: Compares two finding sets by fingerprint: new, unchanged, updated, and absent.
# RELATES: [[ForePassNormalizerCore]] [[ForePassDiffReport]]
# FLOW: SARIF log -> entries_from_sarif -> compare(previous, current) -> compared findings
# SECURITY: Reads only the location, rule, level, and fingerprint. A change of message is
#           reported by name, so no message text, which can hold a secret, leaves this module.

"""The comparison of two finding sets.

The comparison matches findings by their ForePass fingerprint. The fingerprint
holds the tool, the rule, the file, and a stable key, so a finding that moves to
another line keeps it. Each finding gets one of the four SARIF baseline states:

- new: the fingerprint is only in the current set.
- unchanged: the fingerprint is in both sets, with the same level, line, and message.
- updated: the fingerprint is in both sets, and the level, the line, or the message changed.
- absent: the fingerprint is only in the earlier set, so the finding is fixed.

A finding without a fingerprint cannot be matched, so it is always new.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum

from forepass.core import sarif

FINGERPRINT_KEY = "forepass/v1"

# A finding from a SARIF log: the name of the tool and the SARIF result.
Entry = tuple[str, dict]


class DiffState(Enum):
    """The state of a finding against an earlier run, as SARIF names it."""

    NEW = "new"
    UNCHANGED = "unchanged"
    UPDATED = "updated"
    ABSENT = "absent"


@dataclass(frozen=True)
class ComparedFinding:
    """One finding with its state against the earlier run.

    Attributes:
        state: The baseline state.
        tool_name: The tool that reported the finding.
        rule_id: The rule identifier.
        uri: The file path.
        start_line: The one-based line, or None.
        level: The SARIF level.
        fingerprint: The ForePass fingerprint, or None.
        result: The SARIF result with its baselineState set. An absent finding
            holds the earlier result.
        changes: For an updated finding, the names of the parts that changed.
        newly_accepted: Whether the current run accepts the finding as a risk
            and the earlier run did not.
        acceptance_ended: Whether the earlier run accepted the finding and the current run does not, since its
            entry expired or was removed (#508).
    """

    state: DiffState
    tool_name: str
    rule_id: str
    uri: str
    start_line: int | None
    level: str
    fingerprint: str | None
    result: dict
    changes: tuple[str, ...] = ()
    newly_accepted: bool = False
    acceptance_ended: bool = False


def entries_from_sarif(log: dict) -> list[Entry]:
    """Lists each result of a SARIF log with the name of its tool.

    Args:
        log: A parsed SARIF log.

    Returns:
        The (tool name, result) pairs, in the order of the log.
    """
    entries: list[Entry] = []
    for run in _as_list(log.get("runs")):
        tool_name = str(run.get("tool", {}).get("driver", {}).get("name", ""))
        for result in _as_list(run.get("results")):
            if isinstance(result, dict):
                entries.append((tool_name, result))
    return entries


def fingerprint_of(result: dict) -> str | None:
    """Returns the ForePass fingerprint of a SARIF result, or None."""
    fingerprints = result.get("partialFingerprints")
    value = fingerprints.get(FINGERPRINT_KEY) if isinstance(fingerprints, dict) else None
    return value if isinstance(value, str) else None


def changes_between(previous: dict, current: dict) -> tuple[str, ...]:
    """Names the parts of a finding that changed: "level", "line", or "message".

    Args:
        previous: The earlier SARIF result.
        current: The current SARIF result with the same fingerprint.

    Returns:
        The names of the changed parts, sorted. Empty when nothing changed.
    """
    changed: list[str] = []
    if _level_of(previous) != _level_of(current):
        changed.append("level")
    if _start_line_of(previous) != _start_line_of(current):
        changed.append("line")
    if _message_of(previous) != _message_of(current):
        changed.append("message")
    return tuple(changed)


def compare(previous: Iterable[Entry], current: Iterable[Entry]) -> list[ComparedFinding]:
    """Compares the current findings with the earlier findings by fingerprint.

    Args:
        previous: The findings of the earlier run.
        current: The findings of the current run.

    Returns:
        Each current finding with its state, then each absent finding. A
        fingerprint that repeats within one set counts once.
    """
    earlier: dict[str, Entry] = {}
    for tool_name, result in previous:
        fingerprint = fingerprint_of(result)
        if fingerprint is not None:
            earlier.setdefault(fingerprint, (tool_name, result))

    compared: list[ComparedFinding] = []
    seen: set[str] = set()
    for tool_name, result in current:
        fingerprint = fingerprint_of(result)
        if fingerprint is not None:
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
        changes: tuple[str, ...] = ()
        previous_result = earlier[fingerprint][1] if fingerprint is not None and fingerprint in earlier else None
        if previous_result is None:
            state = DiffState.NEW
        else:
            changes = changes_between(previous_result, result)
            state = DiffState.UPDATED if changes else DiffState.UNCHANGED
        was_accepted = previous_result is not None and sarif.accepted_risk(previous_result)
        newly = sarif.accepted_risk(result) and not was_accepted
        ended = was_accepted and not sarif.accepted_risk(result)
        compared.append(_compared(state, tool_name, result, fingerprint, changes, newly, ended))

    for fingerprint, (tool_name, result) in earlier.items():
        if fingerprint not in seen:
            compared.append(_compared(DiffState.ABSENT, tool_name, result, fingerprint, ()))
    return compared


def _compared(
    state: DiffState,
    tool_name: str,
    result: dict,
    fingerprint: str | None,
    changes: tuple[str, ...],
    newly_accepted: bool = False,
    acceptance_ended: bool = False,
) -> ComparedFinding:
    """Builds a compared finding with its baselineState set on a copy of the result."""
    return ComparedFinding(
        state=state,
        tool_name=tool_name,
        rule_id=str(result.get("ruleId", "")),
        uri=_uri_of(result),
        start_line=_start_line_of(result),
        level=_level_of(result),
        fingerprint=fingerprint,
        result={**result, "baselineState": state.value},
        changes=changes,
        newly_accepted=newly_accepted,
        acceptance_ended=acceptance_ended,
    )


def _as_list(value: object) -> Sequence:
    """Returns a value when it is a list, otherwise an empty list."""
    return value if isinstance(value, list) else []


def _level_of(result: dict) -> str:
    """Returns the SARIF level, which defaults to warning."""
    level = result.get("level", "warning")
    return level if isinstance(level, str) else "warning"


def message_of(result: dict) -> str:
    """Returns the message text of a result, for a match and for the agent brief's item (#514).

    The brief masks the text, caps it, and shows it as data in one code span.
    """
    return _message_of(result)


def _message_of(result: dict) -> str:
    """Returns the message text, for comparison only."""
    message = result.get("message")
    text = message.get("text") if isinstance(message, dict) else None
    return text if isinstance(text, str) else ""


def _physical_location(result: dict) -> dict:
    """Returns the first physical location of a result, or an empty mapping."""
    locations = _as_list(result.get("locations"))
    if not locations or not isinstance(locations[0], dict):
        return {}
    physical = locations[0].get("physicalLocation")
    return physical if isinstance(physical, dict) else {}


def _uri_of(result: dict) -> str:
    """Returns the file path of a result, or an empty string."""
    artifact = _physical_location(result).get("artifactLocation", {})
    return str(artifact.get("uri", "")) if isinstance(artifact, dict) else ""


def start_line_of(result: dict) -> int | None:
    """Returns the start line of a SARIF result, or None."""
    return _start_line_of(result)


def _start_line_of(result: dict) -> int | None:
    """Returns the start line of a result, or None."""
    region = _physical_location(result).get("region", {})
    line = region.get("startLine") if isinstance(region, dict) else None
    return line if isinstance(line, int) else None
