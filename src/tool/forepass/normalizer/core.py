# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5489d754-5960-4e66-a786-251daaf9c28e
# Created: 2026

# COMPONENT: ForePassNormalizerCore
# PURPOSE: Deduplicates findings, applies suppressions, and labels against a baseline.
# RELATES: [[ForePassNormalizer]] [[ForePassRunner]] [[ForePassSarif]]
# FLOW: Track -> normalize(results, baseline, suppressions) -> NormalizationReport -> writers
# SECURITY: A suppression removes a finding from the report but is always recorded and counted.

"""The normalizer core.

The normalizer merges the SARIF results from every runner, removes duplicates by
fingerprint, applies the suppression list, and labels each finding against a
baseline. A suppressed finding is removed from the findings list but recorded,
so a report can show that it was suppressed and never hide it in silence.
"""

import datetime as dt
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum

from forepass.core import sarif as sarif_model
from forepass.core.risk_register import RiskEntry, RiskRegister
from forepass.normalizer import categories as category_map
from forepass.normalizer import comparison
from forepass.runners import base

_FINGERPRINT_KEY = "forepass/v1"

# The SARIF result property that carries the taxonomy category.
CATEGORY_PROPERTY = "forepass/category"
# The runner of each finding, so a later run can tell when that runner did not run.
RUNNER_PROPERTY = "forepass/runner"
# The unit of a runner that a finding belongs to, such as one fuzz test, which the runner can report as unchecked.
UNIT_PROPERTY = "forepass/unit"
# The issue that a finding reports, when one file and line can hold several, such as each advisory of one dependency.
# The merged view joins the findings of two tools only when their issues match, so two tools that each report a
# different advisory of one dependency stay two rows.
ISSUE_PROPERTY = "forepass/issue"

# The rule of a suppression comment finding. No comment can hide one.
_COMMENT_RULE = "forepass.suppression-comment"
# No ForePass comment can hide a finding that reports a suppression.
_UNHIDEABLE_RULES = frozenset({_COMMENT_RULE, "forepass.suppression-file"})

# How the levels rank, so a merged finding takes the most severe of its members.
_LEVEL_RANK = {"error": 3, "warning": 2, "note": 1}
_NON_ALPHANUMERIC = re.compile(r"[^a-z0-9]+")


class FindingState(Enum):
    """The state of a finding relative to the baseline."""

    NEW = "new"
    EXISTING = "existing"
    UPDATED = "updated"
    FIXED = "fixed"


# The SARIF result.baselineState value for each state.
_SARIF_BASELINE_STATE = {
    FindingState.NEW: "new",
    FindingState.EXISTING: "unchanged",
    FindingState.UPDATED: "updated",
    FindingState.FIXED: "absent",
}


@dataclass(frozen=True)
class Suppression:
    """A rule that drops a known-noise finding from later runs.

    Attributes:
        rule: The rule identifier to match, or "*" for any rule.
        tool: The tool identifier to match, or None for any tool.
        paths: The path prefixes to match, or empty for any path.
        version: The version of the finding's tool in tools.lock, or None for any version. So the entry stops
            applying when the tool's pin changes.
        message: A text that the finding's message holds, or None for any message.
    """

    rule: str
    tool: str | None = None
    paths: tuple[str, ...] = ()
    version: str | None = None
    message: str | None = None

    def matches(
        self, *, rule_id: str, tool_name: str, uri: str, tool_version: str | None = None, message: str = ""
    ) -> bool:
        """Returns whether this suppression applies to a finding. Each field that the entry sets must match."""
        # A rule also covers its twins: the rules of other tools that report exactly its issue.
        if self.rule != "*" and category_map.twin_key(self.rule) != category_map.twin_key(rule_id):
            return False
        if self.tool is not None and self.tool != tool_name:
            return False
        if self.paths and not self._path_matches(uri):
            return False
        if self.version is not None and self.version != tool_version:
            return False
        if self.message is not None and self.message not in message:
            return False
        return True

    def _path_matches(self, uri: str) -> bool:
        """Returns whether the uri lies under any configured path prefix."""
        for prefix in self.paths:
            normalized = prefix.rstrip("/")
            if uri == normalized or uri.startswith(normalized + "/"):
                return True
        return False


@dataclass(frozen=True)
class NormalizedFinding:
    """A deduplicated, labeled finding that is present in the current run.

    An updated finding names in `changes` the parts that differ from the
    earlier run: "level", "line", or "message". `category` is the taxonomy
    category number, or None when the rule is uncategorized. `accepted` is
    true when an accepted-risk entry that has not expired covers the finding.
    """

    tool_name: str
    rule_id: str
    uri: str
    fingerprint: str
    state: FindingState
    result: dict
    changes: tuple[str, ...] = ()
    category: str | None = None
    accepted: bool = False


@dataclass(frozen=True)
class SuppressedFinding:
    """A finding that a suppression removed, kept for the record.

    `origin` is "configuration" for a suppression list entry, or "comment" for a
    ForePass comment in the target.
    """

    tool_name: str
    rule_id: str
    uri: str
    fingerprint: str
    suppression: Suppression
    origin: str = "configuration"


@dataclass(frozen=True)
class MergedFinding:
    """One finding after cross-tool merging.

    Findings at the same file, line, and normalized rule, reported by different
    tools, collapse into one of these. It names the tools that agreed.

    Attributes:
        uri: The file path.
        start_line: The one-based line, or None.
        rule_id: A representative rule identifier for display.
        rule_ids: Every rule identifier in the group, sorted.
        tools: The tools that reported it, sorted.
        state: New when any member is new, then updated when any member is
            updated, otherwise existing.
        level: The most severe level among the members.
        category: The taxonomy category of the first categorized member, or None.
        accepted: Whether the accepted-risk register covers every member.
        message: The message of the member of the representative rule, as findings.sarif holds it (#514).
        help_uri: The address of the documentation of the representative rule, when its tool gave one (#514).
    """

    uri: str
    start_line: int | None
    rule_id: str
    rule_ids: tuple[str, ...]
    tools: tuple[str, ...]
    state: FindingState
    level: str
    category: str | None = None
    accepted: bool = False
    message: str = ""
    help_uri: str | None = None


@dataclass(frozen=True)
class NormalizationReport:
    """The output of the normalizer for one run.

    Attributes:
        findings: The present findings, labeled against the baseline.
        fixed: The fingerprints of the baseline findings that are gone.
        unchecked: The fingerprints of the baseline findings that this run did not look for, since their runner did
            not run, or could not check their unit. They are neither present nor fixed.
        unchecked_entries: The earlier (tool, result) of each unchecked finding, which the run carries forward, so
            the next run compares against them.
        suppressed: The findings that a suppression removed.
        fixed_entries: The earlier (tool, result) of each fixed finding, when
            the baseline held the earlier results.
        accepted_risks: Each accepted finding with the register entry that covers it.
        expired_risks: The accepted-risk entries whose review date has passed.
        unmatched_risks: The accepted-risk entries that match no finding.
        newly_accepted: The fingerprints of the accepted findings that the
            baseline did not accept, which are the new register entries.
        acceptance_ended: The fingerprints of the present findings that the baseline accepted and this run does
            not, since their entry expired or the user removed it (#508).
        expired_findings: The fingerprints of the present findings whose register entry has expired.
    """

    findings: list[NormalizedFinding]
    fixed: list[str]
    suppressed: list[SuppressedFinding]
    fixed_entries: list[comparison.Entry] = field(default_factory=list)
    accepted_risks: list[tuple[NormalizedFinding, RiskEntry]] = field(default_factory=list)
    expired_risks: list[RiskEntry] = field(default_factory=list)
    unmatched_risks: list[RiskEntry] = field(default_factory=list)
    newly_accepted: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)
    unchecked_entries: list[comparison.Entry] = field(default_factory=list)
    acceptance_ended: list[str] = field(default_factory=list)
    expired_findings: list[str] = field(default_factory=list)

    def counts_by_state(self) -> dict[str, int]:
        """Returns the number of merged findings by state, plus fixed.

        A fixed issue counts once, as a new one does, whatever tools reported it (#505). A fixed finding whose
        earlier result the baseline did not hold counts as one issue.
        """
        counts = {state.value: 0 for state in FindingState}
        for finding in self.merged():
            counts[finding.state.value] += 1
        without_detail = len(self.fixed) - len(self.fixed_entries)
        counts[FindingState.FIXED.value] = merged_units(self.fixed_entries) + without_detail
        return counts

    def suppressed_count(self) -> int:
        """Returns how many findings the suppressions removed."""
        return len(self.suppressed)

    def merged(self) -> list["MergedFinding"]:
        """Collapses the findings across tools by file, line, and normalized rule.

        The per-tool findings in `findings` stay intact for the SARIF. This view
        is the human-facing one: it counts one issue once, even when several
        tools report it, and it names the tools that agreed.
        """
        # The n-th finding of one tool's rule in a group joins the n-th row of the group, so
        # one rule that fires twice at one line, such as for two unknown filters, stays two rows.
        groups: dict[tuple, list[NormalizedFinding]] = {}
        seen: dict[tuple, int] = {}
        for finding in self.findings:
            key = _group_key(finding)
            occurrence = seen.get((key, finding.tool_name, finding.rule_id), 0)
            seen[(key, finding.tool_name, finding.rule_id)] = occurrence + 1
            groups.setdefault((*key, occurrence), []).append(finding)

        merged: list[MergedFinding] = []
        for (uri, line, _normalized, _issue, _occurrence), members in groups.items():
            rule_ids = tuple(sorted({member.rule_id for member in members}))
            tools = tuple(sorted({member.tool_name for member in members}))
            state = _merged_state(members)
            merged.append(
                MergedFinding(
                    uri=uri,
                    start_line=line,
                    rule_id=rule_ids[0],
                    rule_ids=rule_ids,
                    tools=tools,
                    state=state,
                    level=_highest_level(members),
                    category=next((m.category for m in members if m.category is not None), None),
                    accepted=all(member.accepted for member in members),
                    message=comparison.message_of(
                        next(member for member in members if member.rule_id == rule_ids[0]).result
                    ),
                    # Only a member of the representative rule gives the link, so that it documents the group's rule.
                    help_uri=next(
                        (uri for member in members
                         if member.rule_id == rule_ids[0] and (uri := sarif_model.help_uri(member.result)) is not None),
                        None,
                    ),
                )
            )
        merged.sort(key=lambda finding: (finding.uri, finding.start_line or 0, finding.rule_id))
        return merged


def merged_units(entries: Iterable[comparison.Entry]) -> int:
    """Counts findings as the merged view does: one issue at one file and line, whatever its tools (#505)."""
    findings = [
        NormalizedFinding(
            tool_name=tool_name,
            rule_id=str(result.get("ruleId", "")),
            uri=_uri_of(result),
            fingerprint=_fingerprint_of(result) or "",
            state=FindingState.FIXED,
            result=result,
        )
        for tool_name, result in entries
    ]
    return len(NormalizationReport(findings=findings, fixed=[], suppressed=[]).merged())


def _merged_state(members: Sequence[NormalizedFinding]) -> FindingState:
    """Returns new when any member is new, then updated, otherwise existing."""
    states = {member.state for member in members}
    for state in (FindingState.NEW, FindingState.UPDATED):
        if state in states:
            return state
    return FindingState.EXISTING


def _normalized_rule(rule_id: str) -> str:
    """Returns a rule identifier with case and punctuation removed, for matching.

    The rules of different tools that report one issue share a key, per
    `categories.SAME_ISSUE_RULES`.
    """
    return _NON_ALPHANUMERIC.sub("", category_map.same_issue_key(rule_id).lower())


def _start_line_of(finding: NormalizedFinding) -> int | None:
    """Returns the start line of a finding from its SARIF result, or None."""
    locations = finding.result.get("locations", [])
    if not locations:
        return None
    line = locations[0].get("physicalLocation", {}).get("region", {}).get("startLine")
    return line if isinstance(line, int) else None


def _highest_level(members: Sequence[NormalizedFinding]) -> str:
    """Returns the most severe level among the members."""
    best = "note"
    for member in members:
        level = member.result.get("level", "warning")
        if _LEVEL_RANK.get(level, 0) > _LEVEL_RANK.get(best, 0):
            best = level
    return best


def suppressions_from_config(raw: Iterable[object]) -> list[Suppression]:
    """Parses the configuration suppression list into Suppression objects.

    Configuration.suppressions has checked each entry, so each one names its rule, and each field has its type
    (#507). An entry here that is not a table, or has no rule, raises rather than widening to any rule.

    Args:
        raw: The suppression entries from the configuration, each a table.

    Returns:
        The parsed suppressions.
    """
    suppressions: list[Suppression] = []
    for entry in raw:
        if not isinstance(entry, dict) or not isinstance(entry.get("rule"), str):
            raise ValueError("A suppression entry reached the normalizer without its check.")
        paths = entry.get("paths", [])
        suppressions.append(
            Suppression(
                rule=entry["rule"],
                tool=entry.get("tool"),
                paths=tuple(paths),
                version=entry.get("version"),
                message=entry.get("message"),
            )
        )
    return suppressions


def normalize(
    results: Sequence[base.RunnerResult],
    *,
    baseline: Collection[str] | Mapping[str, comparison.Entry] = frozenset(),
    suppressions: Sequence[Suppression] = (),
    categories: category_map.CategoryMap | None = None,
    honor_forepass_comments: bool = False,
    risks: RiskRegister | None = None,
    run_date: dt.date | None = None,
    tool_versions: Mapping[str, str] | None = None,
) -> NormalizationReport:
    """Merges, deduplicates, suppresses, and labels the runner results.

    Args:
        results: The results of each runner.
        baseline: The fingerprints of the earlier run, used to label findings.
            A mapping from each fingerprint to its earlier (tool, result) also
            labels a changed finding as updated, and keeps each fixed result.
        suppressions: The suppression rules to apply.
        categories: The taxonomy category map, or None to leave findings uncategorized.
        honor_forepass_comments: Whether a ForePass comment with a reason drops
            the finding of its rule on its line or on the line below.
        risks: The accepted-risk register, or None for no register.
        run_date: The day of the run, to decide whether an entry has expired.
            None means today in Coordinated Universal Time.
        tool_versions: The version in tools.lock of each runner's tool, by tool identifier, for a suppression that
            names a version.

    Returns:
        The normalization report with present findings, fixed fingerprints, and
        the suppressed findings.
    """
    seen: set[str] = set()
    findings: list[NormalizedFinding] = []
    suppressed: list[SuppressedFinding] = []
    covered = _forepass_comment_cover(results) if honor_forepass_comments else frozenset()
    register = risks or RiskRegister()
    day = run_date or dt.datetime.now(dt.timezone.utc).date()
    accepted_risks: list[tuple[NormalizedFinding, RiskEntry]] = []
    expired: list[RiskEntry] = []
    newly_accepted: list[str] = []

    # A runner that skipped because the target has nothing for it to check did look, so its findings can be fixed.
    not_run = {
        result.tool_id for result in results if result.status is not base.RunnerStatus.RAN and not result.no_input
    }
    partial = {result.tool_id: result.unchecked_units for result in results if result.unchecked_units}
    paths = {result.tool_id: result.unchecked_paths for result in results if result.unchecked_paths}
    for result in results:
        for tool_name, sarif_result in _iter_results(result):
            fingerprint = _fingerprint_of(sarif_result)
            if fingerprint is None or fingerprint in seen:
                continue
            seen.add(fingerprint)
            rule_id = str(sarif_result.get("ruleId", ""))
            uri = _uri_of(sarif_result)

            # No entry can hide the record of a suppression comment or file, so that record stays in each mode (#507).
            match = None if rule_id in _UNHIDEABLE_RULES else _first_match(
                suppressions, rule_id=rule_id, tool_name=tool_name, uri=uri,
                tool_version=(tool_versions or {}).get(result.tool_id), message=comparison.message_of(sarif_result),
            )
            if match is not None:
                suppressed.append(SuppressedFinding(tool_name, rule_id, uri, fingerprint, match))
                continue
            line = comparison.start_line_of(sarif_result)
            if rule_id not in _UNHIDEABLE_RULES and (category_map.twin_key(rule_id), uri, line) in covered:
                comment = Suppression(rule=rule_id, tool=tool_name, paths=(uri,))
                suppressed.append(SuppressedFinding(tool_name, rule_id, uri, fingerprint, comment, "comment"))
                continue

            state, changes = _state_against(baseline, fingerprint, sarif_result)
            category = categories.category_of(tool_name, rule_id) if categories is not None else None
            annotated = {**sarif_result, "baselineState": _SARIF_BASELINE_STATE[state]}
            properties = sarif_result.get("properties")
            base_properties = properties if isinstance(properties, dict) else {}
            annotated["properties"] = {**base_properties, RUNNER_PROPERTY: result.tool_id}
            if category is not None:
                annotated["properties"][CATEGORY_PROPERTY] = category
            entry = register.get(fingerprint)
            accepted = entry is not None and not entry.expired_on(day)
            if entry is not None and accepted:
                annotated["suppressions"] = [_accepted_suppression(entry)]
            elif entry is not None:
                expired.append(entry)
            normalized = NormalizedFinding(
                tool_name, rule_id, uri, fingerprint, state, annotated, changes, category, accepted
            )
            findings.append(normalized)
            if entry is not None and accepted:
                accepted_risks.append((normalized, entry))
                if not _accepted_in_baseline(baseline, fingerprint):
                    newly_accepted.append(fingerprint)

    findings, shared = _share_acceptance(findings, accepted_risks)
    accepted_risks += shared
    ended = [
        finding.fingerprint for finding in findings
        if not finding.accepted and _accepted_in_baseline(baseline, finding.fingerprint)
    ]
    expired_fingerprints = {entry.fingerprint for entry in expired}
    expired_findings = [finding.fingerprint for finding in findings if finding.fingerprint in expired_fingerprints]

    gone = sorted(set(baseline) - seen)
    unchecked = [
        fingerprint
        for fingerprint in gone
        if isinstance(baseline, Mapping) and _unchecked(baseline[fingerprint], not_run, partial, paths)
    ]
    not_looked = set(unchecked)
    fixed = [fingerprint for fingerprint in gone if fingerprint not in not_looked]
    fixed_entries = [baseline[fingerprint] for fingerprint in fixed] if isinstance(baseline, Mapping) else []
    # A finding that this run did not check may still be there, so its entry is not unmatched.
    unmatched = [entry for entry in register.entries if entry.fingerprint not in seen | not_looked]
    return NormalizationReport(
        findings=findings,
        fixed=fixed,
        unchecked=unchecked,
        unchecked_entries=[baseline[fingerprint] for fingerprint in unchecked] if isinstance(baseline, Mapping) else [],
        suppressed=suppressed,
        fixed_entries=fixed_entries,
        accepted_risks=accepted_risks,
        expired_risks=expired,
        unmatched_risks=unmatched,
        newly_accepted=newly_accepted,
        acceptance_ended=ended,
        expired_findings=expired_findings,
    )


def _share_acceptance(
    findings: list[NormalizedFinding], accepted: list[tuple[NormalizedFinding, RiskEntry]]
) -> tuple[list[NormalizedFinding], list[tuple[NormalizedFinding, RiskEntry]]]:
    """Extends each accepted risk to the other tools' findings of the same issue.

    The merged view counts one issue once, at one file and one line, so the
    user accepts it once. A twin from another tool, at the same file and line,
    is then accepted with the same entry, so it does not fail the run. A
    finding of the same tool, or of a merge-only group, is its own issue.
    """
    entries = {finding.fingerprint: entry for finding, entry in accepted}
    # The n-th result of one tool's rule at a place pairs with the n-th result of its twin, as the merged view pairs
    # them. So an acceptance covers only its own occurrence, and an extra result of a twin stays active (#508).
    occurrences = _occurrences(findings)
    by_twin: dict[tuple, tuple[RiskEntry, str]] = {}
    for finding in findings:
        if finding.fingerprint in entries:
            key = (*_twin_key(finding), occurrences[id(finding)])
            by_twin.setdefault(key, (entries[finding.fingerprint], finding.tool_name))
    shared: list[tuple[NormalizedFinding, RiskEntry]] = []
    updated: list[NormalizedFinding] = []
    for finding in findings:
        key = (*_twin_key(finding), occurrences[id(finding)])
        entry, tool = by_twin.get(key, (None, finding.tool_name))
        if entry is None or finding.accepted or tool == finding.tool_name:
            updated.append(finding)
            continue
        result = {**finding.result, "suppressions": [_accepted_suppression(entry)]}
        twin = replace(finding, result=result, accepted=True)
        updated.append(twin)
        shared.append((twin, entry))
    return updated, shared


def _occurrences(findings: Sequence[NormalizedFinding]) -> dict[int, int]:
    """Numbers the results of each tool's rule at each place, in order, so the n-th pairs with a twin's n-th."""
    seen: dict[tuple, int] = {}
    numbers: dict[int, int] = {}
    for finding in findings:
        key = (*_twin_key(finding), finding.tool_name, finding.rule_id)
        numbers[id(finding)] = seen.get(key, 0)
        seen[key] = numbers[id(finding)] + 1
    return numbers


def _group_key(finding: NormalizedFinding) -> tuple:
    """Returns the key of the merged view: the file, the line, and the issue."""
    return (finding.uri, _start_line_of(finding), _normalized_rule(finding.rule_id), _issue_of(finding))


def _twin_key(finding: NormalizedFinding) -> tuple:
    """Returns the key of a finding and its twins from other tools: the file, the line, and the twin rule."""
    return (finding.uri, _start_line_of(finding), category_map.twin_key(finding.rule_id), _issue_of(finding))


def _issue_of(finding: NormalizedFinding) -> str:
    """Returns the issue property of a finding, or an empty string when it has none."""
    properties = finding.result.get("properties")
    issue = properties.get(ISSUE_PROPERTY) if isinstance(properties, dict) else None
    return issue if isinstance(issue, str) else ""


def _accepted_in_baseline(baseline: Collection[str] | Mapping[str, comparison.Entry], fingerprint: str) -> bool:
    """Returns whether the baseline marked a finding as an accepted risk."""
    if not isinstance(baseline, Mapping) or fingerprint not in baseline:
        return False
    return sarif_model.accepted_risk(baseline[fingerprint][1])


def _accepted_suppression(entry: RiskEntry) -> dict:
    """Builds the SARIF suppression that marks a finding as an accepted risk."""
    return {
        "kind": "external",
        "status": "accepted",
        "justification": entry.reason,
        # The register entry, so a comparison counts one new entry once, whatever tools share it (#505).
        "properties": {
            "forepass/review_date": entry.review_date.isoformat(),
            "forepass/register_key": entry.fingerprint,
        },
    }


def _forepass_comment_cover(results: Sequence[base.RunnerResult]) -> frozenset[tuple[str, str, int]]:
    """Returns the (twin key, file, line) places that a ForePass comment with a reason covers.

    A comment covers its own line and the line below it, so it can sit at the
    end of the line or on the line above. It covers the twins of its rule too,
    the rules of other tools that report exactly its issue, as a suppression of
    the configuration does, per decision D40.
    """
    covered: set[tuple[str, str, int]] = set()
    for result in results:
        for tool_name, sarif_result in _iter_results(result):
            if tool_name != "forepass" or sarif_result.get("ruleId") != _COMMENT_RULE:
                continue
            properties = sarif_result.get("properties")
            if not isinstance(properties, dict) or properties.get("forepass/has_reason") is not True:
                continue
            rule = properties.get("forepass/suppresses")
            line = comparison.start_line_of(sarif_result)
            if isinstance(rule, str) and line is not None:
                uri = _uri_of(sarif_result)
                key = category_map.twin_key(rule)
                covered.update({(key, uri, line), (key, uri, line + 1)})
    return frozenset(covered)


def _state_against(
    baseline: Collection[str] | Mapping[str, comparison.Entry], fingerprint: str, sarif_result: dict
) -> tuple[FindingState, tuple[str, ...]]:
    """Labels one finding against the baseline, with the parts that changed."""
    if fingerprint not in baseline:
        return FindingState.NEW, ()
    if not isinstance(baseline, Mapping):
        return FindingState.EXISTING, ()
    changes = comparison.changes_between(baseline[fingerprint][1], sarif_result)
    return (FindingState.UPDATED, changes) if changes else (FindingState.EXISTING, ())


def _unchecked(
    entry: comparison.Entry,
    not_run: set[str],
    partial: Mapping[str, frozenset[str]],
    paths: Mapping[str, frozenset[str]],
) -> bool:
    """Returns whether an earlier finding's runner did not run, or could not check its unit or path, in this run.

    A finding names its runner in its properties. An earlier finding without the property falls back to its tool's
    name, which is the runner's identifier for each runner but the template runner.
    """
    tool_name, result = entry
    properties = result.get("properties")
    properties = properties if isinstance(properties, dict) else {}
    runner = str(properties.get(RUNNER_PROPERTY) or tool_name)
    if runner in not_run:
        return True
    unit = properties.get(UNIT_PROPERTY)
    if unit is not None and str(unit) in partial.get(runner, frozenset()):
        return True
    uri = _uri_of(result)
    # "/" is the whole target, such as a root module that did not compile.
    return any(
        uri == path or path == "/" or (path.endswith("/") and uri.startswith(path)) for path in paths.get(runner, ())
    )


def _iter_results(result: base.RunnerResult):
    """Yields (tool_name, sarif_result) for each SARIF result in a ran runner."""
    if result.status is not base.RunnerStatus.RAN or result.sarif is None:
        return
    for run in result.sarif.get("runs", []):
        tool_name = run.get("tool", {}).get("driver", {}).get("name", result.tool_id)
        for sarif_result in run.get("results", []):
            yield tool_name, sarif_result


def _fingerprint_of(sarif_result: dict) -> str | None:
    """Returns the ForePass fingerprint of a SARIF result, or None."""
    fingerprints = sarif_result.get("partialFingerprints", {})
    value = fingerprints.get(_FINGERPRINT_KEY)
    return value if isinstance(value, str) else None


def _uri_of(sarif_result: dict) -> str:
    """Returns the file path of a SARIF result, or an empty string."""
    locations = sarif_result.get("locations", [])
    if not locations:
        return ""
    artifact = locations[0].get("physicalLocation", {}).get("artifactLocation", {})
    return str(artifact.get("uri", ""))


def _first_match(
    suppressions: Sequence[Suppression],
    *,
    rule_id: str,
    tool_name: str,
    uri: str,
    tool_version: str | None = None,
    message: str = "",
) -> Suppression | None:
    """Returns the first suppression that matches, or None."""
    for suppression in suppressions:
        if suppression.matches(rule_id=rule_id, tool_name=tool_name, uri=uri, tool_version=tool_version,
                               message=message):
            return suppression
    return None
