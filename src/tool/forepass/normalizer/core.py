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

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum

from forepass.runners import base

_FINGERPRINT_KEY = "forepass/v1"


class FindingState(Enum):
    """The state of a finding relative to the baseline."""

    NEW = "new"
    EXISTING = "existing"
    FIXED = "fixed"


# The SARIF result.baselineState value for each state.
_SARIF_BASELINE_STATE = {
    FindingState.NEW: "new",
    FindingState.EXISTING: "unchanged",
    FindingState.FIXED: "absent",
}


@dataclass(frozen=True)
class Suppression:
    """A rule that drops a known-noise finding from later runs.

    Attributes:
        rule: The rule identifier to match, or "*" for any rule.
        tool: The tool identifier to match, or None for any tool.
        paths: The path prefixes to match, or empty for any path.
    """

    rule: str
    tool: str | None = None
    paths: tuple[str, ...] = ()

    def matches(self, *, rule_id: str, tool_name: str, uri: str) -> bool:
        """Returns whether this suppression applies to a finding."""
        if self.rule != "*" and self.rule != rule_id:
            return False
        if self.tool is not None and self.tool != tool_name:
            return False
        if self.paths and not self._path_matches(uri):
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
    """A deduplicated, labeled finding that is present in the current run."""

    tool_name: str
    rule_id: str
    uri: str
    fingerprint: str
    state: FindingState
    result: dict


@dataclass(frozen=True)
class SuppressedFinding:
    """A finding that a suppression removed, kept for the record."""

    tool_name: str
    rule_id: str
    uri: str
    fingerprint: str
    suppression: Suppression


@dataclass(frozen=True)
class NormalizationReport:
    """The output of the normalizer for one run."""

    findings: list[NormalizedFinding]
    fixed: list[str]
    suppressed: list[SuppressedFinding]

    def counts_by_state(self) -> dict[str, int]:
        """Returns the number of present findings by state, plus fixed."""
        counts = {state.value: 0 for state in FindingState}
        for finding in self.findings:
            counts[finding.state.value] += 1
        counts[FindingState.FIXED.value] = len(self.fixed)
        return counts

    def suppressed_count(self) -> int:
        """Returns how many findings the suppressions removed."""
        return len(self.suppressed)


def suppressions_from_config(raw: Iterable[object]) -> list[Suppression]:
    """Parses the configuration suppression list into Suppression objects.

    Args:
        raw: The suppression entries from the configuration, each a table.

    Returns:
        The parsed suppressions. An entry without a rule defaults to any rule.
    """
    suppressions: list[Suppression] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        rule = entry.get("rule")
        tool = entry.get("tool")
        paths = entry.get("paths")
        suppressions.append(
            Suppression(
                rule=rule if isinstance(rule, str) and rule else "*",
                tool=tool if isinstance(tool, str) and tool else None,
                paths=tuple(p for p in paths if isinstance(p, str)) if isinstance(paths, list) else (),
            )
        )
    return suppressions


def normalize(
    results: Sequence[base.RunnerResult],
    *,
    baseline: frozenset[str] | set[str] = frozenset(),
    suppressions: Sequence[Suppression] = (),
) -> NormalizationReport:
    """Merges, deduplicates, suppresses, and labels the runner results.

    Args:
        results: The results of each runner.
        baseline: The fingerprints of the earlier run, used to label findings.
        suppressions: The suppression rules to apply.

    Returns:
        The normalization report with present findings, fixed fingerprints, and
        the suppressed findings.
    """
    seen: set[str] = set()
    findings: list[NormalizedFinding] = []
    suppressed: list[SuppressedFinding] = []

    for result in results:
        for tool_name, sarif_result in _iter_results(result):
            fingerprint = _fingerprint_of(sarif_result)
            if fingerprint is None or fingerprint in seen:
                continue
            seen.add(fingerprint)
            rule_id = str(sarif_result.get("ruleId", ""))
            uri = _uri_of(sarif_result)

            match = _first_match(suppressions, rule_id=rule_id, tool_name=tool_name, uri=uri)
            if match is not None:
                suppressed.append(SuppressedFinding(tool_name, rule_id, uri, fingerprint, match))
                continue

            state = FindingState.EXISTING if fingerprint in baseline else FindingState.NEW
            annotated = {**sarif_result, "baselineState": _SARIF_BASELINE_STATE[state]}
            findings.append(NormalizedFinding(tool_name, rule_id, uri, fingerprint, state, annotated))

    fixed = sorted(set(baseline) - seen)
    return NormalizationReport(findings=findings, fixed=fixed, suppressed=suppressed)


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
) -> Suppression | None:
    """Returns the first suppression that matches, or None."""
    for suppression in suppressions:
        if suppression.matches(rule_id=rule_id, tool_name=tool_name, uri=uri):
            return suppression
    return None
