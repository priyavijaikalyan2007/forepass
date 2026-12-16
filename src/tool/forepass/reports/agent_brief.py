# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: c5bb1122-5265-4841-a075-10c2550abdec
# Created: 2026

# COMPONENT: ForePassAgentBrief
# PURPOSE: Renders agent-brief.md, with findings grouped by the fix that removes them.
# RELATES: [[ForePassReports]] [[ForePassNormalizerCore]]
# FLOW: run_writer -> agent_brief.render(report) -> Markdown
# SECURITY: States a remedy for a secret without printing the secret value.

"""The agent brief writer.

The agent brief groups the findings by the fix that removes them, so a coding
agent acts on a cluster rather than a flat list. The grouping key is the rule,
because one rule has one remedy. Each group states the remedy and lists the
locations. The prose follows instructions/LANGUAGE.md.
"""

from forepass.normalizer.core import FindingState, MergedFinding, NormalizationReport

# A remedy for each rule family, keyed by the rule-identifier prefix.
_REMEDIES: dict[str, str] = {
    "secret.": (
        "Remove the secret from the code and rotate it at the provider. "
        "Store it in a secret manager and read it at runtime."
    ),
}

_DEFAULT_REMEDY = "Review the finding and apply the fix for its rule."


def render(report: NormalizationReport) -> str:
    """Renders the agent brief from the normalization report.

    Args:
        report: The normalized findings for the run.

    Returns:
        The agent brief as Markdown.
    """
    # The user accepted these risks, so the brief does not ask an agent to fix them.
    merged = [finding for finding in report.merged() if not finding.accepted]
    lines = ["# Agent brief", ""]
    if not merged:
        lines += ["No findings to act on in this run.", ""]
        return "\n".join(lines)

    lines += ["Findings are grouped by the fix that removes them. Act on a group at once.", ""]
    groups = _group_by_rule(merged)
    for rule_id in sorted(groups):
        findings = groups[rule_id]
        lines.append(f"## {rule_id} ({len(findings)})")
        lines.append("")
        lines.append(f"Fix: {_remedy(rule_id)}")
        lines.append("")
        for finding in findings:
            lines.append(f"- {_location(finding)}{_state_suffix(finding)} [{', '.join(finding.tools)}]")
        lines.append("")
    return "\n".join(lines)


def _group_by_rule(merged: list[MergedFinding]) -> dict[str, list[MergedFinding]]:
    """Groups the merged findings by their representative rule identifier."""
    groups: dict[str, list[MergedFinding]] = {}
    for finding in merged:
        groups.setdefault(finding.rule_id, []).append(finding)
    return groups


def _remedy(rule_id: str) -> str:
    """Returns the remedy for a rule, by its family prefix."""
    for prefix, text in _REMEDIES.items():
        if rule_id.startswith(prefix):
            return text
    return _DEFAULT_REMEDY


def _location(finding: MergedFinding) -> str:
    """Returns the finding location as a file and an optional line."""
    return f"{finding.uri}:{finding.start_line}" if finding.start_line is not None else finding.uri


def _state_suffix(finding: MergedFinding) -> str:
    """Returns a marker for a new finding, or an empty string."""
    return " (new)" if finding.state is FindingState.NEW else ""
