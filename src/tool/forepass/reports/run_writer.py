# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 721bf24e-d82e-43a3-b19a-c63a99fc494d
# Created: 2026

# COMPONENT: ForePassRunWriter
# PURPOSE: Writes the SARIF, summary, not-tested, and diff files for one run.
# RELATES: [[ForePassReports]] [[ForePassOutputLayout]] [[ForePassNormalizerCore]]
# FLOW: Track -> normalize -> write_run(layout, report, results) -> files
# SECURITY: Writes only through the layout guard, and reports every suppression.

"""The run report writer.

This writer takes the normalization report and the raw runner results and writes
the report files: the combined SARIF, a human summary, the not-tested report,
and the diff from the baseline. It writes every file through the layout's
containment guard. The prose follows instructions/LANGUAGE.md.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import sarif
from forepass.core.output_layout import OutputLayout
from forepass.normalizer.core import FindingState, NormalizationReport
from forepass.reports import agent_brief, html_report
from forepass.runners import base

_LEVELS = ("error", "warning", "note")


def write_run(
    layout: OutputLayout,
    report: NormalizationReport,
    results: Sequence[base.RunnerResult],
) -> dict[str, Path]:
    """Writes the report files for one run.

    Args:
        layout: The output layout for the run.
        report: The normalized findings, fixed fingerprints, and suppressions.
        results: The raw results of each runner, used for the not-tested report.

    Returns:
        A mapping of the logical report name to the path written.
    """
    layout.ensure_inside(layout.run_dir)
    layout.run_dir.mkdir(parents=True, exist_ok=True)

    written: dict[str, Path] = {}
    written["findings"] = _write(layout, "findings", _findings_sarif(report))
    written["summary"] = _write(layout, "summary", _summary_markdown(report, results))
    written["agent_brief"] = _write(layout, "agent_brief", agent_brief.render(report))
    written["not_tested"] = _write(layout, "not_tested", _not_tested_markdown(results))
    written["diff"] = _write(layout, "diff", _diff_markdown(report))
    written["report"] = _write(layout, "report", html_report.render(report, results, run_id=layout.run_id))
    return written


def _write(layout: OutputLayout, name: str, content: str) -> Path:
    """Writes one report file inside the guarded run directory."""
    path = layout.ensure_inside(layout.report_path(name))
    path.write_text(content, encoding="utf-8")
    return path


def _findings_sarif(report: NormalizationReport) -> str:
    """Builds one SARIF log, with a run per tool, from the present findings."""
    by_tool: dict[str, list] = {}
    for finding in report.findings:
        by_tool.setdefault(finding.tool_name, []).append(finding)

    runs: list[dict] = []
    for tool_name, findings in by_tool.items():
        rules: dict[str, dict] = {}
        for finding in findings:
            rules.setdefault(finding.rule_id, {"id": finding.rule_id})
        runs.append(
            {
                "tool": {"driver": {"name": tool_name, "rules": list(rules.values())}},
                "results": [finding.result for finding in findings],
            }
        )

    log = {"version": sarif.SARIF_VERSION, "$schema": sarif.SARIF_SCHEMA, "runs": runs}
    return json.dumps(log, indent=2, sort_keys=True) + "\n"


def _summary_markdown(report: NormalizationReport, results: Sequence[base.RunnerResult]) -> str:
    """Builds the human summary: counts, suppressions, and runner status."""
    counts = report.counts_by_state()
    levels = _level_counts(report)

    lines = ["# ForePass run summary", "", "## Findings by state", ""]
    lines += [f"- new: {counts['new']}", f"- existing: {counts['existing']}", f"- fixed: {counts['fixed']}", ""]
    lines += ["## Findings by level", ""]
    lines += [f"- {level}: {levels[level]}" for level in _LEVELS]
    lines += ["", "## Suppressions", ""]
    lines.append(f"Active suppressions removed {report.suppressed_count()} finding(s).")
    lines.append("")
    for suppressed in report.suppressed:
        lines.append(f"- {suppressed.tool_name} {suppressed.rule_id} {suppressed.uri}")
    if report.suppressed:
        lines.append("")
    lines += _findings_lines(report)
    lines += ["## Runners", "", "| Tool | Status | Note |", "|---|---|---|"]
    for result in results:
        lines.append(f"| {result.tool_id} | {result.status.name} | {result.message} |")
    lines.append("")
    return "\n".join(lines)


def _findings_lines(report: NormalizationReport) -> list[str]:
    """Builds the findings table for the summary, or a clean-run note."""
    lines = ["## Findings", ""]
    if not report.findings:
        lines += ["This run reported no findings.", ""]
        return lines
    lines += ["| State | Level | Rule | Location |", "|---|---|---|---|"]
    for finding in report.findings:
        level = finding.result.get("level", "warning")
        lines.append(f"| {finding.state.value} | {level} | {finding.rule_id} | {_location(finding)} |")
    lines.append("")
    return lines


def _location(finding) -> str:
    """Returns the finding location as a file and an optional line."""
    locations = finding.result.get("locations", [])
    if not locations:
        return finding.uri
    region = locations[0].get("physicalLocation", {}).get("region", {})
    line = region.get("startLine")
    return f"{finding.uri}:{line}" if isinstance(line, int) else finding.uri


def _not_tested_markdown(results: Sequence[base.RunnerResult]) -> str:
    """Lists the runners that did not run, with the reason."""
    lines = ["# What this run did not test", ""]
    not_run = [result for result in results if result.status is not base.RunnerStatus.RAN]
    if not not_run:
        lines += ["Every runner in this run completed.", ""]
        return "\n".join(lines)

    lines += ["These runners did not produce findings. The report records why.", ""]
    for result in not_run:
        lines.append(f"- {result.tool_id} ({result.status.name}): {result.message}")
    lines.append("")
    return "\n".join(lines)


def _diff_markdown(report: NormalizationReport) -> str:
    """Builds the diff from the baseline: the new and the fixed findings."""
    new_findings = [finding for finding in report.findings if finding.state is FindingState.NEW]
    lines = ["# Change from the baseline", ""]
    if not new_findings and not report.fixed:
        lines += ["No change from the baseline.", ""]
        return "\n".join(lines)

    lines += [f"## New findings ({len(new_findings)})", ""]
    for finding in new_findings:
        lines.append(f"- {finding.rule_id} {finding.uri}")
    lines += ["", f"## Fixed findings ({len(report.fixed)})", ""]
    for fingerprint in report.fixed:
        lines.append(f"- {fingerprint[:16]}")
    lines.append("")
    return "\n".join(lines)


def _level_counts(report: NormalizationReport) -> dict[str, int]:
    """Counts the present findings by level."""
    counts = {level: 0 for level in _LEVELS}
    for finding in report.findings:
        level = finding.result.get("level", "warning")
        if level in counts:
            counts[level] += 1
    return counts
