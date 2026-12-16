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
the diff from the baseline, and last the run record, run.json. It writes every
file through the layout's containment guard. The prose follows
instructions/LANGUAGE.md.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import sarif
from forepass.core.output_layout import OutputLayout
from forepass.normalizer.categories import category_counts
from forepass.normalizer.core import NormalizationReport
from forepass.reports import agent_brief, diff_report, html_report, run_record
from forepass.runners import base

_LEVELS = ("error", "warning", "note")


def write_run(
    layout: OutputLayout,
    report: NormalizationReport,
    results: Sequence[base.RunnerResult],
    *,
    inputs: run_record.RunInputs,
) -> dict[str, Path]:
    """Writes the report files for one run.

    Args:
        layout: The output layout for the run.
        report: The normalized findings, fixed fingerprints, and suppressions.
        results: The raw results of each runner, used for the not-tested report.
        inputs: The start time, the target, and the pinned tools, for run.json.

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
    # run.json hashes every other file, so it is written last.
    record = run_record.build(inputs, run_id=layout.run_id, run_dir=layout.run_dir, results=results)
    written["run"] = _write(layout, "run", record)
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
    merged = report.merged()
    counts = report.counts_by_state()
    levels = _level_counts(merged)

    lines = ["# ForePass run summary", "", "## Findings by state", ""]
    lines += [
        f"- new: {counts['new']}",
        f"- updated: {counts['updated']}",
        f"- existing: {counts['existing']}",
        f"- fixed: {counts['fixed']}",
        "",
    ]
    lines += ["## Findings by level", ""]
    lines += [f"- {level}: {levels[level]}" for level in _LEVELS]
    lines += ["", *category_table(merged)]
    lines += ["", "## Suppressions", ""]
    lines.append(f"Active suppressions removed {report.suppressed_count()} finding(s).")
    lines.append("")
    for suppressed in report.suppressed:
        source = "a ForePass comment" if suppressed.origin == "comment" else "the suppression list"
        lines.append(f"- {suppressed.tool_name} {suppressed.rule_id} {suppressed.uri}, by {source}")
    if report.suppressed:
        lines.append("")
    lines += _findings_lines(merged)
    lines += ["## Runners", "", "| Tool | Status | Note |", "|---|---|---|"]
    for result in results:
        lines.append(f"| {result.tool_id} | {result.status.name} | {result.message} |")
    lines.append("")
    return "\n".join(lines)


def _findings_lines(merged: Sequence) -> list[str]:
    """Builds the findings table for the summary, or a clean-run note."""
    lines = ["## Findings", ""]
    if not merged:
        lines += ["This run reported no findings.", ""]
        return lines
    lines += ["| State | Level | Rule | Location | Tools |", "|---|---|---|---|---|"]
    for finding in merged:
        tools = ", ".join(finding.tools)
        lines.append(
            f"| {finding.state.value} | {finding.level} | {finding.rule_id} | {_location(finding)} | {tools} |"
        )
    lines.append("")
    return lines


def _location(finding) -> str:
    """Returns a merged finding location as a file and an optional line."""
    return f"{finding.uri}:{finding.start_line}" if finding.start_line is not None else finding.uri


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
    """Builds the diff from the baseline, with each finding by file, line, and rule."""
    compared = diff_report.from_report(report)
    without_detail = len(report.fixed) - len(report.fixed_entries)
    return diff_report.render_markdown(compared, fixed_without_detail=without_detail)


def category_table(merged: Sequence) -> list[str]:
    """Builds the Markdown table of finding counts by category and level."""
    lines = ["## Findings by category and level", ""]
    rows = category_counts(merged, _LEVELS)
    if not rows:
        return lines + ["This run reported no findings.", ""]
    lines += ["| Category | error | warning | note | Total |", "|---|---|---|---|---|"]
    for label, counts in rows:
        cells = " | ".join(str(counts[level]) for level in _LEVELS)
        lines.append(f"| {label} | {cells} | {sum(counts.values())} |")
    lines.append("")
    return lines


def _level_counts(merged: Sequence) -> dict[str, int]:
    """Counts the merged findings by level."""
    counts = {level: 0 for level in _LEVELS}
    for finding in merged:
        if finding.level in counts:
            counts[finding.level] += 1
    return counts
