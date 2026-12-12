# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 721bf24e-d82e-43a3-b19a-c63a99fc494d
# Created: 2026

# COMPONENT: ForePassRunWriter
# PURPOSE: Writes the SARIF, summary, and not-tested files for one run.
# RELATES: [[ForePassReports]] [[ForePassOutputLayout]] [[ForePassSarif]]
# FLOW: Track -> write_run(layout, results) -> files in the output folder
# SECURITY: Writes only through the layout guard, so nothing escapes the output folder.

"""The run report writer.

This writer takes the runner results for one run and writes three files: the
combined SARIF, a human summary, and the not-tested report. It writes every
file through the layout's containment guard, so a write cannot escape the output
folder. The prose follows instructions/LANGUAGE.md.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import sarif
from forepass.core.output_layout import OutputLayout
from forepass.runners import base

_LEVELS = ("error", "warning", "note")


def write_run(layout: OutputLayout, results: Sequence[base.RunnerResult]) -> dict[str, Path]:
    """Writes the report files for one run.

    Args:
        layout: The output layout for the run.
        results: The results of each runner.

    Returns:
        A mapping of the logical report name to the path written.
    """
    layout.ensure_inside(layout.run_dir)
    layout.run_dir.mkdir(parents=True, exist_ok=True)

    written: dict[str, Path] = {}
    written["findings"] = _write(layout, "findings", _findings_sarif(results))
    written["summary"] = _write(layout, "summary", _summary_markdown(results))
    written["not_tested"] = _write(layout, "not_tested", _not_tested_markdown(results))
    return written


def _write(layout: OutputLayout, name: str, content: str) -> Path:
    """Writes one report file inside the guarded run directory."""
    path = layout.ensure_inside(layout.report_path(name))
    path.write_text(content, encoding="utf-8")
    return path


def _findings_sarif(results: Sequence[base.RunnerResult]) -> str:
    """Combines each ran result's SARIF run into one SARIF log."""
    runs: list[dict] = []
    for result in results:
        if result.status is base.RunnerStatus.RAN and result.sarif is not None:
            runs.extend(result.sarif.get("runs", []))
    log = {"version": sarif.SARIF_VERSION, "$schema": sarif.SARIF_SCHEMA, "runs": runs}
    return json.dumps(log, indent=2, sort_keys=True) + "\n"


def _summary_markdown(results: Sequence[base.RunnerResult]) -> str:
    """Builds the human summary: counts by level and the status of each runner."""
    counts = _level_counts(results)
    lines = ["# ForePass run summary", ""]
    lines.append("## Findings by level")
    lines.append("")
    for level in _LEVELS:
        lines.append(f"- {level}: {counts[level]}")
    lines.append("")
    lines.append("## Runners")
    lines.append("")
    lines.append("| Runner | Tool | Status | Note |")
    lines.append("|---|---|---|---|")
    for result in results:
        lines.append(f"| secrets | {result.tool_id} | {result.status.name} | {result.message} |")
    lines.append("")
    return "\n".join(lines)


def _not_tested_markdown(results: Sequence[base.RunnerResult]) -> str:
    """Lists the runners that did not run, with the reason."""
    lines = ["# What this run did not test", ""]
    not_run = [r for r in results if r.status is not base.RunnerStatus.RAN]
    if not not_run:
        lines.append("Every runner in this run completed.")
        lines.append("")
        return "\n".join(lines)

    lines.append("These runners did not produce findings. The report records why.")
    lines.append("")
    for result in not_run:
        lines.append(f"- {result.tool_id} ({result.status.name}): {result.message}")
    lines.append("")
    return "\n".join(lines)


def _level_counts(results: Sequence[base.RunnerResult]) -> dict[str, int]:
    """Counts the SARIF results by level across every ran result."""
    counts = {level: 0 for level in _LEVELS}
    for result in results:
        if result.status is not base.RunnerStatus.RAN or result.sarif is None:
            continue
        for run in result.sarif.get("runs", []):
            for sarif_result in run.get("results", []):
                level = sarif_result.get("level", "warning")
                if level in counts:
                    counts[level] += 1
    return counts
