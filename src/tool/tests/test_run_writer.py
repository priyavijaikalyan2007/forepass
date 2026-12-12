# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2119de34-449d-4fb8-a778-d233749c056f
# Created: 2026

# COMPONENT: ForePassRunWriterTests
# PURPOSE: Verifies that the run writer produces the SARIF, summary, and not-tested files.
# RELATES: [[ForePassRunWriter]]
# FLOW: pytest -> run_writer.write_run -> files on disk

"""Tests for the run report writer."""

import json
from pathlib import Path

from forepass.core import output_layout, sarif
from forepass.reports import run_writer
from forepass.runners import base


def _ran_result() -> base.RunnerResult:
    finding = sarif.Finding(rule_id="secret.aws", message="An AWS key.", uri="a.py", start_line=1, level="error")
    log = sarif.build_log("trufflehog", [finding])
    return base.RunnerResult(tool_id="trufflehog", status=base.RunnerStatus.RAN, sarif=log, message="1 finding.")


def _skipped_result() -> base.RunnerResult:
    return base.RunnerResult(
        tool_id="trufflehog",
        status=base.RunnerStatus.SKIPPED,
        sarif=None,
        message="The container runtime is not available.",
    )


def test_write_run_creates_the_report_files(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    written = run_writer.write_run(layout, [_ran_result()])
    assert layout.report_path("findings").exists()
    assert layout.report_path("summary").exists()
    assert layout.report_path("not_tested").exists()
    assert "findings" in written


def test_findings_sarif_merges_each_ran_result(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    run_writer.write_run(layout, [_ran_result(), _skipped_result()])
    log = json.loads(layout.report_path("findings").read_text(encoding="utf-8"))
    # One RAN result contributes one run. The skipped result contributes none.
    assert len(log["runs"]) == 1
    assert len(log["runs"][0]["results"]) == 1


def test_summary_reports_counts_and_runner_status(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    run_writer.write_run(layout, [_ran_result()])
    summary = layout.report_path("summary").read_text(encoding="utf-8")
    assert "trufflehog" in summary
    assert "error" in summary.lower()


def test_not_tested_lists_a_skipped_runner(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    run_writer.write_run(layout, [_skipped_result()])
    not_tested = layout.report_path("not_tested").read_text(encoding="utf-8")
    assert "trufflehog" in not_tested
    assert "runtime is not available" in not_tested
