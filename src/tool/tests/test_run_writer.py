# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2119de34-449d-4fb8-a778-d233749c056f
# Created: 2026

# COMPONENT: ForePassRunWriterTests
# PURPOSE: Verifies the run writer: SARIF, summary, not-tested, and diff files.
# RELATES: [[ForePassRunWriter]]
# FLOW: pytest -> normalize -> run_writer.write_run -> files on disk

"""Tests for the run report writer."""

import datetime as dt
import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import output_layout, sarif, tool_lock
from forepass.normalizer import core as normalizer
from forepass.reports import run_record, run_writer
from forepass.runners import base


def _ran_result() -> base.RunnerResult:
    finding = sarif.Finding(
        rule_id="secret.aws", message="An AWS key.", uri="a.py", start_line=1, level="error", fingerprint_key="AKIA"
    )
    log = sarif.build_log("trufflehog", [finding])
    return base.RunnerResult(tool_id="trufflehog", status=base.RunnerStatus.RAN, sarif=log, message="1 finding.")


def _skipped_result() -> base.RunnerResult:
    return base.RunnerResult(
        tool_id="trufflehog",
        status=base.RunnerStatus.SKIPPED,
        sarif=None,
        message="The container runtime is not available.",
    )


def _report(results: Sequence[base.RunnerResult], **kwargs) -> normalizer.NormalizationReport:
    return normalizer.normalize(results, **kwargs)


def _inputs(tmp_path: Path) -> run_record.RunInputs:
    return run_record.RunInputs(
        started_at=dt.datetime(2026, 12, 16, 9, 0, 0, tzinfo=dt.timezone.utc),
        target_path=tmp_path,
        lock=tool_lock.ToolLock(tools={}),
    )


def test_write_run_creates_the_report_files(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    results = [_ran_result()]
    written = run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    assert layout.report_path("findings").exists()
    assert layout.report_path("summary").exists()
    assert layout.report_path("agent_brief").exists()
    assert layout.report_path("not_tested").exists()
    assert layout.report_path("diff").exists()
    assert layout.report_path("report").exists()
    assert layout.report_path("run").exists()
    assert "report" in written
    assert "run" in written


def test_findings_sarif_holds_the_present_findings(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    results = [_ran_result(), _skipped_result()]
    run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    log = json.loads(layout.report_path("findings").read_text(encoding="utf-8"))
    assert len(log["runs"]) == 1
    assert log["runs"][0]["results"][0]["baselineState"] == "new"


def test_summary_reports_counts_suppressions_and_runner_status(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    results = [_ran_result()]
    run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    summary = layout.report_path("summary").read_text(encoding="utf-8")
    assert "trufflehog" in summary
    assert "new: 1" in summary
    assert "suppressions removed 0" in summary.lower()
    # The summary lists the actual finding, not only counts.
    assert "secret.aws" in summary
    assert "a.py:1" in summary


def test_not_tested_lists_a_skipped_runner(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    results = [_skipped_result()]
    run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    not_tested = layout.report_path("not_tested").read_text(encoding="utf-8")
    assert "runtime is not available" in not_tested


def test_diff_lists_new_findings(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    results = [_ran_result()]
    run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    diff = layout.report_path("diff").read_text(encoding="utf-8")
    assert "New findings (1)" in diff
    assert "secret.aws" in diff
