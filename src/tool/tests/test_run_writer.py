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
from forepass.reports import run_comparison, run_record, run_writer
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
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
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
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    results = [_ran_result(), _skipped_result()]
    run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    log = json.loads(layout.report_path("findings").read_text(encoding="utf-8"))
    assert len(log["runs"]) == 1
    assert log["runs"][0]["results"][0]["baselineState"] == "new"


def test_summary_reports_counts_suppressions_and_runner_status(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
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
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    results = [_skipped_result()]
    run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    not_tested = layout.report_path("not_tested").read_text(encoding="utf-8")
    assert "runtime is not available" in not_tested


def test_diff_lists_new_findings(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    results = [_ran_result()]
    run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    diff = layout.report_path("diff").read_text(encoding="utf-8")
    assert "New findings (1)" in diff
    assert "secret.aws" in diff


def _finding(key: str, *, line: int = 1, rule: str = "secret.aws", uri: str = "a.py") -> sarif.Finding:
    return sarif.Finding(rule_id=rule, message="A key.", uri=uri, start_line=line, level="error", fingerprint_key=key)


def _ran(*findings: sarif.Finding) -> base.RunnerResult:
    return base.RunnerResult(
        tool_id="trufflehog", status=base.RunnerStatus.RAN, sarif=sarif.build_log("trufflehog", list(findings)),
        message=""
    )


def _view(baseline: dict) -> run_comparison.RunView:
    """The baseline as the scan reads it from the earlier run's files."""
    return run_comparison.RunView(entries=list(baseline.values()))


def _baseline(*findings: sarif.Finding) -> dict:
    log = sarif.build_log("trufflehog", list(findings))
    return {r["partialFingerprints"]["forepass/v1"]: ("trufflehog", r) for r in log["runs"][0]["results"]}


def test_diff_names_the_file_line_and_rule_of_a_fixed_finding(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    kept, gone = _finding("K1"), _finding("K2", line=4, rule="secret.gcp", uri="b.py")
    results = [_ran(kept)]
    earlier = _baseline(kept, gone)
    run_writer.write_run(layout, _report(results, baseline=earlier), results, inputs=_inputs(tmp_path),
                         previous=_view(earlier))
    diff = layout.report_path("diff").read_text(encoding="utf-8")
    assert "## Fixed findings (1)" in diff
    assert "secret.gcp" in diff and "b.py:4" in diff


def test_diff_lists_an_updated_finding_with_what_changed(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    results = [_ran(_finding("K1", line=9))]
    earlier = _baseline(_finding("K1", line=3))
    run_writer.write_run(layout, _report(results, baseline=earlier), results, inputs=_inputs(tmp_path),
                         previous=_view(earlier))
    diff = layout.report_path("diff").read_text(encoding="utf-8")
    assert "## Updated findings (1)" in diff
    assert "a.py:9" in diff and "line" in diff
    summary = layout.report_path("summary").read_text(encoding="utf-8")
    assert "- updated: 1" in summary


def test_diff_lists_unchanged_findings(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    same = _finding("K1")
    results = [_ran(same)]
    earlier = _baseline(same)
    run_writer.write_run(layout, _report(results, baseline=earlier), results, inputs=_inputs(tmp_path),
                         previous=_view(earlier))
    diff = layout.report_path("diff").read_text(encoding="utf-8")
    assert "## Unchanged findings (1)" in diff


def test_diff_never_prints_a_message(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    secret = sarif.Finding(rule_id="secret.aws", message="Key AKIASECRETVALUE.", uri="a.py", start_line=1,
                           level="error", fingerprint_key="K")
    results = [_ran(secret)]
    run_writer.write_run(layout, _report(results), results, inputs=_inputs(tmp_path))
    assert "AKIASECRETVALUE" not in layout.report_path("diff").read_text(encoding="utf-8")


def test_summary_counts_findings_by_category_and_level(tmp_path: Path) -> None:
    from forepass.normalizer import categories

    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    results = [_ran(_finding("K1"), _finding("K2", uri="b.py"))]
    report = _report(results, categories=categories.CategoryMap())
    run_writer.write_run(layout, report, results, inputs=_inputs(tmp_path))
    summary = layout.report_path("summary").read_text(encoding="utf-8")
    assert "## Findings by category and level" in summary
    assert "| 1 code security | 2 | 0 | 0 | 2 |" in summary
    html = layout.report_path("report").read_text(encoding="utf-8")
    assert "code security" in html


def test_summary_counts_an_uncategorized_finding(tmp_path: Path) -> None:
    from forepass.normalizer import categories

    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-20261230T120000Z")
    finding = sarif.Finding(rule_id="odd", message="m", uri="a.py", start_line=1, level="note", fingerprint_key="K")
    results = [base.RunnerResult(tool_id="other", status=base.RunnerStatus.RAN,
                                 sarif=sarif.build_log("other", [finding]), message="")]
    run_writer.write_run(layout, _report(results, categories=categories.CategoryMap()), results,
                         inputs=_inputs(tmp_path))
    summary = layout.report_path("summary").read_text(encoding="utf-8")
    assert "| uncategorized | 0 | 0 | 1 | 1 |" in summary

