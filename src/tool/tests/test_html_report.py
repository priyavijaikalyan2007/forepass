# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: fc125c39-c083-4508-b94c-ccdd0a58abe1
# Created: 2026

# COMPONENT: ForePassHtmlReportTests
# PURPOSE: Verifies the self-contained HTML report renders and escapes tool text.
# RELATES: [[ForePassHtmlReport]]
# FLOW: pytest -> html_report.render -> HTML string

"""Tests for the self-contained HTML report."""

from forepass.core import sarif
from forepass.normalizer import core as normalizer
from forepass.reports import html_report
from forepass.runners import base


def _result(findings: list[sarif.Finding]) -> base.RunnerResult:
    log = sarif.build_log("trufflehog", findings)
    return base.RunnerResult(tool_id="trufflehog", status=base.RunnerStatus.RAN, sarif=log, message="1 finding.")


def _report(findings: list[sarif.Finding], **kwargs) -> normalizer.NormalizationReport:
    return normalizer.normalize([_result(findings)], **kwargs)


def test_render_produces_a_self_contained_document() -> None:
    html = html_report.render(_report([]), [], run_id="run-1")
    assert html.lstrip().lower().startswith("<!doctype html")
    assert "run-1" in html
    # Self-contained: no external stylesheet or script reference.
    assert "http://" not in html and "https://" not in html


def test_render_lists_a_finding() -> None:
    findings = [sarif.Finding(rule_id="secret.aws", message="m", uri="src/app.py", start_line=12, fingerprint_key="1")]
    html = html_report.render(_report(findings), [_result(findings)], run_id="run-1")
    assert "secret.aws" in html
    assert "src/app.py" in html


def test_render_escapes_untrusted_text() -> None:
    findings = [sarif.Finding(rule_id="secret.x", message="m", uri="<script>evil.py", start_line=1,
                              fingerprint_key="1")]
    html = html_report.render(_report(findings), [_result(findings)], run_id="run-1")
    assert "<script>evil.py" not in html
    assert "&lt;script&gt;" in html


def test_render_shows_the_counts() -> None:
    findings = [sarif.Finding(rule_id="secret.aws", message="m", uri="a.py", start_line=1, fingerprint_key="1")]
    html = html_report.render(_report(findings), [_result(findings)], run_id="run-1")
    assert "new" in html.lower()


def test_the_unchecked_count_is_a_paragraph_of_its_own() -> None:
    message = " ".join(f"Sentence {number} of the message." for number in range(1, 7))
    result = base.RunnerResult(tool_id="jazzer", status=base.RunnerStatus.FAILED, sarif=None, message=message,
                               unchecked_units=("demo.Fuzz::counts",))
    html = html_report.render(_report([]), [result], run_id="run-1")
    assert "Sentence 6 of the message.<p>Not checked: 1 unit(s).</p>" in html
