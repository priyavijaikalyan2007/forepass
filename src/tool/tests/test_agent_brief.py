# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: cc74b59c-db8c-4996-a55e-ce765194fdc7
# Created: 2026

# COMPONENT: ForePassAgentBriefTests
# PURPOSE: Verifies the agent brief groups findings by the fix.
# RELATES: [[ForePassAgentBrief]]
# FLOW: pytest -> agent_brief.render -> Markdown

"""Tests for the agent brief writer."""

from forepass.core import sarif
from forepass.normalizer import core as normalizer
from forepass.reports import agent_brief
from forepass.runners import base


def _result(findings: list[sarif.Finding]) -> base.RunnerResult:
    log = sarif.build_log("trufflehog", findings)
    return base.RunnerResult(tool_id="trufflehog", status=base.RunnerStatus.RAN, sarif=log, message="")


def _report(findings: list[sarif.Finding], **kwargs) -> normalizer.NormalizationReport:
    return normalizer.normalize([_result(findings)], **kwargs)


def test_empty_report_states_there_is_nothing_to_act_on() -> None:
    text = agent_brief.render(_report([]))
    assert "No findings" in text


def test_groups_by_rule_with_a_count() -> None:
    findings = [
        sarif.Finding(rule_id="secret.aws", message="m", uri="a.py", start_line=1, fingerprint_key="1"),
        sarif.Finding(rule_id="secret.aws", message="m", uri="b.py", start_line=2, fingerprint_key="2"),
    ]
    text = agent_brief.render(_report(findings))
    assert "## secret.aws (2)" in text


def test_includes_a_remedy_for_a_secret_rule() -> None:
    findings = [sarif.Finding(rule_id="secret.aws", message="m", uri="a.py", start_line=1, fingerprint_key="1")]
    text = agent_brief.render(_report(findings))
    assert "rotate" in text.lower()


def test_lists_each_location_with_file_and_line() -> None:
    findings = [sarif.Finding(rule_id="secret.aws", message="m", uri="src/app.py", start_line=12, fingerprint_key="1")]
    text = agent_brief.render(_report(findings))
    assert "src/app.py:12" in text
