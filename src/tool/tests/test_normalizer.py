# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 808e84b9-6c0f-4562-9c96-f8084e0cc9c9
# Created: 2026

# COMPONENT: ForePassNormalizerTests
# PURPOSE: Verifies deduplication, suppression, and baseline labeling.
# RELATES: [[ForePassNormalizerCore]]
# FLOW: pytest -> normalizer.normalize -> NormalizationReport

"""Tests for the normalizer core."""

import pytest

from forepass.core import sarif
from forepass.normalizer import core as normalizer
from forepass.runners import base


def _finding(rule_id: str, uri: str, key: str) -> sarif.Finding:
    return sarif.Finding(rule_id=rule_id, message="A secret.", uri=uri, start_line=1, level="warning",
                         fingerprint_key=key)


def _result(findings: list[sarif.Finding], tool: str = "trufflehog") -> base.RunnerResult:
    log = sarif.build_log(tool, findings)
    return base.RunnerResult(tool_id=tool, status=base.RunnerStatus.RAN, sarif=log, message="")


def _fp(finding: sarif.Finding, tool: str = "trufflehog") -> str:
    return sarif.fingerprint(tool, finding)


def test_deduplicates_by_fingerprint() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    # The same finding reported by two runs collapses to one.
    report = normalizer.normalize([_result([finding]), _result([finding])])
    assert len(report.findings) == 1


def test_labels_new_against_an_empty_baseline() -> None:
    report = normalizer.normalize([_result([_finding("secret.aws", "a.py", "AKIA")])])
    assert report.findings[0].state is normalizer.FindingState.NEW
    assert report.findings[0].result["baselineState"] == "new"


def test_labels_existing_against_a_matching_baseline() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    report = normalizer.normalize([_result([finding])], baseline={_fp(finding)})
    assert report.findings[0].state is normalizer.FindingState.EXISTING
    assert report.findings[0].result["baselineState"] == "unchanged"


def test_reports_a_fixed_finding_from_the_baseline() -> None:
    present = _finding("secret.aws", "a.py", "AKIA")
    gone = _finding("secret.gcp", "b.py", "GONE")
    report = normalizer.normalize([_result([present])], baseline={_fp(present), _fp(gone)})
    assert _fp(gone) in report.fixed
    assert _fp(present) not in report.fixed


def test_suppression_by_rule_drops_and_records() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    suppression = normalizer.Suppression(rule="secret.aws")
    report = normalizer.normalize([_result([finding])], suppressions=[suppression])
    assert report.findings == []
    assert len(report.suppressed) == 1
    assert report.suppressed[0].rule_id == "secret.aws"


def test_suppression_by_tool() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    report = normalizer.normalize(
        [_result([finding])],
        suppressions=[normalizer.Suppression(rule="*", tool="trufflehog")],
    )
    assert report.findings == []


def test_suppression_by_path_prefix() -> None:
    keep = _finding("secret.aws", "src/app.py", "A")
    drop = _finding("secret.aws", "vendor/lib.py", "B")
    report = normalizer.normalize(
        [_result([keep, drop])],
        suppressions=[normalizer.Suppression(rule="*", paths=("vendor/",))],
    )
    uris = [f.uri for f in report.findings]
    assert uris == ["src/app.py"]
    assert report.suppressed[0].uri == "vendor/lib.py"


def test_counts_by_state() -> None:
    existing = _finding("secret.aws", "a.py", "A")
    fresh = _finding("secret.gcp", "b.py", "B")
    report = normalizer.normalize([_result([existing, fresh])], baseline={_fp(existing)})
    counts = report.counts_by_state()
    assert counts["new"] == 1
    assert counts["existing"] == 1


def test_merged_collapses_cross_tool_duplicates() -> None:
    gitleaks = _result([_finding("secret.private-key", "key.pem", "G")], tool="gitleaks")
    trufflehog = _result([_finding("secret.privatekey", "key.pem", "T")], tool="trufflehog")
    report = normalizer.normalize([gitleaks, trufflehog])
    # The per-tool findings stay for the SARIF.
    assert len(report.findings) == 2
    # The merged view collapses them to one, naming both tools.
    merged = report.merged()
    assert len(merged) == 1
    assert merged[0].tools == ("gitleaks", "trufflehog")


def test_the_dotnet_rules_of_one_line_merge_and_a_suppression_covers_only_its_own_rule() -> None:
    findings = [_finding(rule, "Db.cs", rule) for rule in ("CA3001", "SCS0002", "CA2100", "SCS0018", "CA5389")]
    merged = normalizer.normalize([_result(findings, tool="dotnet")]).merged()
    # The SDK and Security Code Scan report one line with different scopes, so the merged view counts it once (#298).
    assert sorted(item.rule_ids for item in merged) == [("CA2100", "CA3001", "SCS0002"), ("CA5389", "SCS0018")]
    # SCS0018 reports the archive path that CA5389 reports, and file paths that CA5389 never reads. So a suppression
    # of one covers no other rule of its group.
    suppressed = normalizer.normalize([_result(findings, tool="dotnet")],
                                      suppressions=[normalizer.Suppression(rule="SCS0002"),
                                                    normalizer.Suppression(rule="CA5389")])
    assert sorted(item.rule_id for item in suppressed.findings) == ["CA2100", "CA3001", "SCS0018"]


def test_merged_keeps_distinct_rules_separate() -> None:
    aws = _result([_finding("secret.aws", "f.py", "A")], tool="t1")
    gcp = _result([_finding("secret.gcp", "f.py", "B")], tool="t2")
    report = normalizer.normalize([aws, gcp])
    assert len(report.merged()) == 2


def test_counts_by_state_uses_the_merged_view() -> None:
    gitleaks = _result([_finding("secret.private-key", "key.pem", "G")], tool="gitleaks")
    trufflehog = _result([_finding("secret.privatekey", "key.pem", "T")], tool="trufflehog")
    report = normalizer.normalize([gitleaks, trufflehog])
    assert report.counts_by_state()["new"] == 1


def test_suppressions_from_config_parses_dicts() -> None:
    raw = [{"rule": "secret.aws", "tool": "trufflehog", "paths": ["vendor/"]}]
    suppressions = normalizer.suppressions_from_config(raw)
    assert suppressions[0].rule == "secret.aws"
    assert suppressions[0].tool == "trufflehog"
    assert suppressions[0].paths == ("vendor/",)


def _entries(*findings: sarif.Finding) -> dict:
    # A baseline that holds the earlier results, keyed by fingerprint.
    log = sarif.build_log("trufflehog", list(findings))
    return {r["partialFingerprints"]["forepass/v1"]: ("trufflehog", r) for r in log["runs"][0]["results"]}


def test_labels_updated_when_the_earlier_result_differs() -> None:
    before = sarif.Finding(rule_id="secret.aws", message="A secret.", uri="a.py", start_line=2, level="warning",
                           fingerprint_key="K")
    after = sarif.Finding(rule_id="secret.aws", message="A secret.", uri="a.py", start_line=8, level="warning",
                          fingerprint_key="K")
    report = normalizer.normalize([_result([after])], baseline=_entries(before))
    assert report.findings[0].state is normalizer.FindingState.UPDATED
    assert report.findings[0].result["baselineState"] == "updated"
    assert report.findings[0].changes == ("line",)
    assert report.counts_by_state()["updated"] == 1


def test_labels_existing_when_the_earlier_result_matches() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    report = normalizer.normalize([_result([finding])], baseline=_entries(finding))
    assert report.findings[0].state is normalizer.FindingState.EXISTING


def test_keeps_the_earlier_result_of_a_fixed_finding() -> None:
    present, gone = _finding("secret.aws", "a.py", "AKIA"), _finding("secret.gcp", "b.py", "GONE")
    report = normalizer.normalize([_result([present])], baseline=_entries(present, gone))
    assert report.fixed == [_fp(gone)]
    assert [(tool, result["ruleId"]) for tool, result in report.fixed_entries] == [("trufflehog", "secret.gcp")]


def test_labels_each_finding_with_its_category() -> None:
    from forepass.normalizer import categories

    finding = _finding("secret.aws", "a.py", "AKIA")
    report = normalizer.normalize([_result([finding])], categories=categories.CategoryMap())
    assert report.findings[0].category == "1"
    assert report.findings[0].result["properties"]["forepass/category"] == "1"
    assert report.merged()[0].category == "1"


def test_an_uncategorized_finding_has_no_category_property() -> None:
    from forepass.normalizer import categories

    finding = _finding("odd.rule", "a.py", "K")
    report = normalizer.normalize([_result([finding], tool="other")], categories=categories.CategoryMap())
    assert report.findings[0].category is None
    assert "forepass/category" not in report.findings[0].result.get("properties", {})


def _comment_result(rule: str, line: int, *, has_reason: bool = True, uri: str = "a.py") -> base.RunnerResult:
    # A ForePass comment as the suppression comment runner reports it.
    comment = sarif.Finding(
        rule_id="forepass.suppression-comment", message="m", uri=uri, start_line=line,
        level="note" if has_reason else "warning", fingerprint_key=f"c{line}",
        properties={"forepass/suppresses": rule, "forepass/has_reason": has_reason},
    )
    return _result([comment], tool="forepass")


def _at(line: int, rule: str = "bandit.B602", uri: str = "a.py") -> base.RunnerResult:
    finding = sarif.Finding(rule_id=rule, message="m", uri=uri, start_line=line, level="error",
                            fingerprint_key=f"k{line}{rule}")
    return _result([finding], tool="bandit")


def _kept_rules(report: normalizer.NormalizationReport) -> list[str]:
    return sorted(f.rule_id for f in report.findings)


def test_a_forepass_comment_on_the_line_suppresses_its_rule() -> None:
    report = normalizer.normalize([_at(5), _comment_result("bandit.B602", 5)], honor_forepass_comments=True)
    assert _kept_rules(report) == ["forepass.suppression-comment"]
    assert [(s.rule_id, s.origin) for s in report.suppressed] == [("bandit.B602", "comment")]


def test_a_forepass_comment_on_the_line_above_suppresses_its_rule() -> None:
    report = normalizer.normalize([_at(6), _comment_result("bandit.B602", 5)], honor_forepass_comments=True)
    assert "bandit.B602" not in _kept_rules(report)


def test_a_forepass_comment_two_lines_above_suppresses_nothing() -> None:
    report = normalizer.normalize([_at(7), _comment_result("bandit.B602", 5)], honor_forepass_comments=True)
    assert "bandit.B602" in _kept_rules(report)


def test_a_forepass_comment_for_another_rule_or_file_suppresses_nothing() -> None:
    results = [_at(5), _at(5, uri="b.py"), _comment_result("bandit.B101", 5),
               _comment_result("bandit.B602", 5, uri="c.py")]
    report = normalizer.normalize(results, honor_forepass_comments=True)
    assert _kept_rules(report).count("bandit.B602") == 2


def test_a_forepass_comment_without_a_reason_suppresses_nothing() -> None:
    report = normalizer.normalize([_at(5), _comment_result("bandit.B602", 5, has_reason=False)],
                                  honor_forepass_comments=True)
    assert "bandit.B602" in _kept_rules(report)


def test_forepass_comments_are_ignored_when_the_mode_honors_none() -> None:
    report = normalizer.normalize([_at(5), _comment_result("bandit.B602", 5)], honor_forepass_comments=False)
    assert "bandit.B602" in _kept_rules(report)


def test_a_forepass_comment_cannot_hide_a_suppression_comment_finding() -> None:
    report = normalizer.normalize([_comment_result("forepass.suppression-comment", 5)], honor_forepass_comments=True)
    assert _kept_rules(report) == ["forepass.suppression-comment"]


def _register(*entries):
    from forepass.core import risk_register

    return risk_register.RiskRegister(entries=tuple(entries))


def _entry(fingerprint: str, review: str = "2027-03-01", reason: str = "A public test key."):
    import datetime as dt

    from forepass.core import risk_register

    return risk_register.RiskEntry(fingerprint, reason, dt.date.fromisoformat(review))


def _day(text: str):
    import datetime as dt

    return dt.date.fromisoformat(text)


def test_an_accepted_finding_carries_an_external_suppression() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    report = normalizer.normalize([_result([finding])], risks=_register(_entry(_fp(finding))),
                                  run_date=_day("2026-12-16"))
    kept = report.findings[0]
    assert kept.accepted is True
    assert kept.result["suppressions"] == [
        {
            "kind": "external",
            "status": "accepted",
            "justification": "A public test key.",
            "properties": {"forepass/review_date": "2027-03-01", "forepass/register_key": _fp(finding)},
        }
    ]
    assert report.merged()[0].accepted is True


def test_an_expired_entry_leaves_its_finding_active() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    entry = _entry(_fp(finding), review="2026-12-01")
    report = normalizer.normalize([_result([finding])], risks=_register(entry), run_date=_day("2026-12-16"))
    assert report.findings[0].accepted is False
    assert "suppressions" not in report.findings[0].result
    assert report.expired_risks == [entry]


def test_an_entry_is_still_valid_on_its_review_date() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    report = normalizer.normalize(
        [_result([finding])], risks=_register(_entry(_fp(finding), review="2026-12-16")), run_date=_day("2026-12-16")
    )
    assert report.findings[0].accepted is True


def test_an_entry_that_matches_no_finding_is_reported() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    stale = _entry("f" * 64)
    report = normalizer.normalize([_result([finding])], risks=_register(stale), run_date=_day("2026-12-16"))
    assert report.unmatched_risks == [stale]


def test_an_entry_is_new_when_the_baseline_did_not_accept_its_finding() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    report = normalizer.normalize(
        [_result([finding])], baseline=_entries(finding), risks=_register(_entry(_fp(finding))),
        run_date=_day("2026-12-16"),
    )
    assert report.newly_accepted == [_fp(finding)]


def test_an_entry_is_not_new_when_the_baseline_accepted_its_finding() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    earlier = _entries(finding)
    for _, result in earlier.values():
        result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": "R."}]
    report = normalizer.normalize(
        [_result([finding])], baseline=earlier, risks=_register(_entry(_fp(finding))), run_date=_day("2026-12-16")
    )
    assert report.newly_accepted == []


def test_the_rules_of_different_tools_for_one_issue_merge_at_one_line() -> None:
    def at(rule_id: str, line: int) -> sarif.Finding:
        return sarif.Finding(rule_id=rule_id, message="m", uri="compose.yaml", start_line=line, level="error")

    report = normalizer.normalize(
        [
            _result([at("compose.duplicate-published-port", 7), at("compose.no-resource-limit", 5)], tool="compose"),
            _result([at("dclint.no-duplicate-exported-ports", 7)], tool="dclint"),
            _result([at("kics.memory-not-limited", 5), at("kics.cpus-not-limited", 5)], tool="kics"),
            _result([at("kics.healthcheck-not-set", 5)], tool="kics"),
        ]
    )
    merged = {(item.start_line, item.tools, item.rule_ids) for item in report.merged()}
    assert merged == {
        (7, ("compose", "dclint"), ("compose.duplicate-published-port", "dclint.no-duplicate-exported-ports")),
        (5, ("compose", "kics"), ("compose.no-resource-limit", "kics.cpus-not-limited", "kics.memory-not-limited")),
        (5, ("kics",), ("kics.healthcheck-not-set",)),
    }


def test_an_accepted_risk_and_a_suppression_cover_the_same_issue_from_another_tool() -> None:
    import datetime as dt

    from forepass.core.risk_register import RiskEntry, RiskRegister

    def at(rule_id: str, uri: str) -> sarif.Finding:
        return sarif.Finding(rule_id=rule_id, message="m", uri=uri, start_line=7, level="error")

    compose = at("compose.duplicate-published-port", "a/compose.yaml")
    twin = at("dclint.no-duplicate-exported-ports", "a/compose.yaml")
    results = [_result([compose], tool="compose"), _result([twin], tool="dclint")]
    entry = RiskEntry(fingerprint=_fp(compose, "compose"), reason="Known.", review_date=dt.date(2027, 1, 1))
    report = normalizer.normalize(results, risks=RiskRegister((entry,)), run_date=dt.date(2026, 12, 18))
    assert [finding.accepted for finding in report.findings] == [True, True]
    assert len(report.accepted_risks) == 2 and report.newly_accepted == [entry.fingerprint]

    suppression = normalizer.Suppression(rule="compose.duplicate-published-port")
    suppressed = normalizer.normalize(results, suppressions=[suppression])
    assert suppressed.findings == [] and len(suppressed.suppressed) == 2


@pytest.mark.parametrize(("bandit", "opengrep"), [
    ("bandit.B307", "forepass.python.dangerous-eval"),
    ("bandit.B602", "forepass.python.subprocess-shell-true"),
])
def test_a_bandit_test_and_the_opengrep_rule_for_the_same_python_call_are_twins(bandit: str, opengrep: str) -> None:
    def at(rule_id: str) -> sarif.Finding:
        return sarif.Finding(rule_id=rule_id, message="m", uri="app.py", start_line=4, level="warning")

    results = [_result([at(bandit)], tool="bandit"), _result([at(opengrep)], tool="opengrep")]
    # The merged view counts the call once and names both tools (#535).
    assert [(item.tools, item.rule_ids) for item in normalizer.normalize(results).merged()] == [
        (("bandit", "opengrep"), (bandit, opengrep))
    ]
    # A suppression of either rule drops both findings.
    for rule in (bandit, opengrep):
        suppressed = normalizer.normalize(results, suppressions=[normalizer.Suppression(rule=rule)])
        assert suppressed.findings == [] and len(suppressed.suppressed) == 2


def test_an_eval_call_that_opengrep_and_the_eslint_security_plugin_report_merges_but_shares_no_suppression() -> None:
    def at(rule_id: str) -> sarif.Finding:
        return sarif.Finding(rule_id=rule_id, message="m", uri="app.ts", start_line=4, level="warning")

    opengrep, eslint = "forepass.javascript.dangerous-eval", "security/detect-eval-with-expression"
    results = [_result([at(opengrep)], tool="opengrep"), _result([at(eslint)], tool="eslint")]
    # The merged view counts the call once and names both tools (#536).
    assert [(item.tools, item.rule_ids) for item in normalizer.normalize(results).merged()] == [
        (("eslint", "opengrep"), (opengrep, eslint))
    ]
    # Opengrep also reports an eval of a literal, which the plugin skips, so the pair are no twins.
    suppressed = normalizer.normalize(results, suppressions=[normalizer.Suppression(rule=opengrep)])
    assert [finding.rule_id for finding in suppressed.findings] == [eslint]


def test_a_merge_only_group_merges_in_the_view_but_shares_no_suppression_or_acceptance() -> None:
    import datetime as dt

    from forepass.core.risk_register import RiskEntry, RiskRegister

    def at(rule_id: str, line: int = 2, message: str = "m") -> sarif.Finding:
        return sarif.Finding(rule_id=rule_id, message=message, uri="a.njk", start_line=line, level="error")

    djlint = at("djlint.T038")
    results = [_result([djlint], tool="djlint"), _result([at("nunjucks.syntax-error")], tool="nunjucks")]
    merged = normalizer.normalize(results).merged()
    assert [(item.tools, item.rule_ids) for item in merged] == [
        (("djlint", "nunjucks"), ("djlint.T038", "nunjucks.syntax-error"))
    ]

    suppressed = normalizer.normalize(results, suppressions=[normalizer.Suppression(rule="djlint.T038")])
    assert [finding.rule_id for finding in suppressed.findings] == ["nunjucks.syntax-error"]

    entry = RiskEntry(fingerprint=_fp(djlint, "djlint"), reason="Known.", review_date=dt.date(2027, 1, 1))
    report = normalizer.normalize(results, risks=RiskRegister((entry,)), run_date=dt.date(2026, 12, 18))
    assert {finding.rule_id: finding.accepted for finding in report.findings} == {
        "djlint.T038": True,
        "nunjucks.syntax-error": False,
    }


def test_one_rule_that_fires_twice_at_one_line_stays_two_rows_and_two_acceptances() -> None:
    import datetime as dt

    from forepass.core.risk_register import RiskEntry, RiskRegister

    first = sarif.Finding(rule_id="nunjucks.unknown-filter", message="a", uri="a.njk", start_line=3, level="warning")
    second = sarif.Finding(rule_id="nunjucks.unknown-filter", message="b", uri="a.njk", start_line=3, level="warning")
    results = [_result([first, second], tool="nunjucks")]
    report = normalizer.normalize(results)
    assert len(report.findings) == 2 and len(report.merged()) == 2

    entry = RiskEntry(fingerprint=report.findings[0].fingerprint, reason="Known.", review_date=dt.date(2027, 1, 1))
    accepted = normalizer.normalize(results, risks=RiskRegister((entry,)), run_date=dt.date(2026, 12, 18))
    assert [finding.accepted for finding in accepted.findings] == [True, False]


def test_each_finding_names_its_runner() -> None:
    report = normalizer.normalize([_result([_finding("secret.aws", "a.py", "AKIA")])])
    assert report.findings[0].result["properties"][normalizer.RUNNER_PROPERTY] == "trufflehog"


def test_the_earlier_findings_of_a_runner_that_did_not_run_are_not_fixed() -> None:
    gone = _finding("secret.gcp", "b.py", "GONE")
    present = _finding("secret.aws", "a.py", "AKIA")
    skipped = base.RunnerResult(tool_id="gitleaks", status=base.RunnerStatus.SKIPPED, sarif=None, message="no image")
    baseline = {**_entries(present), _fp(gone, "gitleaks"): ("gitleaks", {"ruleId": "secret.gcp"})}
    report = normalizer.normalize([_result([present]), skipped], baseline=baseline)
    assert report.fixed == [] and report.unchecked == [_fp(gone, "gitleaks")]
    assert report.counts_by_state()["fixed"] == 0


def test_the_earlier_findings_of_an_unchecked_unit_are_not_fixed() -> None:
    def earlier(key: str, unit: str) -> tuple[str, tuple[str, dict]]:
        finding = _finding("jazzer.crash", "P.java", key)
        result = {"ruleId": "jazzer.crash", "properties": {normalizer.RUNNER_PROPERTY: "jazzer",
                                                            normalizer.UNIT_PROPERTY: unit}}
        return _fp(finding, "jazzer"), ("jazzer", result)

    stalled, fixed = earlier("A", "demo.A::m"), earlier("B", "demo.B::n")
    ran = base.RunnerResult(tool_id="jazzer", status=base.RunnerStatus.RAN, sarif=sarif.build_log("jazzer", []),
                            unchecked_units=frozenset({"demo.A::m"}))
    report = normalizer.normalize([ran], baseline=dict([stalled, fixed]))
    assert report.unchecked == [stalled[0]] and report.fixed == [fixed[0]]


def test_the_earlier_findings_in_an_unchecked_file_or_folder_are_not_fixed() -> None:
    in_file, in_folder, elsewhere = (_finding("ruff.E1", uri, uri) for uri in ("a.py", "mod/b.py", "c.py"))
    ran = base.RunnerResult(tool_id="trufflehog", status=base.RunnerStatus.RAN, sarif=sarif.build_log("trufflehog", []),
                            unchecked_paths=frozenset({"a.py", "mod/"}))
    report = normalizer.normalize([ran], baseline=_entries(in_file, in_folder, elsewhere))
    assert sorted(report.unchecked) == sorted([_fp(in_file), _fp(in_folder)])
    assert report.fixed == [_fp(elsewhere)]


def test_an_accepted_risk_on_an_unchecked_finding_is_not_unmatched() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    skipped = base.RunnerResult(tool_id="trufflehog", status=base.RunnerStatus.SKIPPED, sarif=None, message="off")
    report = normalizer.normalize([skipped], baseline=_entries(finding), risks=_register(_entry(_fp(finding))),
                                  run_date=_day("2026-12-16"))
    assert report.unchecked == [_fp(finding)] and report.unmatched_risks == []


def test_the_earlier_findings_of_a_runner_with_nothing_to_check_are_fixed() -> None:
    gone, unbuilt = _finding("secret.gcp", "b.py", "GONE"), _finding("secret.gcp", "mod/c.py", "MOD")
    skipped = base.no_input(
        base.RunnerResult(tool_id="trufflehog", status=base.RunnerStatus.SKIPPED, sarif=None, message="no input"),
        frozenset({"mod/"}),
    )
    report = normalizer.normalize([skipped], baseline=_entries(gone, unbuilt))
    # The runner looked and found nothing to check, except in a folder that it still could not check.
    assert report.fixed == [_fp(gone)] and report.unchecked == [_fp(unbuilt)]


# ---- Each field of a suppression narrows it (#507) ----

def test_a_suppression_with_a_version_applies_only_at_that_pin() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    entry = normalizer.Suppression(rule="secret.aws", version="0.0.0")
    kept = normalizer.normalize([_result([finding])], suppressions=[entry], tool_versions={"trufflehog": "3.100.1"})
    assert len(kept.findings) == 1 and not kept.suppressed
    pinned = normalizer.Suppression(rule="secret.aws", version="3.100.1")
    gone = normalizer.normalize([_result([finding])], suppressions=[pinned], tool_versions={"trufflehog": "3.100.1"})
    assert not gone.findings and len(gone.suppressed) == 1


def test_a_suppression_with_a_message_applies_only_to_a_finding_whose_message_holds_it() -> None:
    finding = _finding("secret.aws", "a.py", "AKIA")
    other = normalizer.normalize([_result([finding])], suppressions=[normalizer.Suppression("secret.aws", message="x")])
    assert len(other.findings) == 1
    same = normalizer.normalize([_result([finding])], suppressions=[normalizer.Suppression("secret.aws",
                                                                                        message="A secret")])
    assert not same.findings


@pytest.mark.parametrize("rule", ["forepass.suppression-comment", "forepass.suppression-file", "*"])
@pytest.mark.parametrize("honor", [True, False])
def test_no_suppression_entry_removes_the_record_of_a_suppression(rule: str, honor: bool) -> None:
    # The record of a suppression comment or file stays in each inline mode, under a named rule and a wildcard.
    comment = _comment_result("bandit.B602", 5)
    ignore_file = _result([sarif.Finding(rule_id="forepass.suppression-file", message="m", uri=".eslintignore",
                                         start_line=1, level="note", fingerprint_key="f")], tool="forepass")
    noise = _at(9)
    report = normalizer.normalize([comment, ignore_file, noise], suppressions=[normalizer.Suppression(rule=rule)],
                                  honor_forepass_comments=honor)
    kept = _kept_rules(report)
    assert "forepass.suppression-comment" in kept and "forepass.suppression-file" in kept
    # Ordinary noise still goes under the wildcard.
    assert ("bandit.B602" in kept) is (rule != "*")


def test_a_suppression_entry_with_no_rule_never_widens_to_any_rule() -> None:
    with pytest.raises(ValueError):
        normalizer.suppressions_from_config([{"rul": "unrelated"}])


# ---- An acceptance covers only its own occurrence (#508) ----

@pytest.mark.parametrize("compose_first", [True, False])
def test_an_acceptance_covers_only_the_occurrence_that_it_matches(compose_first: bool) -> None:
    import datetime as dt

    from forepass.core.risk_register import RiskEntry, RiskRegister
    from forepass.tracks import code

    def at(rule_id: str, key: str) -> sarif.Finding:
        return sarif.Finding(rule_id=rule_id, message="m", uri="compose.yaml", start_line=7, level="error",
                             fingerprint_key=key)

    compose = at("compose.duplicate-published-port", "p80")
    pair = [_result([compose], tool="compose"),
            _result([at("dclint.no-duplicate-exported-ports", "p80"), at("dclint.no-duplicate-exported-ports", "p81")],
                    tool="dclint")]
    results = pair if compose_first else pair[::-1]
    entry = RiskEntry(fingerprint=_fp(compose, "compose"), reason="Known.", review_date=dt.date(2027, 1, 1))
    report = normalizer.normalize(results, risks=RiskRegister((entry,)), run_date=dt.date(2026, 12, 29))
    # The merged view holds two issues: the accepted pair, and the extra dclint result, which stays active.
    assert sorted(item.accepted for item in report.merged()) == [False, True]
    assert sum(not finding.accepted for finding in report.findings) == 1
    # The extra error still fails a first scan.
    assert code._exit_code(report, [], force_success=False) == 1
