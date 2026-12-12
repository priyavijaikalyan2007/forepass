# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 3daf7061-8481-4549-9eff-520020cecf1c
# Created: 2026

# COMPONENT: ForePassSarifTests
# PURPOSE: Verifies the SARIF document builder and the stable fingerprints.
# RELATES: [[ForePassSarif]]
# FLOW: pytest -> sarif.build_log and sarif.fingerprint

"""Tests for the ForePass SARIF builder and fingerprints."""

from forepass.core import sarif


def _finding(**overrides) -> sarif.Finding:
    defaults = dict(rule_id="secret.aws", message="An AWS key was found.", uri="src/app.py", start_line=10)
    defaults.update(overrides)
    return sarif.Finding(**defaults)


def test_log_has_the_sarif_version_and_one_run() -> None:
    log = sarif.build_log("trufflehog", [_finding()])
    assert log["version"] == "2.1.0"
    assert len(log["runs"]) == 1


def test_driver_name_is_the_tool() -> None:
    log = sarif.build_log("trufflehog", [])
    assert log["runs"][0]["tool"]["driver"]["name"] == "trufflehog"


def test_empty_findings_make_an_empty_results_list() -> None:
    log = sarif.build_log("trufflehog", [])
    assert log["runs"][0]["results"] == []


def test_result_carries_rule_message_level_and_location() -> None:
    log = sarif.build_log("trufflehog", [_finding(level="error")])
    result = log["runs"][0]["results"][0]
    assert result["ruleId"] == "secret.aws"
    assert result["level"] == "error"
    assert result["message"]["text"] == "An AWS key was found."
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "src/app.py"
    assert location["region"]["startLine"] == 10


def test_rules_list_deduplicates_rule_ids() -> None:
    findings = [_finding(), _finding(uri="src/other.py"), _finding(rule_id="secret.gcp")]
    log = sarif.build_log("trufflehog", findings)
    rule_ids = [rule["id"] for rule in log["runs"][0]["tool"]["driver"]["rules"]]
    assert sorted(rule_ids) == ["secret.aws", "secret.gcp"]


def test_result_carries_a_partial_fingerprint() -> None:
    log = sarif.build_log("trufflehog", [_finding()])
    result = log["runs"][0]["results"][0]
    assert "forepass/v1" in result["partialFingerprints"]


def test_fingerprint_is_stable_for_the_same_finding() -> None:
    assert sarif.fingerprint("trufflehog", _finding()) == sarif.fingerprint("trufflehog", _finding())


def test_fingerprint_differs_by_file() -> None:
    here = sarif.fingerprint("trufflehog", _finding(uri="a.py"))
    there = sarif.fingerprint("trufflehog", _finding(uri="b.py"))
    assert here != there


def test_fingerprint_key_drives_stability_across_line_moves() -> None:
    # The same tool-provided key keeps the fingerprint stable when the line moves.
    first = sarif.fingerprint("trufflehog", _finding(start_line=10, fingerprint_key="AKIA-redacted"))
    second = sarif.fingerprint("trufflehog", _finding(start_line=42, fingerprint_key="AKIA-redacted"))
    assert first == second
