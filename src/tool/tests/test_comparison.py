# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 1fd7facd-e27e-4a7f-bee5-3a88341fbe0f
# Created: 2026

# COMPONENT: ForePassComparisonTests
# PURPOSE: Verifies the run comparison: new, unchanged, updated, and absent findings.
# RELATES: [[ForePassComparison]]
# FLOW: pytest -> comparison.compare(previous, current) -> compared findings

"""Tests for the comparison of two finding sets."""

from forepass.core import sarif
from forepass.normalizer import comparison
from forepass.normalizer.comparison import DiffState


def _log(*findings: sarif.Finding, tool: str = "trufflehog") -> dict:
    return sarif.build_log(tool, list(findings))


def _finding(key: str, *, line: int = 1, level: str = "warning", message: str = "A secret.") -> sarif.Finding:
    return sarif.Finding(
        rule_id="secret.aws", message=message, uri="a.py", start_line=line, level=level, fingerprint_key=key
    )


def _states(previous: dict, current: dict) -> dict[str, DiffState]:
    compared = comparison.compare(comparison.entries_from_sarif(previous), comparison.entries_from_sarif(current))
    return {item.fingerprint: item.state for item in compared}


def _fp(finding: sarif.Finding) -> str:
    return sarif.fingerprint("trufflehog", finding)


def test_a_finding_only_in_the_current_run_is_new() -> None:
    fresh = _finding("K1")
    assert _states(_log(), _log(fresh)) == {_fp(fresh): DiffState.NEW}


def test_a_finding_that_did_not_change_is_unchanged() -> None:
    same = _finding("K1")
    assert _states(_log(same), _log(same)) == {_fp(same): DiffState.UNCHANGED}


def test_a_finding_that_moved_to_another_line_is_updated() -> None:
    # The fingerprint holds a stable key, not the line, so the finding keeps it.
    before, after = _finding("K1", line=3), _finding("K1", line=9)
    assert _fp(before) == _fp(after)
    assert _states(_log(before), _log(after)) == {_fp(after): DiffState.UPDATED}


def test_a_finding_whose_level_changed_is_updated() -> None:
    before, after = _finding("K1", level="warning"), _finding("K1", level="error")
    assert _states(_log(before), _log(after)) == {_fp(after): DiffState.UPDATED}


def test_a_finding_whose_message_changed_is_updated() -> None:
    before, after = _finding("K1", message="Old text."), _finding("K1", message="New text.")
    assert _states(_log(before), _log(after)) == {_fp(after): DiffState.UPDATED}


def test_a_finding_only_in_the_previous_run_is_absent() -> None:
    gone = _finding("K1")
    assert _states(_log(gone), _log()) == {_fp(gone): DiffState.ABSENT}


def test_each_compared_finding_carries_its_baseline_state() -> None:
    kept, gone = _finding("K1"), _finding("K2")
    compared = comparison.compare(
        comparison.entries_from_sarif(_log(kept, gone)), comparison.entries_from_sarif(_log(kept))
    )
    states = {item.fingerprint: item.result["baselineState"] for item in compared}
    assert states == {_fp(kept): "unchanged", _fp(gone): "absent"}


def test_a_finding_without_a_fingerprint_is_new_and_never_matches() -> None:
    bare = {"ruleId": "x", "level": "note", "message": {"text": "t"}, "locations": []}
    log = {"runs": [{"tool": {"driver": {"name": "tool"}}, "results": [bare]}]}
    compared = comparison.compare(comparison.entries_from_sarif(log), comparison.entries_from_sarif(log))
    # The current copy is new. The earlier copy cannot match, so it is not absent.
    assert [item.state for item in compared] == [DiffState.NEW]
    assert compared[0].fingerprint is None


def test_a_compared_finding_names_its_tool_rule_file_and_line() -> None:
    item = comparison.compare([], comparison.entries_from_sarif(_log(_finding("K1", line=7))))[0]
    assert (item.tool_name, item.rule_id, item.uri, item.start_line, item.level) == (
        "trufflehog",
        "secret.aws",
        "a.py",
        7,
        "warning",
    )


def test_an_updated_finding_names_what_changed() -> None:
    before = _finding("K1", line=3, level="warning", message="Old.")
    after = _finding("K1", line=9, level="error", message="New.")
    item = comparison.compare(comparison.entries_from_sarif(_log(before)),
                              comparison.entries_from_sarif(_log(after)))[0]
    assert item.changes == ("level", "line", "message")


def _accepted(log: dict) -> dict:
    # Marks each result of a log as an accepted risk, as the normalizer does.
    for run in log["runs"]:
        for result in run["results"]:
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": "R."}]
    return log


def test_a_finding_accepted_since_the_earlier_run_is_newly_accepted() -> None:
    same = _finding("K1")
    compared = comparison.compare(
        comparison.entries_from_sarif(_log(same)), comparison.entries_from_sarif(_accepted(_log(same)))
    )
    assert compared[0].newly_accepted is True


def test_a_finding_accepted_in_both_runs_is_not_newly_accepted() -> None:
    same = _finding("K1")
    compared = comparison.compare(
        comparison.entries_from_sarif(_accepted(_log(same))), comparison.entries_from_sarif(_accepted(_log(same)))
    )
    assert compared[0].newly_accepted is False
