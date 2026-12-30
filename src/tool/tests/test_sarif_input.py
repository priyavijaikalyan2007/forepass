# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: eedb79cc-ac10-4107-8604-f6d4483d4ca3
# Created: 2026

# COMPONENT: ForePassSarifInputTests
# PURPOSE: Checks that a SARIF log that a tool wrote is read as untrusted input, so a bad log fails its check (#522).
# RELATES: [[ForePassSarifInput]] [[ForePassOpengrepSarif]] [[ForePassDotnetSarif]]
# FLOW: pytest -> malformed logs -> the converters and a code run -> UnreadableOutput and a failed check
# SECURITY: Writes only under pytest's temporary folder. The hostile paths are only text.

"""Tests of the strict reader of a tool's SARIF log (#522)."""

import datetime as dt
import json
from pathlib import Path

import pytest

from forepass.runners import base, sarif_input
from forepass.runners.code_security import dotnet_sarif, opengrep_sarif, tenant_filter
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock


def _log(result: object = None, *, results: object = None, runs: object = None) -> str:
    if runs is not None:
        return json.dumps({"version": "2.1.0", "runs": runs})
    found = results if results is not None else [result]
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": found}]})


def _result(**changes: object) -> dict:
    location = {"physicalLocation": {"artifactLocation": {"uri": "/scan/app.py"}, "region": {"startLine": 3}}}
    result = {"ruleId": "CA2100", "level": "warning", "message": {"text": "A finding."}, "locations": [location]}
    result.update(changes)
    return result


def _with_location(**physical: object) -> dict:
    return _result(locations=[{"physicalLocation": physical}])


_MALFORMED = [
    pytest.param("", id="empty"),
    pytest.param("not json", id="not-json"),
    pytest.param(json.dumps([1]), id="a-list"),
    pytest.param(json.dumps({"version": "2.1.0", "runs": 1}), id="runs-not-a-list"),
    pytest.param(_log(runs=[1]), id="a-run-not-a-table"),
    pytest.param(_log(results=5), id="results-not-a-list"),
    pytest.param(_log(results=["x"]), id="a-result-not-a-table"),
    pytest.param(_log(_result(ruleId=7)), id="rule-not-text"),
    pytest.param(_log(_result(ruleId="CA\n2100")), id="rule-with-a-new-line"),
    pytest.param(_log(_result(message="text")), id="message-not-a-table"),
    pytest.param(_log(_result(message={"text": 4})), id="message-text-not-text"),
    pytest.param(_log(_result(locations={"physicalLocation": {}})), id="locations-not-a-list"),
    pytest.param(_log(_result(locations=["x"])), id="a-location-not-a-table"),
    pytest.param(_log(_result(locations=[{"physicalLocation": "x"}])), id="physical-not-a-table"),
    pytest.param(_log(_with_location(artifactLocation="x")), id="artifact-not-a-table"),
    pytest.param(_log(_with_location(artifactLocation={"uri": 3})), id="uri-not-text"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/scan/a.py"}, region="x")), id="region-not-a-table"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/scan/a.py"}, region={"startLine": "3"})),
                 id="line-not-a-number"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/scan/a.py"}, region={"startLine": True})),
                 id="line-a-boolean"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/scan/a.py"}, region={"startLine": -1})),
                 id="line-below-zero"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/scan/a.py"},
                                     region={"startLine": sarif_input.MAX_LINE + 1})), id="line-past-the-limit"),
    pytest.param(_log(_result(message={"text": "x" * (sarif_input.MAX_TEXT + 1)})), id="message-past-the-limit"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/etc/passwd"})), id="path-outside-the-mount"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/scan/../etc/passwd"})), id="path-with-dot-dot"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "https://example.com/a.py"})), id="another-scheme"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/scan/a\x00.py"})), id="path-with-a-nul"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/scan/a\\..\\b.py"})), id="path-with-a-backslash"),
    pytest.param("[" * 100_000 + "]" * 100_000, id="deep-nesting"),
]


@pytest.mark.parametrize("text", _MALFORMED)
def test_each_converter_refuses_a_log_of_the_wrong_shape(text: str) -> None:
    # The error never holds the tool's text, which can quote the target's source.
    with pytest.raises(base.UnreadableOutput) as opengrep_error:
        opengrep_sarif.to_findings(text, mount_prefix="/scan")
    with pytest.raises(base.UnreadableOutput) as dotnet_error:
        dotnet_sarif.to_findings(text, mount_prefix="/scan")
    for error in (opengrep_error.value, dotnet_error.value):
        assert "passwd" not in str(error) and "example.com" not in str(error) and "A finding" not in str(error)


def test_a_log_with_more_results_than_the_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sarif_input, "MAX_RESULTS", 2)
    with pytest.raises(base.UnreadableOutput, match="more than 2 results"):
        opengrep_sarif.to_findings(_log(results=[_result()] * 3), mount_prefix="/scan")


def test_a_log_larger_than_the_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sarif_input, "MAX_LOG_BYTES", 10)
    with pytest.raises(base.UnreadableOutput, match="larger than"):
        opengrep_sarif.to_findings(_log(_result()), mount_prefix="/scan")


@pytest.mark.parametrize(("uri", "path"), [
    ("/scan/app.py", "app.py"),
    ("file:///scan/src/App.java", "src/App.java"),
    ("src/./App.java", "src/App.java"),
    ("Generated/Logging.g.cs", "Generated/Logging.g.cs"),
])
def test_a_path_inside_the_target_is_kept(uri: str, path: str) -> None:
    assert sarif_input.target_path(uri, "/scan", "The log") == path


def test_a_valid_log_gives_its_findings_and_a_result_with_no_location() -> None:
    text = _log(results=[_result(), _result(locations=[]), _result(locations=None)])
    findings = opengrep_sarif.to_findings(text, mount_prefix="/scan")
    assert [(finding.uri, finding.start_line, finding.message) for finding in findings] == [("app.py", 3, "A finding.")]


def test_the_tenant_collector_reads_the_log_as_strictly() -> None:
    bad = _log(_result(ruleId="forepass.collect.ai.java.vector-search",
                       locations=[{"physicalLocation": {"artifactLocation": {"uri": "/etc/x.java"},
                                                        "region": {"startLine": 1}}}]))
    with pytest.raises(base.UnreadableOutput, match="not inside the target"):
        tenant_filter.collected(bad, mount_prefix="/scan")


def test_the_dotnet_folder_reads_only_regular_logs(tmp_path: Path) -> None:
    (tmp_path / "outside.json").write_text(_log(_result()), encoding="utf-8")
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "a.sarif").symlink_to(tmp_path / "outside.json")
    (tmp_path / "logs" / "b.sarif").write_text(_log(_result(locations=[])), encoding="utf-8")
    unreadable: list[str] = []
    found = dotnet_sarif.to_findings_from_dir(tmp_path / "logs", mount_prefix="/scan", unreadable=unreadable)
    assert found == [] and unreadable == ["a.sarif"]


@pytest.mark.parametrize("stdout", [
    pytest.param(json.dumps({"version": "2.1.0", "runs": 1}), id="looks-like-sarif"),
    pytest.param(_log(_result(message="hostile text")), id="message-not-a-table"),
    pytest.param(_log(_with_location(artifactLocation={"uri": "/etc/passwd"})), id="path-outside"),
])
def test_a_malformed_opengrep_log_fails_the_check_and_the_run_exits_3(tmp_path: Path, stdout: str) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    outcome = code.run_code_track(
        target=str(target), output_root=str(tmp_path / "out"),
        command_runner=RoutingRunner({"trufflehog": "", "opengrep": stdout}), lock=full_lock(),
        clock=lambda: dt.datetime(2026, 12, 30, 10, 0, tzinfo=dt.timezone.utc),
    )
    result = next(result for result in outcome.results if result.tool_id == "opengrep")
    assert result.status is base.RunnerStatus.FAILED and "could not read" in result.message
    assert "hostile" not in result.message and "passwd" not in result.message
    assert outcome.exit_code == 3
