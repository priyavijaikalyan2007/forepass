# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 3f80188a-abb8-407d-961d-c6b930204c97
# Created: 2026

# COMPONENT: ForePassCodeTrackTests
# PURPOSE: Verifies the code track orchestration, outputs, and exit code.
# RELATES: [[ForePassCodeTrack]]
# FLOW: pytest -> run_code_track with a fake command runner -> CodeRunOutcome

"""Tests for the code track."""

import datetime as dt
import json
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, container, process, tool_lock
from forepass.core.errors import ForePassError
from forepass.runners import base
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock, image_answer

_LOCK = tool_lock.loads(
    '[tools.trufflehog]\nversion = "3.100.1"\ndigest = "sha256:9c7a"\n'
    'license_class = "A"\nsource = "ghcr.io/trufflesecurity/trufflehog@sha256:9c7a"\n'
)

_HIGH_OUTPUT = (
    '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/a.py","line":1}}},'
    '"DetectorName":"AWS","Verified":true,"Raw":"AKIA","Redacted":"AKIA****"}'
)


class _FakeCommandRunner:
    def __init__(self, stdout: str = "") -> None:
        self._stdout = stdout

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        return image_answer(args) or process.CommandResult(exit_code=0, stdout=self._stdout, stderr="")


def _run(target: Path, stdout: str, *, force_success: bool = False) -> code.CodeRunOutcome:
    return code.run_code_track(
        target=str(target),
        force_success=force_success,
        command_runner=_FakeCommandRunner(stdout),
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )


def _run_full(target: Path, trufflehog: str, *, raw: dict | None = None, **overrides: str) -> code.CodeRunOutcome:
    """Runs the track with every tool pinned, each giving its clean output but those that the test names (#503)."""
    return code.run_code_track(
        target=str(target),
        command_runner=RoutingRunner({"trufflehog": trufflehog, **overrides}),
        lock=full_lock(),
        config=configuration.Configuration(raw=raw or {}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )


def test_run_writes_the_reports_under_the_run_directory(tmp_path: Path) -> None:
    outcome = _run(tmp_path, _HIGH_OUTPUT)
    assert outcome.layout.report_path("findings").exists()
    assert outcome.layout.report_path("summary").exists()
    assert outcome.layout.run_dir.is_dir()
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["started_at"] == "2026-12-12T10:00:00Z"
    assert record["target"]["path"] == str(tmp_path.resolve())
    assert [tool["id"] for tool in record["tools"]] == ["trufflehog"]
    # The secret finding is labeled with its taxonomy category.
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "| 1 code security |" in summary


def test_a_second_run_names_a_fixed_finding_by_file_line_and_rule(tmp_path: Path) -> None:
    # The first run finds the key. The second run, a minute later, does not.
    first = code.run_code_track(
        target=str(tmp_path), command_runner=_FakeCommandRunner(_HIGH_OUTPUT), lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    second = code.run_code_track(
        target=str(tmp_path), command_runner=_FakeCommandRunner(""), lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 1, 0, tzinfo=dt.timezone.utc),
    )
    assert first.layout.run_id != second.layout.run_id
    diff = second.layout.report_path("diff").read_text(encoding="utf-8")
    assert "## Fixed findings (1)" in diff
    assert "a.py:1" in diff
    assert "AKIA" not in diff


def test_a_high_finding_fails_the_run(tmp_path: Path) -> None:
    outcome = _run(tmp_path, _HIGH_OUTPUT)
    assert outcome.exit_code == 1


def test_force_success_overrides_a_high_finding(tmp_path: Path) -> None:
    outcome = _run(tmp_path, _HIGH_OUTPUT, force_success=True)
    assert outcome.exit_code == 0


def test_a_clean_scan_passes(tmp_path: Path) -> None:
    outcome = _run_full(tmp_path, "")
    assert outcome.exit_code == 0


def test_a_runner_that_could_not_check_gives_exit_status_3(tmp_path: Path) -> None:
    # Only TruffleHog is pinned, so each other runner that has input could not run (#503).
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    outcome = _run(tmp_path, "")
    assert outcome.exit_code == code.EXIT_INCOMPLETE
    assert "bandit" in outcome.layout.report_path("not_tested").read_text(encoding="utf-8")
    # A new high finding still gives 1.
    assert _run(tmp_path, _HIGH_OUTPUT).exit_code == 1


def test_a_check_that_waits_for_a_setting_gives_exit_status_4(tmp_path: Path) -> None:
    # osv-scanner reads requirements.txt, and it waits for the osv grant, which forepass.toml does not have.
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    outcome = _run_full(tmp_path, "")
    assert outcome.exit_code == code.EXIT_UNCONFIGURED
    waiting = outcome.layout.report_path("not_tested").read_text(encoding="utf-8")
    assert "## Checks that wait for a setting" in waiting and "- osv-scanner:" in waiting
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    entry = next(runner for runner in record["runners"] if runner["tool"] == "osv-scanner")
    assert entry["awaits_setting"] is True and "declined" not in entry
    # The user may leave such checks off and exit 0.
    assert _run_full(tmp_path, "", raw={"unconfigured_checks": "exit-0"}).exit_code == 0
    # A grant of "none" is the user's choice, so the check does not wait, and the run exits 0.
    declined = _run_full(tmp_path, "", raw={"network": {"osv": "none"}})
    assert declined.exit_code == 0
    assert "## Checks that your settings disable" in declined.layout.report_path("not_tested").read_text(
        encoding="utf-8"
    )
    # A new high finding gives 1, whatever the setting.
    assert _run_full(tmp_path, _HIGH_OUTPUT).exit_code == 1


def test_an_incomplete_check_gives_3_before_a_check_that_waits_for_a_setting(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert _run_full(tmp_path, "", ruff="{").exit_code == code.EXIT_INCOMPLETE


def test_the_setting_unconfigured_checks_takes_only_its_two_values(tmp_path: Path) -> None:
    with pytest.raises(ForePassError, match="unconfigured_checks"):
        _run_full(tmp_path, "", raw={"unconfigured_checks": "pass"})
    with pytest.raises(ForePassError, match="unconfigured_checks"):
        configuration.merge_layers([(configuration.Layer.TARGET, {"unconfigured_checks": 0})])


def test_progress_is_reported_for_each_runner(tmp_path: Path) -> None:
    # Arrange
    seen: list[str] = []

    # Act
    code.run_code_track(
        target=str(tmp_path),
        command_runner=_FakeCommandRunner(""),
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
        progress=seen.append,
    )

    # Assert: the pinned runner reported progress before it ran.
    assert "trufflehog" in seen
    # The Bandit runner is registered in the code track as well.
    assert "bandit" in seen
    # The ESLint runner is registered in the code track as well.
    assert "eslint" in seen
    # The .NET runner is registered in the code track as well.
    assert "dotnet" in seen


def test_a_missing_folder_raises(tmp_path: Path) -> None:
    with pytest.raises(ForePassError):
        code.run_code_track(
            target=str(tmp_path / "no-such-folder"),
            command_runner=_FakeCommandRunner(""),
            lock=_LOCK,
            config=configuration.Configuration(raw={}),
        )


def test_the_run_option_tightens_the_configured_inline_mode(tmp_path: Path) -> None:
    outcome = code.run_code_track(
        target=str(tmp_path),
        inline_suppressions="never",
        command_runner=_FakeCommandRunner(""),
        lock=_LOCK,
        config=configuration.Configuration(raw={"inline_suppressions": "forepass"}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["inline_suppressions"] == "never"


def test_the_run_option_cannot_loosen_the_configured_inline_mode(tmp_path: Path) -> None:
    outcome = code.run_code_track(
        target=str(tmp_path),
        inline_suppressions="always",
        command_runner=_FakeCommandRunner(""),
        lock=_LOCK,
        config=configuration.Configuration(raw={"inline_suppressions": "forepass"}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["inline_suppressions"] == "forepass"


def test_a_suppression_comment_in_the_target_is_a_category_12_finding(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1  # nosec\n", encoding="utf-8")
    outcome = _run_full(tmp_path, "")
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "forepass.suppression-comment" in summary
    assert "| 12 guide conformance | 0 | 1 | 0 | 1 |" in summary
    # A suppression comment is a warning, so it never fails the run.
    assert outcome.exit_code == 0


_PY_OUTPUT = (
    '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/app.py","line":1}}},'
    '"DetectorName":"AWS","Verified":true,"Raw":"AKIA","Redacted":"AKIA****"}'
)


@pytest.mark.parametrize(("mode", "kept"), [("always", False), ("forepass", False), ("never", True)])
def test_a_forepass_comment_follows_the_inline_mode(tmp_path: Path, mode: str, kept: bool) -> None:
    (tmp_path / "app.py").write_text('KEY = "x"  # forepass:ignore secret.aws -- a sample value\n', encoding="utf-8")
    outcome = code.run_code_track(
        target=str(tmp_path),
        inline_suppressions=mode,
        command_runner=_FakeCommandRunner(_PY_OUTPUT),
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    rules = {finding.rule_id for finding in outcome.report.findings}
    assert ("secret.aws" in rules) is kept
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert ("by a ForePass comment" in summary) is not kept


def _fingerprint_of_first_finding(tmp_path: Path) -> str:
    probe = tmp_path / "probe"
    probe.mkdir()
    return _run(probe, _HIGH_OUTPUT).report.findings[0].fingerprint


@pytest.mark.parametrize(("review", "exit_code"), [("2026-12-31", 0), ("2026-12-01", 1)])
def test_an_accepted_high_finding_does_not_fail_the_run_until_it_expires(
    tmp_path: Path, review: str, exit_code: int
) -> None:
    fingerprint = _fingerprint_of_first_finding(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "forepass-risks.toml").write_text(
        f'[[risk]]\nfingerprint = "{fingerprint}"\nreason = "A revoked sample key."\nreview_date = {review}\n',
        encoding="utf-8",
    )
    outcome = _run_full(target, _HIGH_OUTPUT)
    assert outcome.exit_code == exit_code
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "## Accepted risks" in summary
    if exit_code == 0:
        assert "A revoked sample key." in summary
        # The agent brief leaves out a finding that the user accepted.
        assert "secret.aws" not in outcome.layout.report_path("agent_brief").read_text(encoding="utf-8")
    else:
        assert "expired" in summary


def test_a_new_register_entry_shows_in_the_summary_and_the_run_diff(tmp_path: Path) -> None:
    fingerprint = _fingerprint_of_first_finding(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    first = _run(target, _HIGH_OUTPUT)
    (target / "forepass-risks.toml").write_text(
        f'[[risk]]\nfingerprint = "{fingerprint}"\nreason = "A revoked sample key."\nreview_date = 2027-03-01\n',
        encoding="utf-8",
    )
    second = code.run_code_track(
        target=str(target), command_runner=_FakeCommandRunner(_HIGH_OUTPUT), lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 5, 0, tzinfo=dt.timezone.utc),
    )
    assert first.layout.run_id != second.layout.run_id
    summary = second.layout.report_path("summary").read_text(encoding="utf-8")
    assert "New entries since the baseline: 1." in summary
    diff = second.layout.report_path("diff").read_text(encoding="utf-8")
    assert "## Newly accepted risks (1)" in diff



_OPENGREP_LOCK = tool_lock.loads(
    '[tools.opengrep]\nversion = "2.1.0"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/opengrep:2.1.0"\n'
)


def _opengrep_output(rule_id: str) -> str:
    return json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Opengrep OSS",
                            "rules": [{"id": rule_id, "defaultConfiguration": {"level": "error"}}]}},
        "results": [{"ruleId": rule_id, "message": {"text": "m"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": "/scan/main.go"}, "region": {"startLine": 1}}}]}],
    }]})


@pytest.mark.parametrize(("rule_id", "exit_code"), [("deprecated-ioutil-readfile", 0), ("parseint-downcast", 1)])
def test_a_new_maintainability_error_does_not_fail_the_run(tmp_path: Path, rule_id: str, exit_code: int) -> None:
    # The Go pack marks both rules as an error. The deprecated call is category 6.
    outcome = _run_full(tmp_path, "", **{"forepass/opengrep": _opengrep_output(rule_id)})
    assert outcome.exit_code == exit_code


def test_a_maintainability_error_fails_the_run_when_the_setting_makes_it_fail(tmp_path: Path) -> None:
    outcome = code.run_code_track(
        target=str(tmp_path),
        command_runner=_FakeCommandRunner(_opengrep_output("deprecated-ioutil-readfile")),
        lock=_OPENGREP_LOCK,
        config=configuration.Configuration(raw={"note_categories": ["8"]}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    assert outcome.exit_code == 1
    record = json.loads(outcome.layout.run_dir.joinpath("run.json").read_text(encoding="utf-8"))
    assert record["note_categories"] == ["8"]


def test_the_run_reads_the_global_target_and_folder_files(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "apps").mkdir(parents=True)
    (target / "forepass.toml").write_text("note_categories = [6, 8]\n", encoding="utf-8")
    (target / "apps" / "forepass.toml").write_text('exclude_paths = ["gen/"]\n', encoding="utf-8")
    global_file = tmp_path / "global.toml"
    global_file.write_text("note_categories = [8]\n", encoding="utf-8")
    outcome = code.run_code_track(
        target=str(target), command_runner=_FakeCommandRunner(""), lock=_LOCK, global_config=str(global_file),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["config_files"] == [
        {"layer": "global", "path": global_file.resolve().as_posix()},
        {"layer": "per-target", "path": "forepass.toml"},
        {"layer": "per-folder", "path": "apps/forepass.toml"},
    ]
    # The target's own list replaces the global one.
    assert record["note_categories"] == ["6", "8"]
    assert record["scope"]["exclude_paths"] == ["apps/gen"]


def test_a_missing_global_file_stops_the_run(tmp_path: Path) -> None:
    with pytest.raises(ForePassError, match="does not exist"):
        code.run_code_track(
            target=str(tmp_path), command_runner=_FakeCommandRunner(""), lock=_LOCK,
            global_config=str(tmp_path / "missing.toml"),
        )
    assert not (tmp_path / ".forepass").exists()


def test_the_output_folder_setting_places_the_run_and_leaves_it_out_of_the_scan(tmp_path: Path) -> None:
    (tmp_path / "forepass.toml").write_text('output_folder = "reports/forepass"\nbudget = 1.0\n', encoding="utf-8")
    outcome = code.run_code_track(
        target=str(tmp_path), command_runner=_FakeCommandRunner(""), lock=_LOCK,
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    assert outcome.layout.run_dir.parent == (tmp_path / "reports" / "forepass").resolve()
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["scope"]["exclude_paths"] == ["reports/forepass"]
    assert record["unread_settings"] == ["budget"]
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "## Settings with no effect" in summary
    assert "`budget`" in summary


def test_an_out_folder_inside_the_target_is_left_out_of_the_scan(tmp_path: Path) -> None:
    outcome = code.run_code_track(
        target=str(tmp_path), output_root=str(tmp_path / "scans"), command_runner=_FakeCommandRunner(""), lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["scope"]["exclude_paths"] == ["scans"]
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "## Settings with no effect" not in summary


# The scope check runs git in the pinned gitleaks image.
_GIT_LOCK = tool_lock.loads(
    '[tools.gitleaks]\nversion = "8.30.1"\ndigest = "sha256:1b2c"\n'
    'license_class = "A"\nsource = "ghcr.io/gitleaks/gitleaks@sha256:1b2c"\n'
)


class _IgnoringCommandRunner:
    """Answers the git scope check with one ignored folder, and every tool with no output."""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        stdout = "third_party/\0" if "--entrypoint" in args else ""
        return image_answer(args) or process.CommandResult(exit_code=0, stdout=stdout, stderr="")


def test_a_folder_file_that_git_ignores_does_not_stop_the_run(tmp_path: Path) -> None:
    (tmp_path / "third_party").mkdir()
    (tmp_path / "third_party" / "forepass.toml").write_text('profiles = ["web"]\n', encoding="utf-8")
    (tmp_path / "apps").mkdir()
    (tmp_path / "apps" / "forepass.toml").write_text('exclude_paths = ["gen/"]\n', encoding="utf-8")
    outcome = code.run_code_track(
        target=str(tmp_path), command_runner=_IgnoringCommandRunner(), lock=_GIT_LOCK,
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert [item["path"] for item in record["config_files"] if item["layer"] == "per-folder"] == ["apps/forepass.toml"]
    assert record["scope"]["exclude_paths"] == ["apps/gen"]


def test_a_trufflehog_line_that_is_not_json_keeps_the_findings_and_fixes_none(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    first = _run_full(tmp_path, _HIGH_OUTPUT)
    assert len(first.report.findings) == 1
    # A good line and a bad one: the finding stays, and the run did not complete (#503).
    mixed = _run_full(tmp_path, _HIGH_OUTPUT + "\n{")
    assert len(mixed.report.findings) == 1
    assert any(result.tool_id == "trufflehog" and base.incomplete(result) for result in mixed.results)
    # Only a bad line: no line names a file, so the earlier finding is not fixed.
    broken = _run_full(tmp_path, "{")
    assert broken.report.fixed == [] and broken.report.unchecked != []
    assert broken.exit_code == code.EXIT_INCOMPLETE


# ---- The automatic baseline (#504) ----

def _scan(target: Path, out: Path, trufflehog: str, second: int = 0) -> code.CodeRunOutcome:
    """Scans a target into one shared output folder, with every tool clean but TruffleHog."""
    target.mkdir(parents=True, exist_ok=True)
    return code.run_code_track(
        target=str(target),
        output_root=str(out),
        command_runner=RoutingRunner({"trufflehog": trufflehog}),
        lock=full_lock(),
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 29, 10, 0, second, tzinfo=dt.timezone.utc),
    )


def _chosen(outcome: code.CodeRunOutcome) -> dict | None:
    return json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))["baseline"]


def test_each_target_takes_its_baseline_only_from_its_own_runs(tmp_path: Path) -> None:
    out = tmp_path / "out"
    first_a = _scan(tmp_path / "a", out, _HIGH_OUTPUT, 1)
    first_b = _scan(tmp_path / "b", out, _HIGH_OUTPUT, 2)
    # B's first scan does not compare with A's run, so its finding is new.
    assert first_a.exit_code == 1 and first_b.exit_code == 1
    assert _chosen(first_a) is None and _chosen(first_b) is None
    second_a = _scan(tmp_path / "a", out, _HIGH_OUTPUT, 3)
    assert second_a.exit_code == 0
    assert _chosen(second_a) == {"how": "automatic", "run_id": first_a.layout.run_id}
    # An explicit baseline still compares across targets.
    explicit = code.run_code_track(
        target=str(tmp_path / "b"), output_root=str(out), baseline=str(first_a.layout.run_dir),
        command_runner=RoutingRunner({"trufflehog": _HIGH_OUTPUT}), lock=full_lock(),
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 29, 10, 0, 4, tzinfo=dt.timezone.utc),
    )
    assert explicit.exit_code == 0 and _chosen(explicit)["how"] == "explicit"


def test_the_run_suffix_sorts_as_a_number(tmp_path: Path) -> None:
    # Twelve runs in one second. Run 10 compares with run 9, so its finding exists. Run 12 compares with run 11,
    # which is clean, so its finding is new.
    out, target = tmp_path / "out", tmp_path / "t"
    for _run in range(1, 9):
        _scan(target, out, "")
    assert _scan(target, out, _HIGH_OUTPUT).layout.run_id.endswith("-9")
    tenth = _scan(target, out, _HIGH_OUTPUT)
    assert tenth.layout.run_id.endswith("-10") and _chosen(tenth)["run_id"].endswith("-9")
    assert tenth.exit_code == 0
    assert _scan(target, out, "").layout.run_id.endswith("-11")
    twelfth = _scan(target, out, _HIGH_OUTPUT)
    assert _chosen(twelfth)["run_id"].endswith("-11") and twelfth.exit_code == 1


def test_a_run_never_compares_with_a_run_named_after_it(tmp_path: Path) -> None:
    # The clock went back, so the earlier name is the current run. It has no earlier run to compare with.
    out, target = tmp_path / "out", tmp_path / "t"
    _scan(target, out, _HIGH_OUTPUT, 5)
    back = _scan(target, out, _HIGH_OUTPUT, 3)
    assert _chosen(back) is None and back.exit_code == 1


@pytest.mark.parametrize("in_git", [False, True])
def test_a_whole_record_from_before_the_marker_is_a_finished_run(tmp_path: Path, in_git: bool) -> None:
    # A repository with an origin keeps its history across the upgrade, since the old record names its folder.
    out = tmp_path / "out"
    target = _clone(tmp_path / "repo", "git@example.com:team/app.git") if in_git else tmp_path / "t"
    first = _scan(target, out, _HIGH_OUTPUT, 1)
    path = first.layout.report_path("run")
    record = json.loads(path.read_text(encoding="utf-8"))
    del record["finished"], record["target"]["identity"], record["baseline"]
    path.write_text(json.dumps(record), encoding="utf-8")
    second = _scan(target, out, _HIGH_OUTPUT, 2)
    assert _chosen(second)["run_id"] == first.layout.run_id and second.exit_code == 0


@pytest.mark.parametrize("record", ["none", "half", "unfinished"])
def test_a_run_that_did_not_finish_is_never_the_baseline(tmp_path: Path, record: str) -> None:
    out, target = tmp_path / "out", tmp_path / "t"
    first = _scan(target, out, _HIGH_OUTPUT, 1)
    whole = first.layout.report_path("run").read_text(encoding="utf-8")
    # A later folder whose run stopped: no run.json, half of one, or a whole one that says it did not finish.
    stopped = out / "run-20261229T100002Z"
    stopped.mkdir()
    (stopped / "findings.sarif").write_text('{"runs": []}', encoding="utf-8")
    if record == "half":
        (stopped / "run.json").write_text(whole[: len(whole) // 2], encoding="utf-8")
    if record == "unfinished":
        (stopped / "run.json").write_text(whole.replace('"finished": true', '"finished": false'), encoding="utf-8")
    third = _scan(target, out, _HIGH_OUTPUT, 3)
    assert _chosen(third)["run_id"] == first.layout.run_id and third.exit_code == 0


def _clone(root: Path, url: str) -> Path:
    git = root / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git / "config").write_text(f'[remote "origin"]\n\turl = {url}\n', encoding="utf-8")
    (root / "svc" / "api").mkdir(parents=True)
    (root / "svc" / "web").mkdir(parents=True)
    return root


def test_two_clones_of_one_remote_share_a_baseline_and_two_paths_in_it_do_not(tmp_path: Path) -> None:
    out = tmp_path / "out"
    ssh = _clone(tmp_path / "ssh", "git@example.com:team/app.git")
    https = _clone(tmp_path / "https", "https://example.com/team/app")
    first = _scan(ssh / "svc" / "api", out, _HIGH_OUTPUT, 1)
    other_path = _scan(https / "svc" / "web", out, _HIGH_OUTPUT, 2)
    assert other_path.exit_code == 1 and _chosen(other_path) is None
    same = _scan(https / "svc" / "api", out, _HIGH_OUTPUT, 3)
    assert same.exit_code == 0 and _chosen(same)["run_id"] == first.layout.run_id


# ---- An explicit baseline (#506) ----

def _with_baseline(target: Path, out: Path, baseline: str, second: int) -> code.CodeRunOutcome:
    return code.run_code_track(
        target=str(target), output_root=str(out), baseline=baseline,
        command_runner=RoutingRunner({"trufflehog": _HIGH_OUTPUT}), lock=full_lock(),
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 29, 11, 0, second, tzinfo=dt.timezone.utc),
    )


def test_a_run_identifier_a_run_folder_and_a_findings_file_give_one_comparison(tmp_path: Path) -> None:
    out, target = tmp_path / "out", tmp_path / "t"
    first = _scan(target, out, _HIGH_OUTPUT, 1)
    run_dir = first.layout.run_dir
    for second, value in enumerate([first.layout.run_id, str(run_dir), str(run_dir / "findings.sarif")], start=1):
        outcome = _with_baseline(target, out, value, second)
        assert outcome.exit_code == 0 and outcome.report.counts_by_state()["existing"] == 1
        assert _chosen(outcome) == {"how": "explicit", "path": str((run_dir / "findings.sarif").resolve())}


@pytest.mark.parametrize(
    ("name", "content"),
    [("missing.sarif", None), ("half.sarif", '{"runs": [{"tool"'), ("empty.sarif", "{}"),
     ("run-20261229T235959Z", None)],
)
def test_a_baseline_that_forepass_cannot_read_stops_the_run_and_names_it(
    tmp_path: Path, name: str, content: str | None
) -> None:
    out, target = tmp_path / "out", tmp_path / "t"
    _scan(target, out, _HIGH_OUTPUT, 1)
    path = tmp_path / name
    if content is not None:
        path.write_text(content, encoding="utf-8")
    value = name if name.startswith("run-") else str(path)
    before = sorted(out.iterdir())
    with pytest.raises(ForePassError, match=re.escape(f"The baseline '{value}'")):
        _with_baseline(target, out, value, 2)
    # The run stopped before it made its folder.
    assert sorted(out.iterdir()) == before


def test_a_valid_empty_baseline_and_a_first_scan_stay_apart(tmp_path: Path) -> None:
    empty = tmp_path / "empty.sarif"
    empty.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    (tmp_path / "t").mkdir()
    compared = _with_baseline(tmp_path / "t", tmp_path / "out", str(empty), 1)
    assert compared.exit_code == 1 and _chosen(compared) == {"how": "explicit", "path": str(empty.resolve())}
    first = _scan(tmp_path / "u", tmp_path / "out2", _HIGH_OUTPUT, 1)
    assert first.exit_code == 1 and _chosen(first) is None


# ---- Suppression entries (#507) ----

@pytest.mark.parametrize("mode", ["always", "forepass", "never"])
@pytest.mark.parametrize("rule", ["forepass.suppression-comment", "*"])
def test_a_suppression_entry_keeps_the_record_of_a_suppression_comment(tmp_path: Path, mode: str, rule: str) -> None:
    (tmp_path / "a.py").write_text("x = 1  # nosec\n", encoding="utf-8")
    outcome = _run_full(tmp_path, "", raw={"suppressions": [{"rule": rule}], "inline_suppressions": mode})
    kept = [finding.rule_id for finding in outcome.report.findings]
    assert kept.count("forepass.suppression-comment") == 1


def test_a_suppression_with_another_version_keeps_the_finding(tmp_path: Path) -> None:
    # Each case scans its own target, so no case is the baseline of another.
    (tmp_path / "old").mkdir()
    (tmp_path / "pinned").mkdir()
    entry = {"rule": "*", "version": "0.0.0"}
    assert _run_full(tmp_path / "old", _HIGH_OUTPUT, raw={"suppressions": [entry]}).exit_code == 1
    pinned = {"rule": "*", "version": full_lock().get("trufflehog").version}
    assert _run_full(tmp_path / "pinned", _HIGH_OUTPUT, raw={"suppressions": [pinned]}).exit_code == 0


# ---- An acceptance that ends (#508) ----

def _on(target: Path, out: Path, day: int, hour: int = 10) -> code.CodeRunOutcome:
    return code.run_code_track(
        target=str(target), output_root=str(out), command_runner=RoutingRunner({"trufflehog": _HIGH_OUTPUT}),
        lock=full_lock(), config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, day, hour, 0, 0, tzinfo=dt.timezone.utc),
    )


def _accept(target: Path, fingerprint: str, review: str) -> None:
    (target / "forepass-risks.toml").write_text(
        f'[[risk]]\nfingerprint = "{fingerprint}"\nreason = "A public test key."\nreview_date = {review}\n',
        encoding="utf-8",
    )


def test_an_expired_acceptance_of_a_high_finding_fails_each_run(tmp_path: Path) -> None:
    out, target = tmp_path / "out", tmp_path / "t"
    target.mkdir()
    first = _on(target, out, 8)
    assert first.exit_code == 1
    _accept(target, first.report.findings[0].fingerprint, "2026-12-10")
    assert _on(target, out, 10).exit_code == 0
    expired = _on(target, out, 11)
    assert expired.exit_code == 1
    diff = expired.layout.report_path("diff").read_text(encoding="utf-8")
    assert "## Acceptance ended (1)" in diff and "No change from the baseline." not in diff
    # The entry stays expired, so each later run fails until the finding is fixed or accepted again.
    assert _on(target, out, 12).exit_code == 1
    _accept(target, first.report.findings[0].fingerprint, "2027-03-01")
    assert _on(target, out, 13).exit_code == 0


def test_a_removed_acceptance_of_a_high_finding_fails_the_run_where_it_ended(tmp_path: Path) -> None:
    out, target = tmp_path / "out", tmp_path / "t"
    target.mkdir()
    first = _on(target, out, 8)
    _accept(target, first.report.findings[0].fingerprint, "2027-03-01")
    assert _on(target, out, 9).exit_code == 0
    (target / "forepass-risks.toml").unlink()
    removed = _on(target, out, 10)
    assert removed.exit_code == 1
    assert "## Acceptance ended (1)" in removed.layout.report_path("diff").read_text(encoding="utf-8")
    assert "Acceptance ended: 1 finding(s)" in removed.layout.report_path("summary").read_text(encoding="utf-8")
    # A later run has no record of the acceptance, so the finding is existing, as it was before it was accepted.
    assert _on(target, out, 11).exit_code == 0


# ---- A run as root (#510) ----

@pytest.mark.parametrize(("uid", "gid"), [(0, 0), (501, 0)])
def test_a_run_as_root_stops_before_it_starts_a_command_or_makes_a_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, uid: int, gid: int
) -> None:
    from forepass.core import container

    monkeypatch.setattr(container.os, "getuid", lambda: uid)
    monkeypatch.setattr(container.os, "getgid", lambda: gid)
    built: list[str] = []
    original = container.build_run_command

    def spy(**kwargs: object) -> list[str]:
        built.append(str(kwargs.get("image")))
        return original(**kwargs)

    # The run stops before it builds any container command, so the builder's own check is not what stops it.
    monkeypatch.setattr(container, "build_run_command", spy)
    target, out = tmp_path / "t", tmp_path / "out"
    target.mkdir()
    runner = RoutingRunner({"trufflehog": _HIGH_OUTPUT})
    with pytest.raises(ForePassError, match="Run ForePass as a user that is not root"):
        code.run_code_track(target=str(target), output_root=str(out), command_runner=runner, lock=full_lock(),
                            clock=lambda: dt.datetime(2026, 12, 29, 12, 0, tzinfo=dt.timezone.utc))
    assert not out.exists() and runner.calls == [] and built == []


# ---- The images that ran (#512) ----

def test_the_run_record_names_each_image_id_that_ran_apart_from_the_pins(tmp_path: Path) -> None:
    from tool_outputs import image_id

    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    outcome = _run_full(tmp_path, "")
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    images = {item["image"]: item for item in record["images"]}
    lock = full_lock()
    trufflehog = lock.get("trufflehog").source
    assert images[trufflehog]["id"] == image_id(trufflehog) and images[trufflehog]["started_by"] == ["trufflehog"]
    # The scope stage runs git in the gitleaks image before the runners, and gitleaks runs it too.
    gitleaks = lock.get("gitleaks").source
    assert images[gitleaks]["started_by"] == ["scope", "gitleaks"]
    bandit = lock.get("bandit").source
    assert images[bandit]["started_by"] == ["bandit"]
    # The pins stay apart, one for each tool of the lock.
    assert len(record["tools"]) == len(lock.tools)


# ---- The fail level (#516) ----

def _level_report(level: str) -> tuple:
    from forepass.core import sarif
    from forepass.normalizer import core as normalizer_core
    from forepass.runners import base

    finding = sarif.Finding(rule_id="x.rule", message="m", uri="a.py", start_line=1, level=level)
    result = base.RunnerResult(tool_id="x", status=base.RunnerStatus.RAN, sarif=sarif.build_log("x", [finding]),
                               message="")
    return normalizer_core.normalize([result]), [result]


@pytest.mark.parametrize(("level", "finding_level", "status"), [
    ("error", "high", 1), ("warning", "high", 0), ("note", "high", 0),
    ("error", "medium", 1), ("warning", "medium", 1), ("note", "medium", 0),
    ("error", "low", 1), ("warning", "low", 1), ("note", "low", 1),
])
def test_a_new_finding_at_the_fail_level_or_above_fails_the_run(level: str, finding_level: str, status: int) -> None:
    report, results = _level_report(level)
    assert code._exit_code(report, results, force_success=False, finding_level=finding_level) == status
    assert code._exit_code(report, results, force_success=True, finding_level=finding_level) == 0


@pytest.mark.parametrize("level", ["high", "medium", "low"])
def test_the_code_track_hands_its_fail_level_to_the_exit_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, level: str
) -> None:
    seen: dict = {}
    real = code._exit_code

    def spy(*args, **kwargs):
        seen.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(code, "_exit_code", spy)
    code.run_code_track(
        target=str(tmp_path), finding_level=level, command_runner=_FakeCommandRunner(""), lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    assert seen["finding_level"] == level


def test_the_run_record_and_the_summary_name_a_lower_fail_level(tmp_path: Path) -> None:
    outcome = code.run_code_track(
        target=str(tmp_path), finding_level="medium", command_runner=_FakeCommandRunner(""), lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["finding_level"] == "medium"
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "A new error or warning fails this run, since its option is --finding-level medium." in summary


def test_the_summary_lists_the_three_failing_levels_of_the_low_level(tmp_path: Path) -> None:
    outcome = code.run_code_track(
        target=str(tmp_path), finding_level="low", command_runner=_FakeCommandRunner(""), lock=_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc),
    )
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "A new error, warning, or note fails this run, since its option is --finding-level low." in summary


def test_a_self_built_image_that_lags_its_folder_stops_its_tool_and_leaves_the_run_incomplete(tmp_path: Path) -> None:
    # The local Bandit image was built from another version of containers/bandit/ (#520).
    class _Stale(RoutingRunner):
        def run(self, args, *, timeout=None):
            if list(args[1:3]) == ["image", "inspect"] and "{{json .Config.Labels}}" in args and "bandit" in args[-1]:
                self.calls.append(list(args))
                return process.CommandResult(0, '{"org.forepass.build-context": "' + "0" * 64 + '"}', "")
            return super().run(args, timeout=timeout)

    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    outcome = code.run_code_track(target=str(tmp_path), command_runner=_Stale({"trufflehog": ""}), lock=full_lock(),
                                  config=configuration.Configuration(raw={}),
                                  clock=lambda: dt.datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt.timezone.utc))
    bandit = next(item for item in outcome.results if item.tool_id == "bandit")
    assert bandit.status.name == "SKIPPED"
    assert "was built from another version of containers/bandit/" in bandit.message
    assert outcome.exit_code == code.EXIT_INCOMPLETE
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    images = {item["image"]: item for item in record["images"]}
    assert full_lock().get("bandit").source not in images
    # Every other self-built image that ran names the label of its build.
    ruff = full_lock().get("ruff").source
    assert images[ruff]["build_context"] == container.context_hash(container.build_folder("ruff"))
