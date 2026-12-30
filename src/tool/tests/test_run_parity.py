# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 05bb6618-10bd-4fda-a826-09130f016caa
# Created: 2026

# COMPONENT: ForePassRunParityTests
# PURPOSE: Checks that the scan's diff.md and `forepass diff` of the same two runs agree (#505), after a change of
#   scope, a suppression, a skipped runner, a slice, a twin pair, and a shared acceptance. Rows 0001.3, 0002.4, and
#   0002.6 of review/README.md.
# RELATES: [[ForePassRunComparison]] [[ForePassDiffCommand]] [[ForePassCodeTrack]]

import datetime as dt
import json
import re
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, sarif
from forepass.core.risk_register import RiskEntry, RiskRegister
from forepass.normalizer import core as normalizer
from forepass.reports import diff_command, run_comparison, run_record, run_writer
from forepass.runners import base
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock

_HIGH = (
    '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/a.py","line":1}}},'
    '"DetectorName":"AWS","Verified":true,"Raw":"AKIA","Redacted":"AKIA****"}'
)


def _scan(target: Path, out: Path, second: int, *, raw: dict | None = None, **outputs: str) -> code.CodeRunOutcome:
    return code.run_code_track(
        target=str(target), output_root=str(out), command_runner=RoutingRunner({"trufflehog": _HIGH, **outputs}),
        lock=full_lock(), config=configuration.Configuration(raw=raw or {}),
        clock=lambda: dt.datetime(2026, 12, 29, 12, 0, second, tzinfo=dt.timezone.utc),
    )


def _body(text: str) -> str:
    """Drops the two lines that name the runs, which only `forepass diff` writes, and the blank line after them."""
    kept = "\n".join(line for line in text.splitlines() if not line.startswith(("Previous run:", "Current run:")))
    return re.sub(r"\n{3,}", "\n\n", kept)


def _both(first_dir: Path, second_dir: Path, tmp_path: Path) -> tuple[str, str]:
    scan = (second_dir / "diff.md").read_text(encoding="utf-8")
    alone = diff_command.run_diff(previous=str(first_dir), current=str(second_dir), out=str(tmp_path / "diff"))
    return _body(scan), _body((alone.out_dir / "diff.md").read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("raw", "outputs", "expect"),
    [
        ({"exclude_paths": ["a.py"]}, {}, "Out of the scope: 1 earlier finding(s)"),
        ({"suppressions": [{"rule": "secret.aws"}]}, {}, "Suppressed: 1 earlier finding(s)"),
        ({}, {"trufflehog": "{"}, "Not checked: 1 earlier finding(s)"),
    ],
    ids=["exclude", "suppression", "skipped-runner"],
)
def test_the_scan_and_forepass_diff_agree(tmp_path: Path, raw: dict, outputs: dict, expect: str) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n", encoding="utf-8")
    first = _scan(target, out, 1)
    second = _scan(target, out, 2, raw=raw, **outputs)
    scan, alone = _both(first.layout.run_dir, second.layout.run_dir, tmp_path)
    assert scan == alone
    # Neither calls the finding fixed.
    assert "| fixed | 0 |" in scan and expect in scan


def test_a_comment_suppression_is_not_a_fix_in_either_comparison(tmp_path: Path) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    target.mkdir()
    first = _scan(target, out, 1)
    (target / "a.py").write_text("x = 1  # forepass:ignore secret.aws -- a public test key\n", encoding="utf-8")
    second = _scan(target, out, 2, raw={"inline_suppressions": "forepass"})
    scan, alone = _both(first.layout.run_dir, second.layout.run_dir, tmp_path)
    assert scan == alone and "| fixed | 0 |" in scan and "Suppressed: 1 earlier finding(s)" in scan


def test_a_slice_agrees_in_both_comparisons(tmp_path: Path) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    (target / "lib").mkdir(parents=True)
    first = _scan(target, out, 1)
    second = code.run_code_track(
        target=str(target), output_root=str(out), paths=["lib"], baseline=str(first.layout.run_dir),
        command_runner=RoutingRunner({"trufflehog": ""}), lock=full_lock(),
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 29, 12, 0, 2, tzinfo=dt.timezone.utc),
    )
    scan, alone = _both(first.layout.run_dir, second.layout.run_dir, tmp_path)
    assert scan == alone and "| fixed | 0 |" in scan and "Outside a slice: 1 finding(s)" in scan


# ---- New suppression entries (row 0002.4) ----

def test_each_new_suppression_entry_shows_once_with_its_source_even_when_it_matches_nothing(tmp_path: Path) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    target.mkdir()
    (target / "forepass.toml").write_text("", encoding="utf-8")
    (target / "apps").mkdir()
    team = tmp_path / "team.toml"
    team.write_text("", encoding="utf-8")
    first = code.run_code_track(
        target=str(target), output_root=str(out), command_runner=RoutingRunner({"trufflehog": _HIGH}),
        lock=full_lock(), global_config=str(team),
        clock=lambda: dt.datetime(2026, 12, 29, 12, 0, 1, tzinfo=dt.timezone.utc),
    )
    (target / "forepass.toml").write_text('[[suppressions]]\nrule = "unrelated.rule"\n', encoding="utf-8")
    (target / "apps" / "forepass.toml").write_text('[[suppressions]]\nrule = "secret.aws"\n', encoding="utf-8")
    team.write_text('[[suppressions]]\nrule = "team.rule"\ntool = "ruff"\n', encoding="utf-8")

    def again(second: int) -> code.CodeRunOutcome:
        return code.run_code_track(
            target=str(target), output_root=str(out), command_runner=RoutingRunner({"trufflehog": _HIGH}),
            lock=full_lock(), global_config=str(team),
            clock=lambda: dt.datetime(2026, 12, 29, 12, 0, second, tzinfo=dt.timezone.utc),
        )

    second = again(2)
    scan, alone = _both(first.layout.run_dir, second.layout.run_dir, tmp_path)
    assert scan == alone
    assert "## New suppression entries (3)" in scan
    # Each value of an entry is a code span, since a setting can hold any text (#524).
    team_line = f"- `{team.resolve().as_posix()}`: rule `team.rule`, tool `ruff`, every path. It removed 0 finding(s)."
    assert team_line in scan
    assert "- `forepass.toml`: rule `unrelated.rule`, every path. It removed 0 finding(s)." in scan
    assert "- `apps/forepass.toml`: rule `secret.aws`, paths `apps`. It removed 0 finding(s)." in scan
    summary = second.layout.report_path("summary").read_text(encoding="utf-8")
    assert "### New suppression entries" in summary and "unrelated.rule" in summary
    # The diff is not "no change" when only an entry is new.
    assert "No change from the baseline." not in scan
    third = again(3)
    assert "suppression entries" not in third.layout.report_path("diff").read_text(encoding="utf-8")
    record = json.loads(third.layout.report_path("run").read_text(encoding="utf-8"))
    assert [entry["source"] for entry in record["suppression_entries"]] == [
        team.resolve().as_posix(), "forepass.toml", "apps/forepass.toml",
    ]


def test_a_new_entry_that_matches_a_finding_counts_it(tmp_path: Path) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    target.mkdir()
    first = _scan(target, out, 1)
    second = _scan(target, out, 2, raw={"suppressions": [{"rule": "secret.aws"}]})
    scan = (second.layout.run_dir / "diff.md").read_text(encoding="utf-8")
    assert "- settings: rule `secret.aws`, every path. It removed 1 finding(s)." in scan
    assert first.exit_code == 1 and second.exit_code == 0


def test_a_baseline_with_no_record_of_its_entries_says_what_it_cannot_tell(tmp_path: Path) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    target.mkdir()
    first = _scan(target, out, 1)
    record_path = first.layout.report_path("run")
    record = json.loads(record_path.read_text(encoding="utf-8"))
    for key in ("suppressed", "suppression_entries"):
        del record[key]
    del record["scope"]["excluded"]
    record_path.write_text(json.dumps(record), encoding="utf-8")
    second = _scan(target, out, 2, raw={"suppressions": [{"rule": "unrelated.rule"}]})
    scan, alone = _both(first.layout.run_dir, second.layout.run_dir, tmp_path)
    assert scan == alone and "cannot tell which entries are new" in scan
    # The other order: a current run with no record says that a suppressed finding shows as fixed.
    reverse = diff_command.run_diff(previous=str(second.layout.run_dir), current=str(first.layout.run_dir),
                                    out=str(tmp_path / "reverse"))
    assert "shows as fixed" in (reverse.out_dir / "diff.md").read_text(encoding="utf-8")


# ---- Units (row 0002.6) ----

def _twin(tool: str, rule: str, key: str) -> base.RunnerResult:
    finding = sarif.Finding(rule_id=rule, message="Port 80 is published twice.", uri="compose.yaml", start_line=4,
                            level="warning", fingerprint_key=key)
    return base.RunnerResult(tool_id=tool, status=base.RunnerStatus.RAN, sarif=sarif.build_log(tool, [finding]))


_TWINS = [_twin("compose", "compose.duplicate-published-port", "p80"),
          _twin("dclint", "dclint.no-duplicate-exported-ports", "p80")]
_CLEAN = [base.RunnerResult(tool_id=tool, status=base.RunnerStatus.RAN, sarif=sarif.build_log(tool, []))
          for tool in ("compose", "dclint")]


def _write(tmp_path: Path, name: str, results: list, *, previous: Path | None = None,
           risks: RiskRegister | None = None) -> Path:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id=name)
    view = None
    baseline: dict = {}
    if previous is not None:
        log = json.loads((previous / "findings.sarif").read_text(encoding="utf-8"))
        view = run_comparison.view_of_folder(previous / "findings.sarif", log)
        baseline = {fp: entry for entry in view.entries
                    if (fp := entry[1]["partialFingerprints"]["forepass/v1"])}
    report = normalizer.normalize(results, baseline=baseline, risks=risks, run_date=dt.date(2026, 12, 29))
    inputs = run_record.RunInputs(started_at=dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc),
                                  target_path=tmp_path, lock=full_lock())
    run_writer.write_run(layout, report, results, inputs=inputs, previous=view)
    return layout.run_dir


def test_a_twin_pair_counts_one_issue_on_discovery_and_on_repair(tmp_path: Path) -> None:
    first = _write(tmp_path, "run-20261229T120001Z", _TWINS)
    assert "- new: 1" in (first / "summary.md").read_text(encoding="utf-8")
    second = _write(tmp_path, "run-20261229T120002Z", _CLEAN, previous=first)
    assert "- fixed: 1" in (second / "summary.md").read_text(encoding="utf-8")
    assert "<li><strong>1</strong>fixed</li>" in (second / "report.html").read_text(encoding="utf-8")
    scan, alone = _both(first, second, tmp_path)
    # Both tool results stay in the machine-readable diff, and the two comparisons agree.
    assert scan == alone and "## Fixed findings (2)" in scan


def test_a_shared_acceptance_is_one_new_register_entry_in_both_comparisons(tmp_path: Path) -> None:
    first = _write(tmp_path, "run-20261229T120001Z", _TWINS)
    findings = json.loads((first / "findings.sarif").read_text(encoding="utf-8"))
    compose = next(result for run in findings["runs"] for result in run["results"]
                   if result["ruleId"].startswith("compose."))
    entry = RiskEntry(fingerprint=compose["partialFingerprints"]["forepass/v1"], reason="Two services share it.",
                      review_date=dt.date(2027, 3, 1))
    second = _write(tmp_path, "run-20261229T120002Z", _TWINS, previous=first, risks=RiskRegister(entries=(entry,)))
    assert "New entries since the baseline: 1." in (second / "summary.md").read_text(encoding="utf-8")
    scan, alone = _both(first, second, tmp_path)
    assert scan == alone and "| newly accepted | 1 |" in scan
