# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 72192050-ce7f-4faa-b251-12d49f946925
# Created: 2026

# COMPONENT: ForePassDiffCommandTests
# PURPOSE: Verifies forepass diff: its inputs, its output folder, and the states it writes.
# RELATES: [[ForePassDiffCommand]] [[ForePassDiffReport]]
# FLOW: pytest -> diff_command.run_diff or cli.main(["diff", ...]) -> diff.md and diff.sarif

"""Tests for the forepass diff command."""

import json
import re
from pathlib import Path

import pytest

from forepass import cli
from forepass.core import sarif
from forepass.core.errors import ForePassError
from forepass.reports import diff_command

_SECRET = "AKIAIOSFODNN7EXAMPLE"


def _finding(key: str, *, line: int = 1, rule: str = "secret.aws") -> sarif.Finding:
    return sarif.Finding(
        rule_id=rule, message=f"Key {_SECRET}.", uri="a.py", start_line=line, level="error", fingerprint_key=key
    )


def _run_dir(root: Path, name: str, *findings: sarif.Finding) -> Path:
    run = root / name
    run.mkdir(parents=True)
    log = sarif.build_log("trufflehog", list(findings))
    (run / "findings.sarif").write_text(json.dumps(log), encoding="utf-8")
    return run


def _two_runs(tmp_path: Path) -> tuple[Path, Path]:
    history = tmp_path / "history"
    previous = _run_dir(
        history, "run-1", _finding("KEEP"), _finding("MOVE", line=2), _finding("GONE", rule="secret.gcp")
    )
    current = _run_dir(history, "run-2", _finding("KEEP"), _finding("MOVE", line=5), _finding("NEW", rule="secret.new"))
    return previous, current


def test_diff_writes_both_files_in_a_new_folder_beside_the_current_run(tmp_path: Path) -> None:
    previous, current = _two_runs(tmp_path)
    outcome = diff_command.run_diff(previous=str(previous), current=str(current))
    assert outcome.out_dir == current.parent / "diff-run-1-to-run-2"
    assert (outcome.out_dir / "diff.md").is_file()
    assert (outcome.out_dir / "diff.sarif").is_file()


def test_diff_sarif_carries_each_baseline_state(tmp_path: Path) -> None:
    previous, current = _two_runs(tmp_path)
    outcome = diff_command.run_diff(previous=str(previous), current=str(current))
    log = json.loads((outcome.out_dir / "diff.sarif").read_text(encoding="utf-8"))
    states = {
        r["ruleId"] + ":" + r["partialFingerprints"]["forepass/v1"][:4]: r["baselineState"]
        for r in log["runs"][0]["results"]
    }
    assert sorted(states.values()) == ["absent", "new", "unchanged", "updated"]


def test_diff_markdown_names_each_finding_and_no_message(tmp_path: Path) -> None:
    previous, current = _two_runs(tmp_path)
    outcome = diff_command.run_diff(previous=str(previous), current=str(current))
    text = (outcome.out_dir / "diff.md").read_text(encoding="utf-8")
    assert "Previous run: `run-1`" in text and "Current run: `run-2`" in text
    assert "## New findings (1)" in text and "secret.new" in text
    assert "## Updated findings (1)" in text and "a.py:5" in text
    assert "## Fixed findings (1)" in text and "secret.gcp" in text
    assert "## Unchanged findings (1)" in text
    assert _SECRET not in text


def test_diff_accepts_findings_files(tmp_path: Path) -> None:
    previous, current = _two_runs(tmp_path)
    outcome = diff_command.run_diff(
        previous=str(previous / "findings.sarif"), current=str(current / "findings.sarif")
    )
    assert outcome.out_dir == current.parent / "diff-run-1-to-run-2"


def test_diff_writes_to_the_out_folder(tmp_path: Path) -> None:
    previous, current = _two_runs(tmp_path)
    out = tmp_path / "elsewhere" / "cmp"
    outcome = diff_command.run_diff(previous=str(previous), current=str(current), out=str(out))
    assert outcome.out_dir == out.resolve()
    assert (out / "diff.md").is_file()


def test_diff_refuses_a_folder_that_exists(tmp_path: Path) -> None:
    previous, current = _two_runs(tmp_path)
    diff_command.run_diff(previous=str(previous), current=str(current))
    with pytest.raises(ForePassError, match="already exists"):
        diff_command.run_diff(previous=str(previous), current=str(current))


def test_diff_refuses_to_write_inside_a_run_folder(tmp_path: Path) -> None:
    previous, current = _two_runs(tmp_path)
    with pytest.raises(ForePassError, match="run folder"):
        diff_command.run_diff(previous=str(previous), current=str(current), out=str(current / "cmp"))
    assert not (current / "cmp").exists()


def test_diff_names_a_missing_input(tmp_path: Path) -> None:
    _, current = _two_runs(tmp_path)
    with pytest.raises(ForePassError, match=re.escape("findings.sarif")):
        diff_command.run_diff(previous=str(tmp_path / "nothing"), current=str(current))


def test_diff_names_an_input_that_is_not_sarif(tmp_path: Path) -> None:
    _, current = _two_runs(tmp_path)
    broken = tmp_path / "broken.sarif"
    broken.write_text("not json", encoding="utf-8")
    with pytest.raises(ForePassError, match="not a SARIF"):
        diff_command.run_diff(previous=str(broken), current=str(current))


def test_cli_diff_prints_the_folder_and_returns_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    previous, current = _two_runs(tmp_path)
    exit_code = cli.main(["diff", str(previous), str(current)])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "diff-run-1-to-run-2" in out
    assert "new 1, updated 1, fixed 1, unchanged 1" in out


def test_cli_diff_returns_one_on_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, current = _two_runs(tmp_path)
    exit_code = cli.main(["diff", str(tmp_path / "nothing"), str(current)])
    assert exit_code == 1
    assert "findings.sarif" in capsys.readouterr().err


def test_diff_lists_a_newly_accepted_finding(tmp_path: Path) -> None:
    history = tmp_path / "history"
    previous = _run_dir(history, "run-1", _finding("KEEP"))
    current = _run_dir(history, "run-2", _finding("KEEP"))
    log = json.loads((current / "findings.sarif").read_text(encoding="utf-8"))
    log["runs"][0]["results"][0]["suppressions"] = [{"kind": "external", "status": "accepted", "justification": "R."}]
    (current / "findings.sarif").write_text(json.dumps(log), encoding="utf-8")
    outcome = diff_command.run_diff(previous=str(previous), current=str(current))
    text = (outcome.out_dir / "diff.md").read_text(encoding="utf-8")
    assert "## Newly accepted risks (1)" in text
    assert "| newly accepted | 1 |" in text



def test_diff_leaves_out_what_the_current_run_did_not_check_and_reads_what_the_previous_run_carried(
    tmp_path: Path,
) -> None:
    history = tmp_path / "history"
    first = _run_dir(history, "run-1", _finding("KEEP"), _finding("STALL"))
    second = _run_dir(history, "run-2", _finding("KEEP"))
    carried = sarif.build_log("trufflehog", [_finding("STALL")])
    (second / "unchecked.sarif").write_text(json.dumps(carried), encoding="utf-8")
    third = _run_dir(history, "run-3", _finding("KEEP"), _finding("STALL"))
    # Run 2 did not look for STALL, so it is not fixed there.
    outcome = diff_command.run_diff(previous=str(first), current=str(second))
    assert {item.state.value for item in outcome.compared} == {"unchanged"}
    assert "Not checked: 1 earlier finding(s)" in (outcome.out_dir / "diff.md").read_text(encoding="utf-8")
    # Run 3 finds STALL again. Run 2 carried it forward, so it is not new.
    outcome = diff_command.run_diff(previous=str(second), current=str(third))
    assert sorted(item.state.value for item in outcome.compared) == ["unchanged", "unchanged"]
