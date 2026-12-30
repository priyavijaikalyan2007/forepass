# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4f8a3aae-342e-4a0f-b976-7952707e09a5
# Created: 2026

# COMPONENT: ForePassBaselineInputTests
# PURPOSE: Checks that a run and `forepass diff` read each earlier SARIF file and run record as untrusted input (#525).
# RELATES: [[ForePassSarifInput]] [[ForePassCodeTrack]] [[ForePassDiff]]
# FLOW: pytest -> a broken findings file, unchecked.sarif, or run.json -> run_code_track and run_diff -> an error
# SECURITY: Writes only under pytest's temporary folder.

"""Tests of the reads of a baseline, of the runs that `forepass diff` compares, and of their run records."""

import datetime as dt
import json
import os
from pathlib import Path

import pytest

from forepass.core import configuration, sarif
from forepass.core.errors import ForePassError
from forepass.reports import diff_command
from forepass.runners import sarif_input
from forepass.runners.base import UnreadableOutput
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock

# A log of the wrong shape, as a broken or hostile file holds it. Each one stopped a run with a Python error before.
_BROKEN = {
    "a run that is not a table": json.dumps({"runs": ["x"]}).encode(),
    "a tool that is not a table": json.dumps({"runs": [{"tool": "x", "results": []}]}).encode(),
    "results that are not a list": json.dumps({"runs": [{"tool": {"driver": {"name": "t"}}, "results": "x"}]}).encode(),
    "a result with no rule": json.dumps({"runs": [{"tool": {"driver": {"name": "t"}}, "results": [{}]}]}).encode(),
    "text that is not UTF-8": b'{"runs": [] \xff}',
    "a half file": b'{"runs": [{"tool"',
    # Python 3.15 reads this nesting, and 3.11 does not, so ForePass refuses it in each version (#525).
    "a property that nests too deeply": json.dumps({"runs": [{"tool": {"driver": {"name": "t"}}, "results": [
        {"ruleId": "r", "message": {"text": "m"}, "properties": {"deep": "@@"}}]}]}).replace(
        '"@@"', "[" * 300 + "]" * 300).encode(),
}
# A run record of valid JSON whose fields have the wrong types, as a broken or hostile run.json holds them.
_WRONG_RECORDS = {
    "wrong top-level types": {"suppressed": "x", "scope": "x", "suppression_entries": "x", "slice": "x"},
    "wrong inner types": {"suppressed": [1, {"entry": "x"}, {"fingerprint": {}}], "scope": {"excluded": "x"},
                          "suppression_entries": [1, {"rule": {}, "paths": "x", "source": []}],
                          "slice": {"paths": "x"}},
    # A number is not a list, and iterating it raises a Python error.
    "numbers for lists": {"suppressed": 5, "scope": {"excluded": 5}, "slice": {"paths": 5},
                          "suppression_entries": [{"rule": "r", "paths": 5}]},
    "wrong list items": {"scope": {"excluded": [{}, 1]}, "slice": {"paths": [{}, 1, None]},
                         "suppression_entries": [{"rule": "r", "paths": [{}, 1], "tool": [], "version": {}}]},
}


def _scan(target: Path, out: Path, second: int, baseline: str | None = None) -> code.CodeRunOutcome:
    target.mkdir(parents=True, exist_ok=True)
    return code.run_code_track(
        target=str(target), output_root=str(out), baseline=baseline, command_runner=RoutingRunner({}),
        lock=full_lock(), config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 30, 10, 0, second, tzinfo=dt.timezone.utc),
    )


@pytest.mark.parametrize("kind", sorted(_BROKEN))
def test_read_log_file_refuses_each_broken_log(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "findings.sarif"
    path.write_bytes(_BROKEN[kind])
    with pytest.raises(UnreadableOutput, match="The log"):
        sarif_input.read_log_file(path, "The log")


def test_read_json_refuses_a_link_a_folder_a_large_file_and_an_unreadable_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = tmp_path / "good.json"
    good.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(good)
    for path in (link, tmp_path):
        with pytest.raises(UnreadableOutput, match="is not a regular file"):
            sarif_input.read_json(path, "The file")
    locked = tmp_path / "locked.json"
    locked.write_text("{}", encoding="utf-8")
    locked.chmod(0)
    try:
        if not os.access(locked, os.R_OK):
            with pytest.raises(UnreadableOutput, match="could not be read"):
                sarif_input.read_json(locked, "The file")
    finally:
        locked.chmod(0o600)
    monkeypatch.setattr(sarif_input, "MAX_LOG_BYTES", 1)
    with pytest.raises(UnreadableOutput, match="is larger than"):
        sarif_input.read_json(good, "The file")


def test_read_json_names_json_that_nests_too_deeply(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Python 3.11's reader stops at its recursion limit. A later reader does not, so the test raises it as 3.11 does.
    def deep(text: str) -> object:
        raise RecursionError

    path = tmp_path / "deep.json"
    path.write_text("[[]]", encoding="utf-8")
    monkeypatch.setattr(sarif_input.json, "loads", deep)
    with pytest.raises(UnreadableOutput, match="nests too deeply"):
        sarif_input.read_json(path, "The file")


def test_read_json_refuses_deep_nesting_in_each_version_of_python(tmp_path: Path) -> None:
    path = tmp_path / "deep.json"
    path.write_text("[" * 201 + "]" * 201, encoding="utf-8")
    with pytest.raises(UnreadableOutput, match="nests too deeply"):
        sarif_input.read_json(path, "The file")
    path.write_text("[" * 200 + "]" * 200, encoding="utf-8")
    assert sarif_input.read_json(path, "The file") is not None
    # The log of a tool gets the same limit.
    with pytest.raises(UnreadableOutput, match="nests too deeply"):
        sarif_input.read_runs(_BROKEN["a property that nests too deeply"].decode(), "The log")


def test_read_log_file_keeps_a_findings_file_that_forepass_wrote(tmp_path: Path) -> None:
    outcome = _scan(tmp_path / "t", tmp_path / "out", 1)
    log = sarif_input.read_log_file(outcome.layout.run_dir / "findings.sarif", "The log")
    assert isinstance(log["runs"], list)


@pytest.mark.parametrize("kind", sorted(_BROKEN))
def test_a_broken_automatic_baseline_stops_the_run_and_names_it(tmp_path: Path, kind: str) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    first = _scan(target, out, 1)
    findings = first.layout.run_dir / "findings.sarif"
    findings.write_bytes(_BROKEN[kind])
    with pytest.raises(ForePassError, match=f"The baseline '{findings}'.* move that run folder out"):
        _scan(target, out, 2)


@pytest.mark.parametrize("kind", ["link", *sorted(_BROKEN)])
def test_a_broken_unchecked_file_beside_a_baseline_stops_the_run(tmp_path: Path, kind: str) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    first = _scan(target, out, 1)
    carried = first.layout.run_dir / "unchecked.sarif"
    carried.unlink(missing_ok=True)
    if kind == "link":
        # ForePass writes no link, so a link stops the run as a broken file does.
        carried.symlink_to(first.layout.run_dir / "findings.sarif")
    else:
        carried.write_bytes(_BROKEN[kind])
    with pytest.raises(ForePassError, match="unchecked.sarif"):
        _scan(target, out, 2)


def test_a_broken_explicit_baseline_stops_the_run(tmp_path: Path) -> None:
    path = tmp_path / "other.sarif"
    path.write_bytes(_BROKEN["a run that is not a table"])
    out = tmp_path / "out"
    with pytest.raises(ForePassError, match=f"The baseline '{path}' has no list of runs"):
        _scan(tmp_path / "t", out, 1, baseline=str(path))
    # The run stopped before it made its folder (#506).
    assert not out.exists() or not any(out.rglob("run-*"))


def test_a_run_record_that_is_not_json_makes_no_baseline_and_no_error(tmp_path: Path) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    first = _scan(target, out, 1)
    (first.layout.run_dir / "run.json").write_bytes(b"[" * 100_000)  # Not JSON, in each version of Python.
    second = _scan(target, out, 2)
    # A run whose record ForePass cannot read is not a finished run, so the next run has no baseline.
    assert json.loads(second.layout.report_path("run").read_text(encoding="utf-8"))["baseline"] is None


@pytest.mark.parametrize("kind", sorted(_WRONG_RECORDS))
def test_a_baseline_record_with_wrong_types_never_stops_a_scan(tmp_path: Path, kind: str) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    first = _scan(target, out, 1)
    path = first.layout.run_dir / "run.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    # The slice must match for the run to be the baseline, so a scan reads the other fields only.
    record.update({key: value for key, value in _WRONG_RECORDS[kind].items() if key != "slice"})
    path.write_text(json.dumps(record), encoding="utf-8")
    second = _scan(target, out, 2)
    assert json.loads(second.layout.report_path("run").read_text(encoding="utf-8"))["baseline"] is not None


def _diff_runs(tmp_path: Path) -> tuple[Path, Path]:
    runs = []
    for name in ("run-1", "run-2"):
        run = tmp_path / name
        run.mkdir()
        finding = sarif.Finding(rule_id="secret.aws", message="m", uri="a.py", start_line=1, fingerprint_key="k")
        (run / "findings.sarif").write_text(json.dumps(sarif.build_log("trufflehog", [finding])), encoding="utf-8")
        runs.append(run)
    return runs[0], runs[1]


@pytest.mark.parametrize("kind", sorted(_BROKEN))
def test_diff_refuses_a_broken_findings_file_or_unchecked_file(tmp_path: Path, kind: str) -> None:
    previous, current = _diff_runs(tmp_path)
    (previous / "unchecked.sarif").write_bytes(_BROKEN[kind])
    with pytest.raises(ForePassError, match="unchecked.sarif.* not a SARIF file that ForePass can read"):
        diff_command.run_diff(previous=str(previous), current=str(current))
    (current / "findings.sarif").write_bytes(_BROKEN[kind])
    with pytest.raises(ForePassError, match="not a SARIF file that ForePass can read"):
        diff_command.run_diff(previous=str(current), current=str(current))


@pytest.mark.parametrize("kind", sorted(_WRONG_RECORDS))
def test_diff_reads_a_run_record_with_wrong_types(tmp_path: Path, kind: str) -> None:
    previous, current = _diff_runs(tmp_path)
    record = _WRONG_RECORDS[kind]
    # The current run's entries are new, so diff.md describes each one.
    earlier = {key: value for key, value in record.items() if key != "suppression_entries"}
    (previous / "run.json").write_text(json.dumps(earlier), encoding="utf-8")
    (current / "run.json").write_text(json.dumps(record), encoding="utf-8")
    outcome = diff_command.run_diff(previous=str(previous), current=str(current))
    text = (outcome.out_dir / "diff.md").read_text(encoding="utf-8")
    if isinstance(record.get("suppression_entries"), list):
        assert "suppression entries" in text.lower()


def test_diff_writes_the_name_of_each_run_folder_only_as_text(tmp_path: Path) -> None:
    from test_escape import _check_markdown

    previous, current = _diff_runs(tmp_path)
    names = [previous.rename(tmp_path / "p|<b>[l](u)_em_"), current.rename(tmp_path / "c`|<i>![i](u)")]
    outcome = diff_command.run_diff(previous=str(names[0]), current=str(names[1]), out=str(tmp_path / "d"))
    _check_markdown("diff.md", (outcome.out_dir / "diff.md").read_text(encoding="utf-8"))


def test_diff_names_a_run_record_that_is_not_json_as_a_limit(tmp_path: Path) -> None:
    previous, current = _diff_runs(tmp_path)
    (current / "run.json").write_bytes(b"[" * 100_000)  # Not JSON, in each version of Python.
    outcome = diff_command.run_diff(previous=str(previous), current=str(current))
    assert "did not record" in (outcome.out_dir / "diff.md").read_text(encoding="utf-8")
