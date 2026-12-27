# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: abeec3d1-3886-4df8-b656-c4bb9f03ca77
# Created: 2026

# COMPONENT: ForePassDiffCommand
# PURPOSE: Compares two finished runs with no new scan, and writes diff.md and diff.sarif.
# RELATES: [[ForePassComparison]] [[ForePassDiffReport]] [[ForePassCli]]
# FLOW: forepass diff PREVIOUS CURRENT -> read both SARIF files -> compare -> new folder
# SECURITY: Writes only to a new folder, never inside a run folder, so the run history
#           stays append-only. Loads no tool and runs no scan.

"""The forepass diff command.

`forepass diff <PREVIOUS> <CURRENT>` reads the findings of two finished runs and
compares them by fingerprint. It runs no scan and loads no tool. Each argument
is a run folder or a `findings.sarif` file.

The command writes `diff.md` and `diff.sarif` to a new folder. The default
folder is `diff-<PREVIOUS>-to-<CURRENT>` beside the current run. The command
refuses a folder that exists, and a folder inside a run folder, so it never
changes an earlier output.
"""

import json
from dataclasses import dataclass
from pathlib import Path

from forepass.core.errors import ForePassError
from forepass.normalizer import comparison
from forepass.normalizer.comparison import ComparedFinding, DiffState
from forepass.reports import diff_report
from forepass.runners import scan_scope

_FINDINGS_FILE = "findings.sarif"
_UNCHECKED_FILE = "unchecked.sarif"
_RECORD_FILE = "run.json"


@dataclass(frozen=True)
class DiffOutcome:
    """The result of a diff.

    Attributes:
        out_dir: The folder that holds diff.md and diff.sarif.
        compared: The compared findings.
    """

    out_dir: Path
    compared: list[ComparedFinding]

    def counts(self) -> dict[str, int]:
        """Returns the number of findings in each state, by the diff.md word."""
        words = {
            DiffState.NEW: "new",
            DiffState.UPDATED: "updated",
            DiffState.ABSENT: "fixed",
            DiffState.UNCHANGED: "unchanged",
        }
        counts = {word: 0 for word in words.values()}
        for item in self.compared:
            counts[words[item.state]] += 1
        return counts


def run_diff(*, previous: str, current: str, out: str | None = None) -> DiffOutcome:
    """Compares two finished runs and writes the diff to a new folder.

    Args:
        previous: The earlier run folder or findings file.
        current: The current run folder or findings file.
        out: The folder to write, or None for the default beside the current run.

    Returns:
        The outcome, with the folder written and the compared findings.

    Raises:
        ForePassError: If an input is missing or is not SARIF, or if the output
            folder exists or lies inside a run folder.
    """
    previous_file, previous_label = _findings_file(previous)
    current_file, current_label = _findings_file(current)
    previous_log = _read_sarif(previous_file)
    current_log = _read_sarif(current_file)

    out_dir = _output_folder(out, current_file, previous_label, current_label)

    # Each run carries forward the earlier findings that it did not look for. The previous run's join its findings,
    # and the current run's are neither present nor fixed, so the diff omits them and counts them.
    previous_entries = comparison.entries_from_sarif(previous_log) + _carried(previous_file)
    unchecked = {comparison.fingerprint_of(result) for _tool, result in _carried(current_file)} - {None}
    kept = [entry for entry in previous_entries if comparison.fingerprint_of(entry[1]) not in unchecked]
    current_entries = comparison.entries_from_sarif(current_log)
    # A code run on a slice looked only at its slice. So the diff compares only the paths that both runs covered,
    # and a finding outside one run's slice is neither fixed nor new (#469).
    previous_slice, current_slice = _slice_of(previous_file), _slice_of(current_file)
    in_both = [entry for entry in kept if not current_slice.excludes(scan_scope.uri_of(entry[1]))]
    current_kept = [entry for entry in current_entries if not previous_slice.excludes(scan_scope.uri_of(entry[1]))]
    outside = len(kept) - len(in_both) + len(current_entries) - len(current_kept)
    compared = comparison.compare(in_both, current_kept)
    out_dir.mkdir(parents=True, exist_ok=False)
    header = [f"Previous run: {previous_label}", f"Current run: {current_label}"]
    if unchecked:
        header.append(
            f"Not checked: {len(unchecked)} earlier finding(s), since their runner, or the part of it that found them,"
            " did not run in the current run. The diff omits them."
        )
    if outside:
        header.append(
            f"Outside a slice: {outside} finding(s) lie in a path that only one of the runs covered. The diff omits"
            " them."
        )
    (out_dir / "diff.md").write_text(diff_report.render_markdown(compared, header=header), encoding="utf-8")
    (out_dir / "diff.sarif").write_text(diff_report.render_sarif(compared), encoding="utf-8")
    return DiffOutcome(out_dir=out_dir, compared=compared)


def _findings_file(argument: str) -> tuple[Path, str]:
    """Returns the findings file for a run folder or a file, and the run label."""
    path = Path(argument).resolve()
    findings = path / _FINDINGS_FILE if path.is_dir() else path
    if not findings.is_file():
        raise ForePassError(
            f"'{argument}' has no {_FINDINGS_FILE}. Name a ForePass run folder or a {_FINDINGS_FILE} file."
        )
    return findings, findings.parent.name


def _slice_of(findings: Path) -> scan_scope.ScanScope:
    """Returns the slice of a code run, from `run.json` beside its findings file, or the whole target."""
    record = findings.with_name(_RECORD_FILE)
    if findings.name != _FINDINGS_FILE or not record.is_file() or record.is_symlink():
        return scan_scope.ScanScope()
    try:
        data = json.loads(record.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return scan_scope.ScanScope()
    found = data.get("slice") if isinstance(data, dict) else None
    paths = found.get("paths") if isinstance(found, dict) else None
    if not isinstance(paths, list):
        return scan_scope.ScanScope()
    return scan_scope.ScanScope(slice_paths=tuple(str(item).strip("/") for item in paths if str(item).strip("/")))


def _carried(findings: Path) -> list[comparison.Entry]:
    """Returns the earlier findings that a run carried forward, from `unchecked.sarif` beside its findings file."""
    carried = findings.with_name(_UNCHECKED_FILE)
    if findings.name != _FINDINGS_FILE or not carried.is_file() or carried.is_symlink():
        return []
    return comparison.entries_from_sarif(_read_sarif(carried))


def _read_sarif(path: Path) -> dict:
    """Reads and parses a SARIF file, or raises a literate error."""
    try:
        log = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ForePassError(f"'{path}' is not a SARIF file that ForePass can read: {error}.") from error
    if not isinstance(log, dict) or not isinstance(log.get("runs"), list):
        raise ForePassError(f"'{path}' is not a SARIF file. It has no list of runs.")
    return log


def _output_folder(out: str | None, current_file: Path, previous_label: str, current_label: str) -> Path:
    """Chooses the output folder and confirms that it is new and outside each run folder."""
    if out is not None:
        folder = Path(out).resolve()
    else:
        folder = current_file.parent.parent / f"diff-{previous_label}-to-{current_label}"

    if folder.exists():
        raise ForePassError(
            f"The folder '{folder}' already exists. ForePass does not change earlier output. "
            "Name another folder with --out."
        )
    for ancestor in folder.parents:
        if (ancestor / _FINDINGS_FILE).is_file():
            raise ForePassError(
                f"The folder '{folder}' is inside the run folder '{ancestor}'. "
                "ForePass does not change a finished run. Name a folder outside it with --out."
            )
    return folder
