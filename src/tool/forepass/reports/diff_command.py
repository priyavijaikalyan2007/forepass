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

from dataclasses import dataclass
from pathlib import Path

from forepass.core.errors import ForePassError
from forepass.normalizer.comparison import ComparedFinding, DiffState
from forepass.reports import diff_report, escape, run_comparison
from forepass.runners import sarif_input
from forepass.runners.base import UnreadableOutput

_FINDINGS_FILE = "findings.sarif"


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
    previous_view = _view(previous_file)
    current_view = _view(current_file)

    out_dir = _output_folder(out, current_file, previous_label, current_label)

    # The scan writes its diff.md with the same comparison, so the two agree (#505).
    compared_runs = run_comparison.compare_runs(previous_view, current_view)
    compared = compared_runs.compared
    out_dir.mkdir(parents=True, exist_ok=False)
    # A label is the name of a folder that the user named, so it is a code span (#524).
    header = [f"Previous run: {escape.code(previous_label)}", f"Current run: {escape.code(current_label)}"]
    (out_dir / "diff.md").write_text(diff_report.render_comparison(compared_runs, header=header), encoding="utf-8")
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


def _view(path: Path) -> run_comparison.RunView:
    """Reads a findings file, and the files beside it, as untrusted input, or raises a literate error (#525)."""
    try:
        return run_comparison.view_of_folder(path, sarif_input.read_log_file(path, f"'{path}'"))
    except UnreadableOutput as error:
        raise ForePassError(
            f"{error} So it is not a SARIF file that ForePass can read. Name a findings file of a ForePass run."
        ) from error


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
