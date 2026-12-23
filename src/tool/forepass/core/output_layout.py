# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d967c390-dbc4-492f-8004-c2c6379eb255
# Created: 2026

# COMPONENT: ForePassOutputLayout
# PURPOSE: Names the run directory and report files, and guards every write path.
# RELATES: [[ForePassPackage]]
# FLOW: Track -> output_layout.for_run -> report_path and ensure_inside -> writers
# SECURITY: ensure_inside refuses any path that escapes the output folder.

"""The output layout for one ForePass run.

ForePass writes only inside one output folder. This module computes the run
directory, the map directory, and the report file paths under it. It also
provides the containment guard that every writer calls before it opens a file,
so a relative-path escape or an absolute path outside the folder is refused.
"""

import datetime as dt
from dataclasses import dataclass
from pathlib import Path

from forepass.core.errors import ForePassError, OutputPathError

# The output folder sits inside the target by default, under .forepass/history.
DEFAULT_OUTPUT_SUBPATH = Path(".forepass") / "history"

# The report files written to each run directory. The names match the brief.
_REPORT_FILES: dict[str, str] = {
    "findings": "findings.sarif",
    # The earlier findings that this run did not look for. The next run's baseline reads them with the findings.
    "unchecked": "unchecked.sarif",
    "summary": "summary.md",
    "agent_brief": "agent-brief.md",
    "leads": "leads.md",
    "not_tested": "not-tested.md",
    "diff": "diff.md",
    "report": "report.html",
    "run": "run.json",
}

_RUN_ID_FORMAT = "run-%Y%m%dT%H%M%SZ"


@dataclass(frozen=True)
class OutputLayout:
    """The directories and files of one run, with a write-containment guard."""

    output_root: Path
    run_id: str

    @property
    def run_dir(self) -> Path:
        """Returns the directory that holds this run's output."""
        return self.output_root / self.run_id

    @property
    def map_dir(self) -> Path:
        """Returns the directory that holds the map pre-pass output."""
        return self.run_dir / "map"

    def report_path(self, name: str) -> Path:
        """Returns the path of one report file by its logical name.

        Args:
            name: A key from the known report files, such as "findings".

        Returns:
            The path of the report file inside the run directory.

        Raises:
            ForePassError: If the name is not a known report file.
        """
        file_name = _REPORT_FILES.get(name)
        if file_name is None:
            known = ", ".join(sorted(_REPORT_FILES))
            raise ForePassError(
                f"Unknown report file '{name}'. The known report files are: {known}."
            )
        return self.run_dir / file_name

    def ensure_inside(self, candidate: Path) -> Path:
        """Resolves a write path and confirms it stays inside the output folder.

        A relative path is taken from the run directory. The resolved path must
        lie within the output root. This is the control that keeps ForePass from
        writing outside its one output folder.

        Args:
            candidate: An absolute path, or a path relative to the run directory.

        Returns:
            The resolved absolute path, guaranteed to be inside the output root.

        Raises:
            OutputPathError: If the resolved path escapes the output root.
        """
        if candidate.is_absolute():
            resolved = candidate.resolve()
        else:
            resolved = (self.run_dir / candidate).resolve()
        root = self.output_root.resolve()
        if resolved != root and not resolved.is_relative_to(root):
            raise OutputPathError(
                f"The path '{candidate}' resolves outside the output folder '{root}'. "
                "ForePass writes only inside its output folder."
            )
        return resolved


def for_run(output_root: Path, created_at: dt.datetime) -> OutputLayout:
    """Builds a layout for a new run with an identifier from the timestamp.

    Args:
        output_root: The output folder that holds every run.
        created_at: The run's start time, in Coordinated Universal Time.

    Returns:
        A layout whose run identifier encodes the start time to the second.
    """
    run_id = created_at.strftime(_RUN_ID_FORMAT)
    return OutputLayout(output_root=output_root.resolve(), run_id=run_id)


def new_run(output_root: Path, created_at: dt.datetime) -> OutputLayout:
    """Reserves the folder of a new run, so no run writes into an earlier run.

    The run identifier holds the start time to the second. When a folder with
    that name exists, such as for a second job in the same second, the run takes
    the next free suffix, "-2", "-3", and so on. The folder is created with an
    atomic create, so two processes cannot both reserve the same name. The
    names still sort in time order.

    Args:
        output_root: The output folder that holds every run.
        created_at: The run's start time, in Coordinated Universal Time.

    Returns:
        The layout of the reserved run, whose folder now exists.
    """
    base = for_run(output_root, created_at)
    base.output_root.mkdir(parents=True, exist_ok=True)
    run_id = base.run_id
    suffix = 1
    while True:
        try:
            (base.output_root / run_id).mkdir()
        except FileExistsError:
            suffix += 1
            run_id = f"{base.run_id}-{suffix}"
            continue
        return OutputLayout(output_root=base.output_root, run_id=run_id)


def default_output_root(target_root: Path) -> Path:
    """Returns the default output folder inside a target, resolved absolute."""
    return (target_root / DEFAULT_OUTPUT_SUBPATH).resolve()
