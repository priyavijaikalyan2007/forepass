# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 903f83a5-73b8-438c-87e4-eea43901a468
# Created: 2026

# COMPONENT: ForePassOutputLayoutTests
# PURPOSE: Verifies the run directory layout and the write-containment guard.
# RELATES: [[ForePassOutputLayout]]
# FLOW: pytest -> output_layout -> paths and the OutputPathError guard

"""Tests for the ForePass output layout and its containment guard."""

import datetime as dt
from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.core.errors import ForePassError, OutputPathError


def test_run_dir_and_map_dir_compose_from_root_and_id(tmp_path: Path) -> None:
    # Arrange
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")

    # Act, Assert
    assert layout.run_dir == tmp_path / "run-1"
    assert layout.map_dir == tmp_path / "run-1" / "map"


def test_report_path_uses_brief_file_names(tmp_path: Path) -> None:
    # Arrange
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")

    # Act, Assert
    assert layout.report_path("findings").name == "findings.sarif"
    assert layout.report_path("agent_brief").name == "agent-brief.md"
    assert layout.report_path("diff").name == "diff.md"
    assert layout.report_path("report").name == "report.html"


def test_report_path_unknown_name_raises(tmp_path: Path) -> None:
    # Arrange
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")

    # Act, Assert
    with pytest.raises(ForePassError):
        layout.report_path("no-such-report")


def test_ensure_inside_accepts_a_path_within_the_run(tmp_path: Path) -> None:
    # Arrange
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")

    # Act
    resolved = layout.ensure_inside(Path("map") / "graph.json")

    # Assert
    assert resolved == (tmp_path / "run-1" / "map" / "graph.json").resolve()


def test_ensure_inside_rejects_an_absolute_path_outside_the_root(tmp_path: Path) -> None:
    # Arrange
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")

    # Act, Assert
    with pytest.raises(OutputPathError):
        layout.ensure_inside(Path("/etc/passwd"))


def test_ensure_inside_rejects_a_parent_escape(tmp_path: Path) -> None:
    # Arrange
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")

    # Act, Assert
    with pytest.raises(OutputPathError):
        layout.ensure_inside(Path("..") / ".." / "escape.txt")


def test_for_run_builds_a_run_id_from_the_timestamp(tmp_path: Path) -> None:
    # Arrange
    created_at = dt.datetime(2026, 12, 12, 10, 5, 0, tzinfo=dt.timezone.utc)

    # Act
    layout = output_layout.for_run(tmp_path, created_at)

    # Assert
    assert layout.run_id == "run-20261212T100500Z"


def test_default_output_root_is_the_history_folder_in_the_target(tmp_path: Path) -> None:
    # Act
    root = output_layout.default_output_root(tmp_path)

    # Assert
    assert root == (tmp_path / ".forepass" / "history").resolve()




def test_two_runs_in_the_same_second_get_their_own_folders(tmp_path: Path) -> None:
    moment = dt.datetime(2026, 12, 16, 9, 30, 0, tzinfo=dt.timezone.utc)
    first = output_layout.new_run(tmp_path, moment)
    second = output_layout.new_run(tmp_path, moment)
    third = output_layout.new_run(tmp_path, moment)
    assert [first.run_id, second.run_id, third.run_id] == [
        "run-20261216T093000Z",
        "run-20261216T093000Z-2",
        "run-20261216T093000Z-3",
    ]
    assert all(layout.run_dir.is_dir() for layout in (first, second, third))
    # The names still sort in time order, which the baseline lookup relies on.
    later = output_layout.new_run(tmp_path, moment + dt.timedelta(seconds=1))
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names[-1] == later.run_id
