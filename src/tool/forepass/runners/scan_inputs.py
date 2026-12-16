# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e44f52d8-e587-41ae-a979-d256418ad026
# Created: 2026

# COMPONENT: ForePassScanInputs
# PURPOSE: Writes a generated input file for a tool and returns its read-only mount.
# RELATES: [[ForePassRunners]] [[ForePassContainer]] [[ForePassOutputLayout]]
# FLOW: Runner -> scan_inputs.write(layout, name, content) -> Mount for the container
# SECURITY: Writes only inside the output folder, through the layout guard.

"""Generated inputs for a tool run.

Some tools take their exclude list or configuration as a file, not an inline
argument. This helper writes that file into the run's output directory, which
is inside the one output folder and on a path the container runtime can mount.
It returns the read-only mount and names the in-container path.
"""

from pathlib import Path

from forepass.core import container
from forepass.core.output_layout import OutputLayout

# The directory inside the container where generated inputs are mounted.
MOUNT_TARGET = "/forepass-inputs"

# The subdirectory of the run that holds the generated inputs.
_SUBDIR = "scan-inputs"

# The empty folder that hides an excluded folder from a tool, and the empty
# file that hides a tool's ignore file in the target.
_EMPTY = "empty"
_EMPTY_FILE = "empty-file"


def write(layout: OutputLayout, filename: str, content: str) -> container.Mount:
    """Writes a generated input file and returns its read-only mount.

    Args:
        layout: The output layout for the run.
        filename: The file name inside the inputs directory.
        content: The file content.

    Returns:
        A read-only mount of the inputs directory at MOUNT_TARGET.
    """
    directory = layout.ensure_inside(layout.run_dir / _SUBDIR)
    directory.mkdir(parents=True, exist_ok=True)
    path = layout.ensure_inside(directory / filename)
    path.write_text(content, encoding="utf-8")
    return container.Mount(source=directory, target=MOUNT_TARGET, read_only=True)


def container_path(filename: str) -> str:
    """Returns the in-container path of a written input file."""
    return f"{MOUNT_TARGET}/{filename}"


def empty_dir(layout: OutputLayout) -> Path:
    """Returns an empty folder inside the run, to mount over an excluded folder."""
    directory = layout.ensure_inside(layout.run_dir / _SUBDIR / _EMPTY)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def empty_file(layout: OutputLayout) -> Path:
    """Returns an empty file inside the run, to mount over a file the tool must not read."""
    directory = layout.ensure_inside(layout.run_dir / _SUBDIR)
    directory.mkdir(parents=True, exist_ok=True)
    path = layout.ensure_inside(directory / _EMPTY_FILE)
    path.write_text("", encoding="utf-8")
    return path
