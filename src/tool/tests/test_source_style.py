# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a44c2e38-8738-4917-9a61-6f6276a42ba3
# Created: 2026

# COMPONENT: ForePassSourceStyleTests
# PURPOSE: Holds the Python source of ForePass to the line length of instructions/CODING_STYLE.md (#534).
# RELATES: [[ForePassTests]]
# FLOW: pytest -> each Python file of ForePass -> its long lines
# SECURITY: Reads the repository's own files only.

"""Tests of the style of ForePass's own Python source."""

from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[3]
# instructions/CODING_STYLE.md keeps each source line at or below 120 characters.
_LIMIT = 120


def _sources() -> list[Path]:
    """Returns each Python file of ForePass. A file of the instruction library keeps its MIT license and its lines."""
    paths = sorted([*(_ROOT / "src" / "tool").rglob("*.py"), *(_ROOT / "scripts").rglob("*.py")])
    return [path for path in paths
            if "SPDX-License-Identifier: MIT" not in path.read_text(encoding="utf-8")[:2000]]


def test_no_line_of_forepass_python_source_is_longer_than_120_characters() -> None:
    sources = _sources()
    assert len(sources) > 100
    long_lines = [
        f"{path.relative_to(_ROOT)}:{number}"
        for path in sources
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if len(line) > _LIMIT
    ]
    assert long_lines == []
