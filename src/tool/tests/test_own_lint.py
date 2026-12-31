# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0f65a588-ab65-4434-b42f-87133e1868e3
# Created: 2026

# COMPONENT: ForePassOwnLintTests
# PURPOSE: Runs Ruff's Pyflakes rules over ForePass's own code and tests, for Python 3.11, the oldest that it supports.
# RELATES: [[ForePassRuffRunner]]
# FLOW: pytest -> the pinned Ruff image, offline, read-only -> no finding
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1. The image runs as the user, with no network, and reads the
#           source read-only.

"""ForePass's own code passes the Pyflakes rules.

A name that a module uses before it defines it, in an annotation, works on
Python 3.14 and later, which read annotations lazily. Python 3.11 fails to
import such a module. Ruff, run for 3.11, finds it, as it found one in a test
of the SpotBugs image on 31 December 2026 (#294).
"""

import os
import subprocess
from pathlib import Path

import pytest

from forepass.core import tool_lock

_ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run Ruff.")
def test_forepass_code_and_tests_pass_the_pyflakes_rules_for_python_3_11() -> None:
    image = tool_lock.load(_ROOT / "tools.lock").get("ruff").source
    result = subprocess.run(
        ["docker", "run", "--rm", "--init", "--pull", "never", "--network", "none", "--read-only",
         "--tmpfs", "/tmp", "-e", "HOME=/tmp", "-u", f"{os.getuid()}:{os.getgid()}",
         "-v", f"{_ROOT / 'src' / 'tool'}:/src:ro", "-w", "/src", "--entrypoint", "ruff", image,
         "check", "--no-cache", "--select", "F", "--output-format", "concise", "--target-version", "py311", "."],
        capture_output=True, text=True, timeout=300, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
