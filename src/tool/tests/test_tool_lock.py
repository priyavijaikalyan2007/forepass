# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9d461fa0-35f6-4671-8f2d-8d27a5f7dcba
# Created: 2026

# COMPONENT: ForePassToolLockTests
# PURPOSE: Verifies parsing and validation of the tools.lock format.
# RELATES: [[ForePassToolLock]]
# FLOW: pytest -> tool_lock.loads and load -> ToolLock

"""Tests for the ForePass tools.lock format."""

from pathlib import Path

import pytest

from forepass.core import tool_lock
from forepass.core.errors import ForePassError

_ONE_TOOL = """
[tools.trufflehog]
version = "3.90.8"
digest = "sha256:1111"
license_class = "A"
source = "ghcr.io/trufflesecurity/trufflehog@sha256:1111"
"""


def test_loads_parses_a_tool_entry() -> None:
    # Act
    lock = tool_lock.loads(_ONE_TOOL)

    # Assert
    locked = lock.get("trufflehog")
    assert locked.version == "3.90.8"
    assert locked.digest == "sha256:1111"
    assert locked.license_class is tool_lock.LicenseClass.A
    assert locked.source == "ghcr.io/trufflesecurity/trufflehog@sha256:1111"


def test_get_unknown_tool_raises() -> None:
    # Arrange
    lock = tool_lock.loads(_ONE_TOOL)

    # Act, Assert
    with pytest.raises(ForePassError):
        lock.get("gitleaks")


def test_tool_ids_are_sorted() -> None:
    # Arrange
    text = _ONE_TOOL + '\n[tools.gitleaks]\nversion = "8.1"\ndigest = "sha256:2"\nlicense_class = "A"\n'

    # Act
    lock = tool_lock.loads(text)

    # Assert
    assert lock.tool_ids() == ["gitleaks", "trufflehog"]


def test_missing_version_raises() -> None:
    # Arrange
    text = '[tools.trufflehog]\ndigest = "sha256:1"\nlicense_class = "A"\n'

    # Act, Assert
    with pytest.raises(ForePassError):
        tool_lock.loads(text)


def test_missing_digest_raises() -> None:
    # Arrange
    text = '[tools.trufflehog]\nversion = "3.90.8"\nlicense_class = "A"\n'

    # Act, Assert
    with pytest.raises(ForePassError):
        tool_lock.loads(text)


def test_unknown_license_class_raises() -> None:
    # Arrange
    text = '[tools.trufflehog]\nversion = "3.90.8"\ndigest = "sha256:1"\nlicense_class = "Z"\n'

    # Act, Assert
    with pytest.raises(ForePassError):
        tool_lock.loads(text)


def test_license_class_has_the_three_brief_classes() -> None:
    # Assert
    assert {member.value for member in tool_lock.LicenseClass} == {"A", "B", "C"}


def test_load_reads_a_lock_file(tmp_path: Path) -> None:
    # Arrange
    lock_path = tmp_path / "tools.lock"
    lock_path.write_text(_ONE_TOOL, encoding="utf-8")

    # Act
    lock = tool_lock.load(lock_path)

    # Assert
    assert lock.get("trufflehog").version == "3.90.8"
