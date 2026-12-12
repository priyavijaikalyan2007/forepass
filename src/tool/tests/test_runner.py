# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 37c554cb-a831-4567-bfec-72055d4629a2
# Created: 2026

# COMPONENT: ForePassRunnerTests
# PURPOSE: Verifies the runner contract, result type, and the runner registry.
# RELATES: [[ForePassRunner]]
# FLOW: pytest -> runner contract and registry

"""Tests for the ForePass runner interface and registry."""

from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.core.errors import ForePassError
from forepass.runners import base as runner


class _FakeRunner:
    """A runner double that conforms to the Runner protocol for the tests."""

    def __init__(self, name: str, tool_id: str) -> None:
        self._name = name
        self._tool_id = tool_id

    @property
    def name(self) -> str:
        return self._name

    @property
    def tool_id(self) -> str:
        return self._tool_id

    def run(self, context: runner.RunnerContext) -> runner.RunnerResult:
        return runner.RunnerResult(tool_id=self._tool_id, status=runner.RunnerStatus.RAN, sarif={})


def test_runner_result_defaults_to_an_empty_message() -> None:
    # Act
    result = runner.RunnerResult(tool_id="trufflehog", status=runner.RunnerStatus.SKIPPED, sarif=None)

    # Assert
    assert result.message == ""
    assert result.sarif is None


def test_a_conforming_object_is_a_runner() -> None:
    # Arrange
    candidate = _FakeRunner("secrets", "trufflehog")

    # Assert
    assert isinstance(candidate, runner.Runner)


def test_registry_registers_and_gets_a_runner() -> None:
    # Arrange
    registry = runner.RunnerRegistry()
    fake = _FakeRunner("secrets", "trufflehog")

    # Act
    registry.register(fake)

    # Assert
    assert registry.get("secrets") is fake


def test_registry_rejects_a_duplicate_name() -> None:
    # Arrange
    registry = runner.RunnerRegistry()
    registry.register(_FakeRunner("secrets", "trufflehog"))

    # Act, Assert
    with pytest.raises(ForePassError):
        registry.register(_FakeRunner("secrets", "gitleaks"))


def test_registry_get_unknown_name_raises() -> None:
    # Arrange
    registry = runner.RunnerRegistry()

    # Act, Assert
    with pytest.raises(ForePassError):
        registry.get("missing")


def test_registry_names_are_sorted() -> None:
    # Arrange
    registry = runner.RunnerRegistry()
    registry.register(_FakeRunner("secrets", "trufflehog"))
    registry.register(_FakeRunner("clones", "jscpd"))

    # Act, Assert
    assert registry.names() == ["clones", "secrets"]


def test_runner_runs_against_a_context(tmp_path: Path) -> None:
    # Arrange
    layout = output_layout.OutputLayout(output_root=tmp_path, run_id="run-1")
    context = runner.RunnerContext(target_path=tmp_path, layout=layout)
    fake = _FakeRunner("secrets", "trufflehog")

    # Act
    result = fake.run(context)

    # Assert
    assert result.status is runner.RunnerStatus.RAN
    assert result.tool_id == "trufflehog"
