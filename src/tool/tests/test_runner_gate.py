# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e250120f-f98b-4e1a-b840-4adfab87b4db
# Created: 2026

# COMPONENT: ForePassRunnerGateTests
# PURPOSE: Checks that each runner's SARIF passes one gate before the normalizer reads it, and that a runner's own
#          error fails only its check (#523).
# RELATES: [[ForePassSarifInput]] [[ForePassCodeTrack]]
# FLOW: pytest -> a made-up runner -> code.run_runner -> a failed check, or the runner's own result
# SECURITY: Writes only under pytest's temporary folder.

"""Tests of the gate on each runner's SARIF log (#523)."""

import copy
import datetime as dt
from pathlib import Path

import pytest

from forepass.core import container, output_layout, sarif
from forepass.core.errors import ForePassError
from forepass.runners import base
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock


class _Runner:
    """A runner that returns a given SARIF log, or raises a given error."""

    def __init__(self, log: object = None, error: Exception | None = None) -> None:
        self._log = log
        self._error = error

    @property
    def name(self) -> str:
        return "made-up"

    @property
    def tool_id(self) -> str:
        return "made-up"

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        if self._error is not None:
            raise self._error
        return base.RunnerResult(tool_id="made-up", status=base.RunnerStatus.RAN, sarif=self._log, message="Ran.")


def _gate(tmp_path: Path, runner: _Runner) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path, layout=layout)
    return code.run_runner(runner, context, container.ImageGuard(RoutingRunner()))


def _good() -> dict:
    finding = sarif.Finding(rule_id="made-up.rule", message="A finding.", uri="src/app.py", start_line=3)
    return sarif.build_log("made-up", [finding])


def _broken(change) -> dict:
    log = copy.deepcopy(_good())
    change(log)
    return log


def _result(log: dict) -> dict:
    return log["runs"][0]["results"][0]


_BROKEN = [
    pytest.param("text", id="not-a-table"),
    pytest.param({"runs": "x"}, id="runs-not-a-list"),
    pytest.param(_broken(lambda log: log["runs"][0].pop("tool")), id="no-tool-name"),
    pytest.param(_broken(lambda log: _result(log).pop("ruleId")), id="no-rule"),
    pytest.param(_broken(lambda log: _result(log).update(level="fatal")), id="unknown-level"),
    pytest.param(_broken(lambda log: _result(log).update(message="text")), id="message-not-a-table"),
    pytest.param(_broken(lambda log: _result(log)["locations"][0]["physicalLocation"]["artifactLocation"].update(
        uri="/etc/passwd")), id="absolute-path"),
    pytest.param(_broken(lambda log: _result(log)["locations"][0]["physicalLocation"]["artifactLocation"].update(
        uri="src/../../etc/passwd")), id="path-with-dot-dot"),
    pytest.param(_broken(lambda log: _result(log)["locations"][0]["physicalLocation"]["region"].update(
        startLine="3")), id="line-not-a-number"),
    pytest.param(_broken(lambda log: _result(log).update(partialFingerprints={"forepass/v1": 3})),
                 id="fingerprint-not-text"),
    pytest.param(_broken(lambda log: _result(log).update(properties=[1])), id="properties-not-a-table"),
    pytest.param(_broken(lambda log: _result(log).update(suppressions={"kind": "inSource"})),
                 id="suppressions-not-a-list"),
]


@pytest.mark.parametrize("log", _BROKEN)
def test_a_log_of_the_wrong_shape_fails_its_check(tmp_path: Path, log: object) -> None:
    result = _gate(tmp_path, _Runner(log))
    assert result.status is base.RunnerStatus.FAILED and result.sarif is None
    assert "could not use the results of made-up" in result.message and "passwd" not in result.message
    assert base.incomplete(result)


def test_a_log_that_a_runner_built_passes_the_gate(tmp_path: Path) -> None:
    log = _good()
    assert _gate(tmp_path, _Runner(log)) == base.RunnerResult(
        tool_id="made-up", status=base.RunnerStatus.RAN, sarif=log, message="Ran."
    )


def test_an_error_of_a_runner_fails_its_check_with_no_text(tmp_path: Path) -> None:
    result = _gate(tmp_path, _Runner(error=KeyError("a line of the target's source")))
    assert result.status is base.RunnerStatus.FAILED and "KeyError" in result.message
    assert "source" not in result.message and base.incomplete(result)


def test_a_forepass_error_still_stops_the_run(tmp_path: Path) -> None:
    with pytest.raises(ForePassError, match="on purpose"):
        _gate(tmp_path, _Runner(error=ForePassError("A runner stopped the run on purpose.")))


def test_each_runner_of_a_code_run_passes_the_gate(tmp_path: Path) -> None:
    target = tmp_path / "target"
    for name, text in {"app.py": "x = 1\n", "run.sh": "#!/bin/sh\necho hi\n", "Dockerfile": "FROM alpine\n"}.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")
    outcome = code.run_code_track(
        target=str(target), output_root=str(tmp_path / "out"), command_runner=RoutingRunner({"trufflehog": ""}),
        lock=full_lock(), clock=lambda: dt.datetime(2026, 12, 30, 10, 0, tzinfo=dt.timezone.utc),
    )
    assert not [result.tool_id for result in outcome.results if "could not use the results" in result.message]
    assert not [result.tool_id for result in outcome.results if "an error of its own" in result.message]
