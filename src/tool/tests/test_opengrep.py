# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0bc47794-e09d-4977-9e56-c2ece563da7a
# Created: 2026

# COMPONENT: ForePassOpengrepTests
# PURPOSE: Verifies the Opengrep runner and its SARIF converter.
# RELATES: [[ForePassOpengrepRunner]]
# FLOW: pytest -> OpengrepRunner.run with a fake command runner -> RunnerResult

"""Tests for the Opengrep runner and its converter.

The canned output matches the real Opengrep 2.1.0 SARIF shape: results carry a
ruleId, a message, and a physical location with a /scan-prefixed path, and no
result-level severity.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.runners import base
from forepass.runners.code_security import opengrep, opengrep_sarif

def _location(uri: str, line: int) -> dict:
    """Returns a SARIF location of one line of a file."""
    return {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}


_SARIF = json.dumps(
    {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "opengrep"}},
                "results": [
                    {
                        "ruleId": "forepass.python.dangerous-eval",
                        "message": {"text": "eval runs arbitrary code."},
                        "locations": [
                            _location("/scan/app.py", 1)
                        ],
                    }
                ],
            }
        ],
    }
)

_EMPTY_SARIF = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"opengrep"}},"results":[]}]}'

_LOCK = tool_lock.loads(
    '[tools.opengrep]\nversion = "2.1.0"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/opengrep:2.1.0"\n'
)


class _FakeCommandRunner:
    def __init__(self, result: process.CommandResult | None = None, raises: Exception | None = None) -> None:
        self._result = result or process.CommandResult(exit_code=0, stdout="", stderr="")
        self._raises = raises
        self.argv: list[str] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.argv = list(args)
        if self._raises is not None:
            raise self._raises
        return self._result


def _context(tmp_path: Path) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=tmp_path, layout=layout)


def _runner(command_runner: _FakeCommandRunner, rules_dir: Path) -> opengrep.OpengrepRunner:
    return opengrep.OpengrepRunner(
        lock=_LOCK,
        config=configuration.Configuration(raw={}),
        command_runner=command_runner,
        rules_dir=rules_dir,
    )


def test_converter_parses_and_strips_the_mount_prefix() -> None:
    findings = opengrep_sarif.to_findings(_SARIF, mount_prefix="/scan")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "forepass.python.dangerous-eval"
    assert finding.uri == "app.py"
    assert finding.start_line == 1
    assert finding.level == "warning"  # defaulted, since Opengrep sets no result level


def test_runner_identity(tmp_path: Path) -> None:
    runner = _runner(_FakeCommandRunner(), tmp_path)
    assert runner.name == "opengrep"
    assert isinstance(runner, base.Runner)


def test_run_converts_sarif(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_SARIF, stderr=""))
    result = _runner(fake, rules).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 1


def test_run_with_no_findings_still_ran(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_EMPTY_SARIF, stderr=""))
    result = _runner(fake, rules).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert result.sarif["runs"][0]["results"] == []


def test_run_builds_the_pinned_offline_command(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_EMPTY_SARIF, stderr=""))
    _runner(fake, rules).run(_context(tmp_path))
    argv = fake.argv
    assert "forepass/opengrep:2.1.0" in argv
    assert "scan" in argv and "--sarif" in argv and "--no-rewrite-rule-ids" in argv
    assert argv[argv.index("--config") + 1] == "/rules"
    assert argv[argv.index("--network") + 1] == "none"
    # A self-built image is a local tag, so the runtime never pulls it from a registry.
    assert argv[argv.index("--pull") + 1] == "never"
    assert any(part.endswith(":/scan:ro") for part in argv)
    assert any(part.endswith(":/rules:ro") for part in argv)


def test_run_skips_when_the_rules_are_missing(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_SARIF, stderr=""))
    result = _runner(fake, tmp_path / "no-rules").run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED


def test_run_skips_with_a_build_hint_when_the_image_is_missing(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    fake = _FakeCommandRunner(
        process.CommandResult(
            exit_code=125,
            stdout="",
            stderr="docker: Error response from daemon: No such image: forepass/opengrep:2.1.0",
        )
    )
    result = _runner(fake, rules).run(_context(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "build" in result.message.lower()


def _argv_in_mode(tmp_path: Path, mode: str) -> list[str]:
    import dataclasses

    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_EMPTY_SARIF, stderr=""))
    rules = tmp_path / "rules"
    rules.mkdir(exist_ok=True)
    _runner(fake, rules).run(dataclasses.replace(_context(tmp_path), inline_suppressions=mode))
    return fake.argv


def test_the_default_mode_honors_the_tool_comments(tmp_path: Path) -> None:
    argv = _argv_in_mode(tmp_path, "always")
    assert not any(flag in argv for flag in ['--disable-nosem'])


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_turns_off_the_tool_comments(tmp_path: Path, mode: str) -> None:
    argv = _argv_in_mode(tmp_path, mode)
    assert all(flag in argv for flag in ['--disable-nosem'])


_NOSEM_SARIF = json.dumps({
    "version": "2.1.0",
    "runs": [{"results": [
        {"ruleId": "forepass.python.subprocess-shell-true", "level": "warning", "message": {"text": "m"},
         "locations": [_location("/scan/app.py", 5)]},
        {"ruleId": "forepass.python.dangerous-eval", "level": "warning", "message": {"text": "m"},
         "suppressions": [{"kind": "inSource"}],
         "locations": [_location("/scan/app.py", 9)]},
    ]}],
})


def test_the_default_mode_drops_a_result_that_a_nosem_comment_hides() -> None:
    assert [f.start_line for f in opengrep_sarif.to_findings(_NOSEM_SARIF)] == [5]


def test_a_strict_mode_keeps_a_result_that_a_nosem_comment_hides() -> None:
    assert [f.start_line for f in opengrep_sarif.to_findings(_NOSEM_SARIF, honor_in_source=False)] == [5, 9]



def test_a_result_without_a_level_takes_the_level_of_its_rule() -> None:
    # Opengrep leaves the level off each result and puts it on the rule.
    log = json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Opengrep OSS", "rules": [
            {"id": "parseint-downcast", "defaultConfiguration": {"level": "error"}},
            {"id": "deprecated-ioutil-readfile", "defaultConfiguration": {"level": "note"}},
        ]}},
        "results": [
            {"ruleId": rule, "message": {"text": "m"},
             "locations": [_location("/scan/main.go", 3)]}
            for rule in ("parseint-downcast", "deprecated-ioutil-readfile", "unknown-rule")
        ],
    }]})
    findings = opengrep_sarif.to_findings(log, mount_prefix="/scan")
    assert [finding.level for finding in findings] == ["error", "note", "warning"]


_RULES_DIR = Path(__file__).resolve().parents[3] / "rules" / "opengrep"

# A deprecated call (category 6), an unclosed resource (category 8), and an
# integer downcast (category 11). The Go pack marks each rule as an error.
_GO_ERROR_SARIF = json.dumps({"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "Opengrep OSS", "rules": [
        {"id": rule, "defaultConfiguration": {"level": "error"}}
        for rule in ("deprecated-ioutil-readfile", "rows-not-closed", "parseint-downcast")
    ]}},
    "results": [
        {"ruleId": rule, "message": {"text": "m"},
         "locations": [_location("/scan/main.go", line)]}
        for line, rule in enumerate(("deprecated-ioutil-readfile", "rows-not-closed", "parseint-downcast"), start=1)
    ],
}]})


def test_a_rule_in_a_note_category_is_a_note() -> None:
    categories = {"deprecated-ioutil-readfile": "6", "rows-not-closed": "8", "parseint-downcast": "11"}
    findings = opengrep_sarif.to_findings(_GO_ERROR_SARIF, mount_prefix="/scan", category_of=categories.get)
    assert [finding.level for finding in findings] == ["note", "note", "error"]


def test_a_category_off_the_note_list_keeps_the_rule_level() -> None:
    categories = {"deprecated-ioutil-readfile": "6", "rows-not-closed": "8", "parseint-downcast": "11"}
    findings = opengrep_sarif.to_findings(
        _GO_ERROR_SARIF, mount_prefix="/scan", category_of=categories.get, note_categories=frozenset({"8"})
    )
    assert [finding.level for finding in findings] == ["error", "note", "error"]


def test_a_rule_with_a_row_keeps_the_row_in_its_properties() -> None:
    rows = {"rows-not-closed": "T08-12"}
    findings = opengrep_sarif.to_findings(_GO_ERROR_SARIF, mount_prefix="/scan", row_of=rows.get)
    assert [(finding.rule_id, (finding.properties or {}).get("forepass/row")) for finding in findings] == [
        ("deprecated-ioutil-readfile", None),
        ("rows-not-closed", "T08-12"),
        ("parseint-downcast", None),
    ]


def test_without_a_category_map_each_level_stays_as_the_rule_sets_it() -> None:
    findings = opengrep_sarif.to_findings(_GO_ERROR_SARIF, mount_prefix="/scan")
    assert [finding.level for finding in findings] == ["error", "error", "error"]


def test_the_runner_reports_a_bundled_maintainability_rule_as_a_note(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=0, stdout=_GO_ERROR_SARIF, stderr=""))
    result = _runner(fake, _RULES_DIR).run(_context(tmp_path))
    levels = {item["ruleId"]: item["level"] for item in result.sarif["runs"][0]["results"]}
    assert levels == {"deprecated-ioutil-readfile": "note", "rows-not-closed": "note", "parseint-downcast": "error"}


def _notified(*notes: tuple[str, str]) -> str:
    """Returns a SARIF log of no results whose run lists each (level, text) notification."""
    notifications = [{"level": level, "message": {"text": text}, "descriptor": {"id": "x"}} for level, text in notes]
    run = {"results": [], "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notifications}]}
    return json.dumps({"version": "2.1.0", "runs": [run]})


def test_the_note_names_each_rule_that_did_not_load_and_each_file_that_did_not_parse() -> None:
    # Opengrep lists these beside the findings. Each hides part of the scan, so the note says so (#485).
    stdout = _notified(
        ("error", "Invalid rule schema at line /rules/vendor/elttam/generic/jsp-likely-xss.yaml:2:\n missing"),
        ("warning", "Syntax error at line /scan/src/CacheProxy.java:974:\n `, Object` was unexpected"),
        ("warning", "Syntax error at line /scan/src/CacheProxy.java:980:\n `x` was unexpected"),
        ("warning", "Syntax error at line /scan/src/CsvReporter.java:51:\n `super(config)` was unexpected"),
        ("error", "Something else failed"),
    )
    problems = opengrep_sarif.run_problems(stdout, mount_prefix="/scan", rules_prefix="/rules")
    assert problems.rule_files == ("vendor/elttam/generic/jsp-likely-xss.yaml",)
    assert problems.parse_errors[0] == ("src/CacheProxy.java", 974)
    assert problems.other_errors == 1
    note = opengrep.problems_note(problems)
    assert "1 rule file(s) did not load, so their rules did not run: vendor/elttam/generic/jsp-likely-xss" in note
    assert "could not fully parse 2 file(s), so it skipped part of each, such as src/CacheProxy.java at line" in note
    assert "1 other error(s)" in note
    assert opengrep.problems_note(opengrep_sarif.run_problems(_notified(), mount_prefix="/scan",
                                                              rules_prefix="/rules")) == ""


def test_the_ai_rules_share_their_request_sources_and_system_prompt_sinks() -> None:
    # Opengrep's YAML has no anchors, so each rule spells out the shared lists. A change to one list must reach
    # each rule that uses it (#473).
    import yaml

    path = Path(__file__).resolve().parents[3] / "rules" / "opengrep" / "forepass" / "forepass-ai-java.yaml"
    rules = {rule["id"].rsplit(".", 1)[-1]: rule for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]}
    assert rules["request-data-in-system-prompt"]["pattern-sources"] == (
        rules["request-data-joined-with-instructions"]["pattern-sources"]
    )
    system = rules["request-data-in-system-prompt"]["pattern-sinks"]
    assert rules["secret-in-system-prompt"]["pattern-sinks"] == system
    secret_sinks = rules["secret-in-prompt"]["pattern-sinks"]
    assert all(sink in secret_sinks for sink in system)
    # The loader rule of T03-10 reads the same request data, and uploads besides.
    request = rules["request-data-in-system-prompt"]["pattern-sources"]
    loader = rules["model-loaded-from-request-without-size-limit"]["pattern-sources"]
    assert loader[: len(request)] == request and len(loader) > len(request)
