# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0f88ed08-874e-463c-a23d-87faddf12411
# Created: 2026

# COMPONENT: ForePassInferRunnerTests
# PURPOSE: Tests the Infer runner with a fake container: its jobs, its configuration file, the target's .inferconfig,
#   the conversion of report.json, the suppression modes, and the setting that turns it on.
# RELATES: [[ForePassInferRunner]] [[ForePassJavacCalls]] [[ForePassCategories]]

import dataclasses
import json
import shlex
from collections.abc import Sequence
from pathlib import Path

import pytest
from test_errorprone import _FakeStage

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, suppression_comments
from forepass.runners.code_security import infer

_LOCK = tool_lock.loads(
    '[tools.infer]\nversion = "1.3.0"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/infer:1.3.0-jdk25"\n'
)
_ON = {"infer": True}


def _issue(bug_type: str, file: str, line: int, qualifier: str = "Something is off.", **extra: object) -> dict:
    return {"bug_type": bug_type, "file": file, "line": line, "qualifier": qualifier,
            "bug_type_hum": categories.INFER_READABLE_NAMES.get(bug_type, bug_type), **extra}


class _FakeCommandRunner:
    """Fills the jobs folder as the image's driver would, and records each job's javac arguments and the config."""

    def __init__(self, issues: Sequence[dict] = (), statuses: Sequence[str] = (), analyze: str = "0",
                 exit_code: int = 0, stderr: str = "") -> None:
        self._issues = list(issues)
        self._statuses = list(statuses)
        self._analyze = analyze
        self._exit_code = exit_code
        self._stderr = stderr
        self.calls: list[list[str]] = []
        self.arguments: list[list[str]] = []
        self.config: dict = {}

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        jobs_dir = Path(next(item.split(":")[0] for item in args if item.endswith(":/jobs:rw")))
        self.config = json.loads((jobs_dir / "inferconfig.json").read_text(encoding="utf-8"))
        folders = sorted((path for path in jobs_dir.iterdir() if path.name.isdigit()), key=lambda path: int(path.name))
        for index, folder in enumerate(folders):
            self.arguments.append(shlex.split((folder / "javac.args").read_text(encoding="utf-8")))
            status = self._statuses[index] if index < len(self._statuses) else "0"
            (folder / "status").write_text(status + "\n")
        (jobs_dir / "analyze.status").write_text(self._analyze + "\n")
        (jobs_dir / "analyze.log").write_text("analysis log\n")
        (jobs_dir / "infer-out").mkdir()
        (jobs_dir / "infer-out" / "report.json").write_text(json.dumps(self._issues))
        return process.CommandResult(exit_code=self._exit_code, stdout="", stderr=self._stderr)


def _run(tmp_path: Path, runner: _FakeCommandRunner, raw: dict | None = None, mode: str = "always",
         files: dict[str, str] | None = None, scope: scan_scope.ScanScope | None = None) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    root = tmp_path / "target"
    root.mkdir(parents=True, exist_ok=True)
    context = base.RunnerContext(
        target_path=root, layout=layout, scope=scope or scan_scope.ScanScope(), inline_suppressions=mode
    )
    stage = _FakeStage(tmp_path / "work")
    for relative, text in (files or {}).items():
        (tmp_path / "work" / "src" / relative).write_text(text, encoding="utf-8")
    return infer.InferRunner(_LOCK, Configuration(raw={**_ON, **(raw or {})}), runner, build=stage).run(context)


def _rows(result: base.RunnerResult) -> list[tuple[str, str, int | None, str, str]]:
    return [
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"].get("region", {}).get("startLine"), item["level"],
         item["properties"]["forepass/row"])
        for item in result.sarif["runs"][0]["results"]
    ]


def test_infer_runs_by_default_and_the_setting_skips_it(tmp_path: Path) -> None:
    assert Configuration(raw={}).infer() is True
    runner = _FakeCommandRunner()
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path, layout=layout)
    off = Configuration(raw={"infer": False})
    result = infer.InferRunner(_LOCK, off, runner, build=_FakeStage(tmp_path / "w")).run(context)
    assert result.status is base.RunnerStatus.SKIPPED
    assert "infer = false" in result.message
    assert runner.calls == []
    # infer = false is the user's choice, so the skip does not wait for a setting.
    assert result.declined and not base.awaits_setting(result)


def test_the_settings_reject_a_value_of_the_wrong_kind() -> None:
    with pytest.raises(ForePassError, match="'infer' expects true or false"):
        Configuration(raw={"infer": "yes"}).infer()
    with pytest.raises(ForePassError, match="'infer_skip' expects a list of Infer issue types"):
        Configuration(raw={"infer_skip": ["not a type"]}).infer_skip()
    with pytest.raises(ForePassError, match="'infer_skip' expects a list"):
        Configuration(raw={"infer_skip": "DEADLOCK"}).infer_skip()
    assert Configuration(raw={"infer_skip": ["DEADLOCK", "DEADLOCK"]}).infer_skip() == ("DEADLOCK",)


def test_an_unknown_issue_type_in_infer_skip_fails_the_run(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(), raw={"infer_skip": ["NOT_A_TYPE"]})
    assert result.status is base.RunnerStatus.FAILED
    assert "NOT_A_TYPE" in result.message


def test_each_module_becomes_a_job_with_its_own_output_folders_on_amd64(tmp_path: Path) -> None:
    runner = _FakeCommandRunner()
    result = _run(tmp_path, runner)
    assert result.status is base.RunnerStatus.RAN, result.message
    argv = runner.calls[0]
    assert argv[argv.index("--platform") + 1] == "linux/amd64"
    assert argv[-3:] == ["/jobs", "/jobs/0", "/jobs/1"]
    recorded, fallback = runner.arguments
    assert recorded[:5] == ["-implicit:none", "-d", "/jobs/0/classes", "-s", "/jobs/0/generated"]
    assert recorded[recorded.index("-processorpath") + 1] == "/work/m2/proc.jar"
    assert "/work/src/a/target/classes" not in recorded[: recorded.index("-classpath")]
    assert recorded[-1] == "/work/src/a/src/main/java/p/A.java"
    assert fallback[fallback.index("--release") + 1] == "8"
    assert fallback[-1] == "/work/src/b/src/main/java/q/B.java"
    assert runner.config == {}


def test_the_argument_file_keeps_quotes_backslashes_and_line_breaks() -> None:
    text = infer.argument_file(("-Akey=a \"b\"", "C:\\dir", "line\nbreak"))
    assert text == '"-Akey=a \\"b\\""\n"C:\\\\dir"\n"line\\nbreak"\n'


def test_the_target_inferconfig_adds_checks_and_its_other_options_are_named(tmp_path: Path) -> None:
    config = json.dumps({
        "starvation": True, "racerd": False, "cost": True, "enable-issue-type": ["DEADLOCK", "NOT_A_TYPE"],
        "report-block-list-path-regex": ["src/.*"], "disable-issue-type": ["NULLPTR_DEREFERENCE"],
        "pulse-taint-sinks": [{"procedure": "exec"}], "pulse-taint-sanitizers": [{"procedure": "clean"}],
        "pulse-taint-sources": "not a list",
    })
    runner = _FakeCommandRunner()
    result = _run(tmp_path, runner, raw={"infer_skip": ["THREAD_SAFETY_VIOLATION"]}, files={".inferconfig": config})
    assert runner.config == {
        "starvation": True, "cost": True, "enable-issue-type": ["DEADLOCK"],
        "disable-issue-type": ["THREAD_SAFETY_VIOLATION"], "pulse-taint-sinks": [{"procedure": "exec"}],
    }
    assert "turns on starvation, cost, DEADLOCK, pulse-taint-sinks" in result.message
    assert "does not use 6 option(s)" in result.message
    assert "racerd" in result.message


def test_a_malformed_inferconfig_is_named_and_not_used(tmp_path: Path) -> None:
    runner = _FakeCommandRunner()
    result = _run(tmp_path, runner, files={".inferconfig": "{ not json"})
    assert runner.config == {}
    assert "not a JSON record" in result.message


def test_issues_become_findings_with_rows_levels_and_target_paths(tmp_path: Path) -> None:
    issues = [
        _issue("THREAD_SAFETY_VIOLATION", "a/src/main/java/p/A.java", 3),
        _issue("NULLPTR_DEREFERENCE", "a/src/main/java/p/A.java", 3, "`value` could be null."),
        _issue("PULSE_RESOURCE_LEAK", "b/src/main/java/q/B.java", 3,
               "Resource allocated on line 2 is not closed after the last access at line 3.",
               bug_trace=[{"filename": "b/src/main/java/q/B.java", "line_number": 2, "description": "start"},
                          {"filename": "b/src/main/java/q/B.java", "line_number": 2,
                           "description": "allocated by constructor `X()` here"},
                          {"filename": "b/src/main/java/q/B.java", "line_number": 3,
                           "description": "resource becomes unreachable here"}]),
        _issue("PULSE_RESOURCE_LEAK", "b/src/main/java/q/B.java", 4,
               "Resource allocated on line 2 is not closed after the last access at line 4.",
               bug_trace=[{"filename": "b/src/main/java/q/B.java", "line_number": 2,
                           "description": "allocated by constructor `X()` here"}]),
        _issue("PULSE_RESOURCE_LEAK", "b/src/main/java/q/B.java", 5,
               "Resource allocated, indirectly via call to `R(...)` on line 4, is not closed.",
               bug_trace=[{"filename": "b/src/main/java/q/B.java", "line_number": 4, "description": "start"},
                          {"filename": "b/src/main/java/q/R.java", "line_number": 59,
                           "description": "allocated by constructor `X()` here"}]),
        _issue("NULLPTR_DEREFERENCE", "b/target/generated-sources/annotations/q/G.java", 4),
        _issue("NULLPTR_DEREFERENCE", "/elsewhere/X.java", 4),
        _issue("THREAD_SAFETY_VIOLATION", "a/src/main/java/p/A.java", 3),
    ]
    result = _run(tmp_path, _FakeCommandRunner(issues))
    assert _rows(result) == [
        ("infer.THREAD_SAFETY_VIOLATION", "a/src/main/java/p/A.java", 3, "warning", "T04-01"),
        ("infer.NULLPTR_DEREFERENCE", "a/src/main/java/p/A.java", 3, "warning", "T19-01"),
        ("infer.PULSE_RESOURCE_LEAK", "b/src/main/java/q/B.java", 2, "note", "T08-12"),
        ("infer.PULSE_RESOURCE_LEAK", "b/src/main/java/q/B.java", 4, "note", "T08-12"),
    ]
    assert "left out 2 finding(s) in generated code" in result.message


def test_a_message_masks_string_literals_and_names_the_issue() -> None:
    report = infer.to_findings(
        json.dumps([_issue("NULLPTR_DEREFERENCE", "src/A.java", 2, 'Value "s3cr3t-token" is null.\nTrace.')]),
        ("src",), Path("/nonexistent"), honor_comments=True,
    )
    assert report.findings[0].message == 'Value "[string]" is null. Trace. Infer issue Null Dereference.'


def test_a_comment_that_hides_an_issue_is_honored_only_in_the_mode_always(tmp_path: Path) -> None:
    issues = [_issue("NULLPTR_DEREFERENCE", "a/src/main/java/p/A.java", 3, suppressed=True)]
    honored = _run(tmp_path / "one", _FakeCommandRunner(issues))
    assert _rows(honored) == []
    assert "@infer-ignore comment hides" in honored.message
    strict = _run(tmp_path / "two", _FakeCommandRunner(issues), mode="never")
    assert len(_rows(strict)) == 1
    assert "@SuppressLint" in strict.message


def test_a_finding_out_of_the_scope_is_left_out(tmp_path: Path) -> None:
    scope = scan_scope.ScanScope(exclude_paths=("a",))
    issues = [_issue("NULLPTR_DEREFERENCE", "a/src/main/java/p/A.java", 3)]
    result = _run(tmp_path, _FakeCommandRunner(issues), scope=scope)
    assert _rows(result) == []
    assert "out of the scan scope" in result.message


def test_a_failed_capture_is_named_and_all_failed_captures_fail_the_run(tmp_path: Path) -> None:
    some = _run(tmp_path / "one", _FakeCommandRunner(statuses=["1", "0"]))
    assert some.status is base.RunnerStatus.RAN
    assert "could not capture 1 module(s), such as /a" in some.message
    every = _run(tmp_path / "two", _FakeCommandRunner(statuses=["1", "2"]))
    assert every.status is base.RunnerStatus.FAILED


def test_an_analysis_that_did_not_finish_fails_the_run(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(analyze="1"))
    assert result.status is base.RunnerStatus.FAILED
    assert "analysis did not finish" in result.message


def test_a_missing_image_skips_with_the_build_hint(tmp_path: Path) -> None:
    missing = _FakeCommandRunner(exit_code=125, stderr="Unable to find image 'forepass/infer:1.3.0-jdk25'")
    result = _run(tmp_path, missing)
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/infer/build.sh" in result.message


def test_a_host_without_amd64_emulation_skips_with_a_hint(tmp_path: Path) -> None:
    stderr = "exec /opt/infer/bin/infer: exec format error"
    result = _run(tmp_path, _FakeCommandRunner(exit_code=255, stderr=stderr))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "cannot run the linux/amd64 image" in result.message


def test_each_issue_type_has_a_row_and_a_category() -> None:
    category_map = categories.CategoryMap()
    assert len(categories.INFER_ROWS) == 144
    assert {category_map.category_of("infer", f"infer.{name}") for name in categories.INFER_ROWS} <= {
        "1", "4", "8", "19"
    }
    assert categories.infer_row("infer.DEADLOCK") == "T04-11"


def test_infer_merges_with_spotbugs_and_pmd_at_one_line() -> None:
    key = categories.same_issue_key
    assert key("infer.THREAD_SAFETY_VIOLATION") == key("spotbugs.mt_correctness.IS2_INCONSISTENT_SYNC")
    assert key("infer.NULLPTR_DEREFERENCE") == key("spotbugs.correctness.NP_NULL_ON_SOME_PATH")
    assert key("infer.PULSE_RESOURCE_LEAK") == key("pmd.errorprone.CloseResource")
    assert key("infer.THREAD_SAFETY_VIOLATION") == key("errorprone.GuardedBy")
    assert key("infer.NULLPTR_DEREFERENCE") == key("errorprone.NullAway")
    assert key("errorprone.NullAway") == key("spotbugs.style.NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE")
    # PMD's BrokenNullCheck pairs with SpotBugs' NP_ALWAYS_NULL in a group of its own.
    assert key("infer.NULLPTR_DEREFERENCE") != key("pmd.errorprone.BrokenNullCheck")
    assert categories.twin_key("infer.THREAD_SAFETY_VIOLATION") == "infer.THREAD_SAFETY_VIOLATION"


def test_the_suppression_finder_counts_infer_comments_and_lint_annotations() -> None:
    lines = [
        "// @infer-ignore NULLPTR_DEREFERENCE",
        "// @infer-ignore-every THREAD_SAFETY_VIOLATION",
        '@SuppressLint("Thread Safety Violation") // the caller holds the lock',
        '@SuppressLint("NewApi")',
        '@demo.LocalSuppressLint({"Null Dereference", "NewApi"})',
        "@IgnoreNullDereference",
        "// @infer-disable NULLPTR_DEREFERENCE",
    ]
    hits = suppression_comments.scan_lines(lines, java=True)
    assert [(hit.tool, hit.marker, hit.line, hit.has_reason) for hit in hits] == [
        ("infer", "@infer-ignore", 1, False),
        ("infer", "@infer-ignore-every", 2, False),
        ("infer", "@SuppressLint", 3, True),
        ("infer", "@SuppressLint", 5, False),
    ]


def test_each_job_names_the_jdk_whose_javac_captures_it(tmp_path: Path) -> None:
    # The driver captures a job of Java 22 to 25 with the javac of JDK 25 (#476).
    class _Jdks(_FakeCommandRunner):
        jdks: list[str] = []

        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            jobs_dir = Path(next(item.split(":")[0] for item in args if item.endswith(":/jobs:rw")))
            folders = sorted((path for path in jobs_dir.iterdir() if path.name.isdigit()), key=lambda p: int(p.name))
            self.jdks = [(folder / "jdk").read_text(encoding="utf-8").strip() for folder in folders]
            return super().run(args, timeout=timeout)

    stage = _FakeStage(tmp_path / "work")
    first, second, failed = stage.build.modules
    stage.build = dataclasses.replace(stage.build, modules=(first, dataclasses.replace(second, release="25"), failed))
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    (tmp_path / "target").mkdir()
    context = base.RunnerContext(target_path=tmp_path / "target", layout=layout, scope=scan_scope.ScanScope(),
                                 inline_suppressions="always")
    runner = _Jdks()
    infer.InferRunner(_LOCK, Configuration(raw=_ON), runner, build=stage).run(context)
    assert runner.jdks == ["21", "25"]
