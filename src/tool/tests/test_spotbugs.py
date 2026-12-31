# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 56a1597f-7bd9-4363-8e06-e05ae494a73e
# Created: 2026

# COMPONENT: ForePassSpotBugsRunnerTests
# PURPOSE: Tests the SpotBugs runner: its inputs, the settings, the SARIF it reads, the paths, levels, and categories.
# RELATES: [[ForePassSpotBugsRunner]] [[ForePassCategories]] [[ForePassJavaBuild]]
# FLOW: pytest -> planted targets -> SpotBugsRunner with a fake container -> results
# SECURITY: Writes only under pytest's temporary folder. The canned logs have the shape of SpotBugs 4.10.5's SARIF.

import dataclasses
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories, core
from forepass.runners import base, scan_scope
from forepass.runners.code_security import java_build, spotbugs

_LOCK = tool_lock.loads(
    '[tools.spotbugs]\nversion = "4.10.5"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/spotbugs:4.10.5-jdk25"\n'
)


def _rule(pattern: str, category: str, template: str = "", cwe: str | None = None) -> dict:
    rule: dict = {
        "id": pattern,
        "shortDescription": {"text": f"The {pattern} title."},
        "messageStrings": {"default": {"text": template or f"The {pattern} message about {{0}}."}},
        "properties": {"tags": [category]},
    }
    if cwe:
        rule["relationships"] = [{"target": {"id": cwe, "toolComponent": {"name": "CWE"}}, "kinds": ["superset"]}]
    return rule


def _result(pattern: str, index: int, uri: str, line: int | None, arguments: Sequence[str] = ("x",)) -> dict:
    location: dict = {"artifactLocation": {"uri": uri}}
    if line is not None:
        location["region"] = {"startLine": line}
    return {
        "ruleId": pattern,
        "ruleIndex": index,
        "message": {"id": "default", "text": f"The {pattern} title", "arguments": list(arguments)},
        "level": "error",
        "locations": [{"physicalLocation": location}],
    }


def _log(
    rules: list[dict],
    results: list[dict],
    notifications: list[dict] | None = None,
    errors: list[dict] | None = None,
    exit_code: int = 0,
) -> str:
    invocation: dict = {"exitCode": exit_code, "executionSuccessful": exit_code in (0, 1)}
    if notifications:
        invocation["toolConfigurationNotifications"] = notifications
    if errors:
        invocation["toolExecutionNotifications"] = errors
    return json.dumps({
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "SpotBugs", "rules": rules}}, "invocations": [invocation],
                  "results": results}],
    })


class _FakeCommandRunner:
    """Records the scan inputs that SpotBugs would read, and returns a canned log."""

    def __init__(self, stdout: str = "", exit_code: int = 0, stderr: str = "") -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self.calls: list[list[str]] = []
        self.inputs: dict[str, str] = {}

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        folder = next(item.split(":")[0] for item in args if item.endswith(":/forepass-inputs:ro"))
        self.inputs = {path.name: path.read_text(encoding="utf-8") for path in Path(folder).iterdir() if path.is_file()}
        return self._result


class _FakeStage:
    """Stands in for the Java build stage, with two compiled modules and one that failed."""

    def __init__(self, workdir: Path) -> None:
        jar = workdir / "m2" / "lib.jar"
        jar.parent.mkdir(parents=True)
        jar.write_text("jar")
        a_classes = workdir / "src" / "a" / "target" / "classes"
        b_classes = workdir / "src" / "b" / "target" / "classes"
        for folder in (a_classes, b_classes):
            folder.mkdir(parents=True)
        module_a = java_build.JavaModule(
            folder="a", classes=a_classes, classpath=(jar,), sources=("a/src/main/java",)
        )
        module_b = java_build.JavaModule(
            folder="b", classes=b_classes, classpath=(jar, a_classes), sources=("b/src/main/java",)
        )
        failed = java_build.JavaModule(folder="c", classes=None, reason="a dependency is missing")
        self.build = java_build.JavaBuild(
            path="forepass", status=base.RunnerStatus.RAN, message="built", modules=(module_a, module_b, failed),
            workdir=workdir,
        )

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    _write(root, {
        "a/src/main/java/p/A.java": "package p;\nclass A {\n  int f() { return 1; }\n}\n",
        "b/src/main/java/q/B.java": "package q;\nclass B {\n  int g() { return 2; }\n}\n",
    })
    return root


def _run(
    tmp_path: Path,
    root: Path,
    runner: _FakeCommandRunner,
    raw: dict | None = None,
    mode: str = "always",
    stage: object = None,
    scope: scan_scope.ScanScope | None = None,
) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(
        target_path=root, layout=layout, scope=scope or scan_scope.ScanScope(), inline_suppressions=mode
    )
    return spotbugs.SpotBugsRunner(_LOCK, Configuration(raw=raw or {}), runner, build=stage).run(context)


def _rows(result: base.RunnerResult) -> list[tuple[str, str, int | None, str]]:
    return [
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"].get("region", {}).get("startLine"), item["level"])
        for item in result.sarif["runs"][0]["results"]
    ]


def test_the_runner_reads_each_built_module_s_classes_with_the_classpath_offline(tmp_path: Path) -> None:
    root = _target(tmp_path)
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    runner = _FakeCommandRunner(_log([], []))
    result = _run(tmp_path, root, runner, stage=stage)
    assert result.status is base.RunnerStatus.RAN, result.message
    call = runner.calls[0]
    assert runner.inputs["spotbugs-classes.txt"].splitlines() == [
        "/work/src/a/target/classes", "/work/src/b/target/classes"
    ]
    assert runner.inputs["spotbugs-classpath.txt"].splitlines() == ["/work/m2/lib.jar"]
    for flag in ("-effort:default", "-medium", "-noClassOk", "-sarif"):
        assert flag in call
    assert call[call.index("-analyzeFromFile") + 1] == "/forepass-inputs/spotbugs-classes.txt"
    assert call[call.index("--network") + 1] == "none" and call[call.index("--hostname") + 1] == "localhost"
    assert any(item.endswith(":/work:ro") for item in call)
    assert not any(str(root) in item for item in call), "the target itself is not mounted"
    assert "-exclude" not in call
    assert "read the classes of 2 built module(s), at the medium threshold and the default effort" in result.message
    assert "1 module(s) did not compile" in result.message


def test_paths_levels_categories_and_messages(tmp_path: Path) -> None:
    root = _target(tmp_path)
    rules = [
        _rule("NP_ALWAYS_NULL", "CORRECTNESS", "Null pointer dereference of {0} in {1}"),
        _rule("EI_EXPOSE_REP", "MALICIOUS_CODE"),
        _rule("SQL_INJECTION_JDBC", "SECURITY", cwe="89"),
        _rule("NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE", "STYLE"),
        _rule("OS_OPEN_STREAM", "BAD_PRACTICE"),
        _rule("URF_UNREAD_FIELD", "PERFORMANCE"),
    ]
    results = [
        _result("NP_ALWAYS_NULL", 0, "p/A.java", 3, ("s", "p.A.f()")),
        _result("EI_EXPOSE_REP", 1, "q/B.java", 3),
        _result("SQL_INJECTION_JDBC", 2, "q/B.java", 2),
        _result("NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE", 3, "p/A.java", 2),
        _result("OS_OPEN_STREAM", 4, "p/A.java", 1),
        _result("URF_UNREAD_FIELD", 5, "p/A.java", None),
        _result("EI_EXPOSE_REP", 1, "r/Generated.java", 9),
    ]
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    result = _run(tmp_path, root, _FakeCommandRunner(_log(rules, results)), stage=stage)
    assert sorted(_rows(result)) == sorted([
        ("spotbugs.correctness.NP_ALWAYS_NULL", "a/src/main/java/p/A.java", 3, "error"),
        ("spotbugs.malicious_code.EI_EXPOSE_REP", "b/src/main/java/q/B.java", 3, "note"),
        ("spotbugs.security.SQL_INJECTION_JDBC", "b/src/main/java/q/B.java", 2, "warning"),
        ("spotbugs.style.NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE", "a/src/main/java/p/A.java", 2, "warning"),
        ("spotbugs.bad_practice.OS_OPEN_STREAM", "a/src/main/java/p/A.java", 1, "note"),
        ("spotbugs.performance.URF_UNREAD_FIELD", "a/src/main/java/p/A.java", None, "note"),
    ])
    messages = {item["ruleId"]: item["message"]["text"] for item in result.sarif["runs"][0]["results"]}
    assert messages["spotbugs.correctness.NP_ALWAYS_NULL"] == (
        "Null pointer dereference of s in p.A.f(). SpotBugs pattern NP_ALWAYS_NULL."
    )
    assert messages["spotbugs.security.SQL_INJECTION_JDBC"].endswith("SpotBugs pattern SQL_INJECTION_JDBC, CWE-89.")
    assert "omitted 1 finding(s) in classes with no source file in the target" in result.message
    category_map = categories.CategoryMap()
    assert category_map.category_of("spotbugs", "spotbugs.security.SQL_INJECTION_JDBC") == "1"
    assert category_map.category_of("spotbugs", "spotbugs.style.NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE") == "19"
    assert category_map.category_of("spotbugs", "spotbugs.bad_practice.OS_OPEN_STREAM") == "8"
    assert category_map.category_of("spotbugs", "spotbugs.malicious_code.EI_EXPOSE_REP") == "6"


def test_each_finding_names_its_taxonomy_row_where_one_holds_it(tmp_path: Path) -> None:
    root = _target(tmp_path)
    rules = [
        _rule("SQL_INJECTION_JDBC", "SECURITY", cwe="89"),
        _rule("TEMPLATE_INJECTION_FREEMARKER", "SECURITY", cwe="94"),
        _rule("SERVLET_PARAMETER", "SECURITY", cwe="20"),
        _rule("EI_EXPOSE_REP", "MALICIOUS_CODE"),
        _rule("RU_INVOKE_RUN", "MT_CORRECTNESS"),
        _rule("XXE_DOCUMENT", "SECURITY"),
    ]
    results = [_result(rule["id"], index, "p/A.java", index + 1) for index, rule in enumerate(rules)]
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    result = _run(tmp_path, root, _FakeCommandRunner(_log(rules, results)), stage=stage)
    rows = {
        item["ruleId"].split(".")[-1]: (item.get("properties") or {}).get("forepass/row")
        for item in result.sarif["runs"][0]["results"]
    }
    assert rows == {
        "SQL_INJECTION_JDBC": "T01-01",
        "TEMPLATE_INJECTION_FREEMARKER": "T01-27",
        "SERVLET_PARAMETER": "T01-40",
        "EI_EXPOSE_REP": "T06-10",
        "RU_INVOKE_RUN": "T04-11",
        # The log names no CWE for this rule, so the pattern file gives CWE-611.
        "XXE_DOCUMENT": "T01-12",
    }


def test_a_path_that_two_modules_hold_goes_to_the_module_that_compiled_its_class(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(root, {"b/src/main/java/p/A.java": "package p;\nclass A {}\n"})
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    b_classes = stage.build.modules[1].classes
    (b_classes / "p").mkdir(parents=True)
    (b_classes / "p" / "A.class").write_bytes(b"")
    rules = [_rule("EI_EXPOSE_REP", "MALICIOUS_CODE")]
    runner = _FakeCommandRunner(_log(rules, [_result("EI_EXPOSE_REP", 0, "p/A.java", 2)]))
    result = _run(tmp_path, root, runner, stage=stage)
    assert _rows(result)[0][1] == "b/src/main/java/p/A.java"
    assert "two modules hold" not in result.message
    a_classes = stage.build.modules[0].classes
    (a_classes / "p").mkdir(parents=True)
    (a_classes / "p" / "A.class").write_bytes(b"")
    both = _run(tmp_path, root, runner, stage=stage)
    assert _rows(both)[0][1] == "a/src/main/java/p/A.java"
    assert "1 finding(s) are in a file that two modules hold at one path and both compiled" in both.message


def test_a_file_in_a_folder_other_than_its_package_is_found_by_its_package_line(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(root, {"a/src/main/java/q/Moved.java": "// header\npackage q.inner;\nclass Moved {}\n"})
    _write(root, {"a/src/main/java/r/Moved.java": "package r.other;\nclass Moved {}\n"})
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    rules = [_rule("EI_EXPOSE_REP", "MALICIOUS_CODE")]
    runner = _FakeCommandRunner(_log(rules, [_result("EI_EXPOSE_REP", 0, "q/inner/Moved.java", 3)]))
    result = _run(tmp_path, root, runner, stage=stage)
    assert _rows(result)[0][1] == "a/src/main/java/q/Moved.java"
    assert "no source file" not in result.message


def test_a_class_too_big_to_analyze_goes_to_the_note_not_to_the_findings(tmp_path: Path) -> None:
    root = _target(tmp_path)
    rules = [_rule("SKIPPED_CLASS_TOO_BIG", "EXPERIMENTAL"), _rule("EI_EXPOSE_REP", "MALICIOUS_CODE")]
    big = _result("SKIPPED_CLASS_TOO_BIG", 0, "p/A.java", None)
    big["locations"][0]["logicalLocations"] = [{"fullyQualifiedName": "p.A", "kind": "type"}]
    results = [big, _result("EI_EXPOSE_REP", 1, "p/A.java", 2)]
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    result = _run(tmp_path, root, _FakeCommandRunner(_log(rules, results)), stage=stage)
    assert [row[0] for row in _rows(result)] == ["spotbugs.malicious_code.EI_EXPOSE_REP"]
    assert "It skipped 1 class(es) too big to analyze, so they have no finding: p.A." in result.message


def test_the_skip_setting_must_name_a_category_or_a_pattern_of_the_pinned_tools(tmp_path: Path) -> None:
    root = _target(tmp_path)
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    runner = _FakeCommandRunner(_log([], []))
    result = _run(tmp_path, root, runner, raw={"spotbugs_skip": ["EI_EXPOSE_REPP", "STYLE"]}, stage=stage)
    assert result.status is base.RunnerStatus.FAILED
    assert "names EI_EXPOSE_REPP, which is neither a SpotBugs category nor a bug pattern" in result.message
    assert runner.calls == []
    no_build = _run(tmp_path, root, runner, raw={"spotbugs_skip": ["EI_EXPOSE_REPP"]})
    assert no_build.status is base.RunnerStatus.SKIPPED
    patterns = spotbugs.known_patterns()
    assert len(patterns) == 662 and patterns["EI_EXPOSE_REP"] == "MALICIOUS_CODE"
    assert patterns["SQL_INJECTION_JDBC"] == "SECURITY"


def test_note_categories_and_the_scope_apply(tmp_path: Path) -> None:
    root = _target(tmp_path)
    rules = [_rule("EI_EXPOSE_REP", "MALICIOUS_CODE"), _rule("DLS_DEAD_LOCAL_STORE", "STYLE")]
    results = [_result("EI_EXPOSE_REP", 0, "p/A.java", 3), _result("DLS_DEAD_LOCAL_STORE", 1, "q/B.java", 3)]
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    scope = scan_scope.ScanScope(exclude_paths=("b",))
    result = _run(
        tmp_path, root, _FakeCommandRunner(_log(rules, results)), raw={"note_categories": []}, stage=stage,
        scope=scope,
    )
    assert _rows(result) == [("spotbugs.malicious_code.EI_EXPOSE_REP", "a/src/main/java/p/A.java", 3, "warning")]
    assert "omitted 1 finding(s) in files out of the scan scope" in result.message


def test_missing_classes_and_analysis_errors_are_named_and_the_run_is_kept(tmp_path: Path) -> None:
    root = _target(tmp_path)
    notifications = [
        {"descriptor": {"id": "spotbugs-missing-classes"}, "level": "error",
         "message": {"text": "Classes needed for analysis were missing: [org.lib.Foo, <bottom>, org.lib.Bar]"}},
    ]
    errors = [{"descriptor": {"id": "spotbugs-error-1"}, "level": "error", "message": {"text": "A detector failed"}}]
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    result = _run(tmp_path, root, _FakeCommandRunner(_log([], [], notifications, errors, exit_code=6)), stage=stage)
    assert result.status is base.RunnerStatus.RAN
    assert "could not find 2 class(es) that the analysis needed" in result.message
    assert "org.lib.Foo, org.lib.Bar" in result.message
    assert "1 analysis error(s), and kept the rest of the run. One error says: A detector failed." in result.message
    # SpotBugs sets bit 4 of its exit code for an analysis error, per its ExitCodes class.
    bare = _run(tmp_path, root, _FakeCommandRunner(_log([], [], exit_code=4)), stage=stage)
    assert ("1 analysis error(s), and kept the rest of the run. One error says: an error that its log does not"
            " describe.") in bare.message


def test_a_bad_exit_or_an_unreadable_log_fails_and_a_missing_image_skips(tmp_path: Path) -> None:
    root = _target(tmp_path)
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    crashed = _run(tmp_path, root, _FakeCommandRunner("", exit_code=1, stderr="OutOfMemoryError"), stage=stage)
    assert crashed.status is base.RunnerStatus.FAILED and "OutOfMemoryError" not in crashed.message
    assert "exited with status" in crashed.message
    unreadable = _run(tmp_path, root, _FakeCommandRunner("not json"), stage=stage)
    assert unreadable.status is base.RunnerStatus.FAILED
    assert "no SARIF report that ForePass can read" in unreadable.message
    missing = _run(
        tmp_path, root, _FakeCommandRunner("", exit_code=125, stderr="Unable to find image 'x' locally"), stage=stage
    )
    assert missing.status is base.RunnerStatus.SKIPPED and "containers/spotbugs/build.sh" in missing.message


def test_no_build_or_no_compiled_module_skips(tmp_path: Path) -> None:
    root = _target(tmp_path)
    assert "no Java build ran" in _run(tmp_path, root, _FakeCommandRunner()).message
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    stage.build = java_build.JavaBuild(
        path="forepass", status=base.RunnerStatus.FAILED, message="failed", modules=stage.build.modules[2:],
        workdir=stage.build.workdir,
    )
    runner = _FakeCommandRunner()
    result = _run(tmp_path, root, runner, stage=stage)
    assert result.status is base.RunnerStatus.SKIPPED and "the Java build compiled no module" in result.message
    assert runner.calls == []


def test_the_settings_pass_to_spotbugs_and_are_checked(tmp_path: Path) -> None:
    root = _target(tmp_path)
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    runner = _FakeCommandRunner(_log([], []))
    raw = {"spotbugs_skip": ["MALICIOUS_CODE", "CT_CONSTRUCTOR_THROW"], "spotbugs_threshold": "low",
           "spotbugs_effort": "max"}
    result = _run(tmp_path, root, runner, raw=raw, stage=stage)
    call = runner.calls[0]
    assert "-low" in call and "-effort:max" in call
    assert call[call.index("-exclude") + 1] == "/forepass-inputs/spotbugs-skip.xml"
    assert '<Bug category="MALICIOUS_CODE"/>' in runner.inputs["spotbugs-skip.xml"]
    assert '<Bug pattern="CT_CONSTRUCTOR_THROW"/>' in runner.inputs["spotbugs-skip.xml"]
    assert "omitting MALICIOUS_CODE, CT_CONSTRUCTOR_THROW" in result.message
    bad = (("spotbugs_skip", ["ei_expose_rep"]), ("spotbugs_threshold", "none"), ("spotbugs_effort", "less"))
    for key, value in bad:
        with pytest.raises(ForePassError, match=key):
            getattr(Configuration(raw={key: value}), key)()
        with pytest.raises(ForePassError, match=key):
            configuration.merge_layers([(configuration.Layer.TARGET, {key: value})])
    unread = _run(tmp_path, root, runner, raw={"spotbugs_effort": "less"}, stage=stage)
    assert unread.status is base.RunnerStatus.SKIPPED


def test_a_strict_inline_mode_says_that_spotbugs_still_honors_its_annotations(tmp_path: Path) -> None:
    root = _target(tmp_path)
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    result = _run(tmp_path, root, _FakeCommandRunner(_log([], [])), mode="never", stage=stage)
    assert "SpotBugs still honors each @SuppressFBWarnings annotation in this inline mode" in result.message


def test_the_category_table_covers_each_spotbugs_category() -> None:
    assert {name.lower() for name in configuration.SPOTBUGS_CATEGORY_NAMES} == set(categories.SPOTBUGS_CATEGORIES)
    assert set(categories.SPOTBUGS_CATEGORIES.values()) <= set(categories.CATEGORY_NAMES)
    assert set(categories.SPOTBUGS_PATTERN_CATEGORIES.values()) <= set(categories.CATEGORY_NAMES)
    assert categories.SPOTBUGS_NOT_DEFECTS <= set(spotbugs.known_patterns())


def test_pmd_and_spotbugs_findings_of_one_issue_merge_at_one_line() -> None:
    def key(rule_id: str) -> str:
        return core._normalized_rule(rule_id)

    assert key("pmd.errorprone.EqualsNull") == key("spotbugs.correctness.EC_NULL_ARG")
    assert key("pmd.errorprone.CloseResource") == key("spotbugs.bad_practice.OS_OPEN_STREAM")
    assert key("spotbugs.experimental.OBL_UNSATISFIED_OBLIGATION") == key("spotbugs.bad_practice.OS_OPEN_STREAM")
    assert categories.twin_key("pmd.errorprone.EqualsNull") == categories.twin_key("spotbugs.correctness.EC_NULL_ARG")
    assert categories.twin_key("pmd.errorprone.CloseResource") != categories.twin_key(
        "spotbugs.bad_practice.OS_OPEN_STREAM"
    )
    category_map = categories.CategoryMap()
    for rule_id, group in categories.SAME_ISSUE_RULES.items():
        if not group.startswith("java-"):
            continue
        tool = rule_id.split(".")[0]
        peers = {
            category_map.category_of(other.split(".")[0], other)
            for other, peer in categories.SAME_ISSUE_RULES.items()
            if peer == group
        }
        assert len(peers) == 1, f"{group} spans categories {peers}"
        assert category_map.category_of(tool, rule_id) is not None


@pytest.mark.parametrize(("release", "home"), [(None, "/opt/java/openjdk"), ("17", "/opt/java/openjdk"),
                                               ("21", "/opt/java/openjdk"), ("25", "/opt/java/jdk25")])
def test_spotbugs_runs_on_jdk_25_when_a_module_compiles_for_java_22_to_25(
    tmp_path: Path, release: str | None, home: str
) -> None:
    # SpotBugs reads the platform's classes from its own JDK, and one run reads every module (#476).
    root = _target(tmp_path)
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    first, second, failed = stage.build.modules
    stage.build = dataclasses.replace(
        stage.build, modules=(dataclasses.replace(first, release="17"), dataclasses.replace(second, release=release),
                              failed)
    )
    runner = _FakeCommandRunner(_log([], []))
    _run(tmp_path, root, runner, stage=stage)
    assert f"JAVA_HOME={home}" in runner.calls[0]
