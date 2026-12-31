# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2c9f7d41-8b3e-4a65-b1d0-6e5a3c8f2947
# Created: 2026

# COMPONENT: ForePassErrorProneRunnerTests
# PURPOSE: Tests the Error Prone runner: its jobs, the NullAway trigger, the diagnostics it reads, rows, and levels.
# RELATES: [[ForePassErrorProneRunner]] [[ForePassCategories]] [[ForePassJavaBuild]]
# FLOW: pytest -> planted jobs and builds -> ErrorProneRunner with a fake container -> results
# SECURITY: Writes only under pytest's temporary folder. The canned diagnostics have the shape of ForePassJavac's.

import dataclasses
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories, core
from forepass.runners import base, scan_scope, suppression_comments
from forepass.runners.code_security import errorprone, java_build

_LOCK = tool_lock.loads(
    '[tools.errorprone]\nversion = "2.54.0"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/errorprone:2.54.0-jdk25"\n'
)
_PLUGIN = errorprone.plugin_argument((), errorprone.NullAwayPlan((), ""), True)


def _diagnostic(code: str, file: str, line: int, message: str, kind: str = "WARNING") -> dict:
    return {"kind": kind, "code": code, "file": file, "line": line, "column": 3, "message": message}


def _ep(check: str, file: str, line: int, text: str = "Something is off") -> dict:
    return _diagnostic(
        "compiler.warn.error.prone", file, line,
        f"[{check}] {text}\n    (see https://errorprone.info/bugpattern/{check})\n  Did you mean 'x()'?",
    )


class _FakeCommandRunner:
    """Writes canned diagnostics into each job folder that the container would fill, and records the jobs."""

    def __init__(self, diagnostics: Sequence[Sequence[dict]] = (), statuses: Sequence[str] = (), exit_code: int = 0,
                 stderr: str = "") -> None:
        self._diagnostics = list(diagnostics)
        self._statuses = list(statuses)
        self._exit_code = exit_code
        self._stderr = stderr
        self.calls: list[list[str]] = []
        self.jobs: list[tuple[list[str], list[str]]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        jobs_dir = Path(next(item.split(":")[0] for item in args if item.endswith(":/jobs:rw")))
        for index, folder in enumerate(sorted(jobs_dir.iterdir(), key=lambda path: int(path.name))):
            self.jobs.append((
                [item for item in (folder / "options").read_text(encoding="utf-8").split("\0") if item],
                [item for item in (folder / "sources").read_text(encoding="utf-8").split("\0") if item],
            ))
            lines = self._diagnostics[index] if index < len(self._diagnostics) else []
            (folder / "diagnostics.jsonl").write_text("".join(json.dumps(item) + "\n" for item in lines))
            status = self._statuses[index] if index < len(self._statuses) else "ok"
            if status:
                (folder / "status").write_text(status + "\n")
        return process.CommandResult(exit_code=self._exit_code, stdout="", stderr=self._stderr)


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class _FakeStage:
    """Stands in for the Java build stage: module a has a recorded javac call, module b has none."""

    def __init__(self, workdir: Path, files: dict[str, str] | None = None) -> None:
        _write(workdir / "src", files or {
            "a/src/main/java/p/A.java": "package p;\nclass A {\n  int f() { return 1; }\n}\n",
            "b/src/main/java/q/B.java": "package q;\nclass B {\n  int g() { return 2; }\n}\n",
        })
        jar = workdir / "m2" / "lib.jar"
        jar.parent.mkdir(parents=True, exist_ok=True)
        jar.write_text("jar")
        a_classes = workdir / "src" / "a" / "target" / "classes"
        b_classes = workdir / "src" / "b" / "target" / "classes"
        for folder in (a_classes, b_classes):
            folder.mkdir(parents=True, exist_ok=True)
        record = (
            "-d", "/work/src/a/target/classes", "-classpath", "/work/src/a/target/classes:/work/m2/lib.jar",
            "-processorpath", "/work/m2/proc.jar", "-source", "17", "-target", "17", "-encoding", "UTF-8",
            "/work/src/a/src/main/java/p/A.java",
        )
        module_a = java_build.JavaModule(
            folder="a", classes=a_classes, classpath=(jar,), sources=("a/src/main/java",), release="17",
            javac=(record,),
        )
        module_b = java_build.JavaModule(
            folder="b", classes=b_classes, classpath=(jar, a_classes),
            sources=("b/src/main/java", "b/target/generated-sources/annotations"), release="1.8",
        )
        failed = java_build.JavaModule(folder="c", classes=None, reason="a dependency is missing")
        self.build = java_build.JavaBuild(
            path="forepass", status=base.RunnerStatus.RAN, message="built", modules=(module_a, module_b, failed),
            workdir=workdir,
        )

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


def _run(
    tmp_path: Path,
    runner: _FakeCommandRunner,
    raw: dict | None = None,
    mode: str = "always",
    stage: object = "default",
    scope: scan_scope.ScanScope | None = None,
) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    root = tmp_path / "target"
    root.mkdir(parents=True, exist_ok=True)
    context = base.RunnerContext(
        target_path=root, layout=layout, scope=scope or scan_scope.ScanScope(), inline_suppressions=mode
    )
    build = _FakeStage(tmp_path / "work") if stage == "default" else stage
    return errorprone.ErrorProneRunner(_LOCK, Configuration(raw=raw or {}), runner, build=build).run(context)


def _rows(result: base.RunnerResult) -> list[tuple[str, str, int | None, str]]:
    return [
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"].get("region", {}).get("startLine"), item["level"])
        for item in result.sarif["runs"][0]["results"]
    ]


def test_the_check_list_holds_each_check_of_the_pinned_error_prone() -> None:
    checks = errorprone.known_checks()
    assert len(checks) == 654
    assert sum(check.enabled for check in checks.values()) == 497
    assert checks["BoxedPrimitiveEquality"].names == ("NumericEquality",)
    names = errorprone.suppression_names()
    assert {"ReturnValueIgnored", "NumericEquality", "NullAway", "NullAway.Init", "deprecation", "removal"} <= names
    assert not {name for name, check in checks.items() if not check.suppressible} & names


def test_each_check_has_a_row_and_its_twins_keep_one_category() -> None:
    assert set(errorprone.known_checks()) | {"NullAway"} == set(categories.ERRORPRONE_ROWS)
    category_map = categories.CategoryMap()
    assert categories.errorprone_row("errorprone.MissingSummary") == "T06-17"
    assert categories.errorprone_row("errorprone.EqualsNaN") == "T19-01"
    assert categories.errorprone_row("javac.removal") == "T06-09"
    assert category_map.category_of("errorprone", "errorprone.MissingSummary") == "6"
    by_key: dict[str, set[str | None]] = {}
    for rule_id, key in categories.SAME_ISSUE_RULES.items():
        if not key.startswith("java-"):
            continue
        tool = rule_id.split(".")[0]
        by_key.setdefault(key, set()).add(category_map.category_of(tool, rule_id))
    assert {key: found for key, found in by_key.items() if len(found) > 1} == {}
    assert {f"errorprone.{name}" for name in errorprone.ERROR_CHECKS} <= set(categories.SAME_ISSUE_RULES)


@pytest.mark.parametrize(
    ("value", "release"),
    [("1.8", "8"), ("8", "8"), ("17", "17"), ("1.7", "8"), ("6", "8"), ("25", "25"), ("27", None), ("${x}", None),
     (None, None)],
)
def test_a_pom_release_becomes_a_release_that_the_image_s_javac_takes(value: str | None, release: str | None) -> None:
    assert errorprone.javac_release(value) == release


def test_a_recorded_call_keeps_the_build_s_options_and_takes_the_pass_s_own() -> None:
    module = java_build.JavaModule(folder="", classes=Path("/x"), sources=("src/main/java",))
    args = (
        "-d", "/work/src/target/classes", "-s", "/work/src/target/generated-sources/annotations",
        "-classpath", "/work/src/target/classes:/work/m2/a.jar", "-processorpath",
        "/work/m2/lombok.jar:/work/m2/com/google/errorprone/error_prone_core-2.40.0.jar", "-Werror", "-Xlint:all",
        "-Xplugin:ErrorProne -Xep:NotJavadoc:OFF -XepAllSuggestionsAsWarnings", "-XDcompilePolicy=byfile",
        "-Amapstruct.defaultComponentModel=spring", "-parameters", "--release", "17", "-Xmaxwarns", "5",
        "/work/src/src/main/java/p/A.java",
    )
    job = errorprone.recorded_job(module, args, 3, _PLUGIN, True)
    options = list(job.options)
    assert job.sources == ("/work/src/src/main/java/p/A.java",)
    assert options[options.index("-d") + 1] == "/jobs/3/classes"
    assert options[options.index("-s") + 1] == "/jobs/3/generated"
    assert options.count("-d") == options.count("-s") == 1
    processors = options[options.index("-processorpath") + 1].split(":")
    assert processors == [*errorprone.PLUGIN_PATH, "/work/m2/lombok.jar"]
    assert {"-Werror", "-Xlint:all", "-XDcompilePolicy=byfile"}.isdisjoint(options)
    assert {"-XDcompilePolicy=simple", "-Xlint:deprecation", "-Amapstruct.defaultComponentModel=spring",
            "-parameters"} <= set(options)
    assert options[options.index("-Xmaxwarns") + 1] == "100000"
    assert options[options.index("--release") + 1] == "17"
    assert [item for item in options if item.startswith("-Xplugin:")] == [_PLUGIN]
    newer = errorprone.recorded_job(module, ("-source", "1.7", "-target", "27", "/w/A.java"), 0, _PLUGIN, True)
    assert "-target" not in newer.options and newer.options[newer.options.index("-source") + 1] == "8"
    # A target of 22 to 25 compiles on JDK 25, and an older one on JDK 21 (#476).
    on25 = errorprone.recorded_job(module, ("-source", "8", "-target", "25", "/w/A.java"), 0, _PLUGIN, True)
    assert on25.jdk == 25 and on25.options[on25.options.index("-target") + 1] == "25"
    assert errorprone.recorded_job(module, ("--release", "21", "/w/A.java"), 0, _PLUGIN, True).jdk == 21


def test_the_target_s_own_flags_add_checks_and_name_nullaway_s_packages_and_its_off_flags_are_named() -> None:
    call = (
        "-Xplugin:ErrorProne -Xep:MissingSummary:OFF -Xep:WildcardImport:WARN -Xep:SystemOut -Xep:NoSuchCheck"
        " -Xep:ReturnValueIgnored:WARN -Xep:YodaCondition -Xep:YodaCondition:OFF -Xep:NullAway:ERROR"
        " -XepOpt:NullAway:AnnotatedPackages=org.example,bad^name -XepOpt:NullAway:OnlyNullMarked=true"
        " -XepExcludedPaths:.*/gen/.* -XepDisableAllChecks -XepAllErrorsAsWarnings"
        " -XepOpt:NullAway:UnannotatedSubPackages=org.example.legacy",
        "/w/A.java",
    )
    module = java_build.JavaModule(folder="", classes=Path("/x"), javac=(call,))
    flags = errorprone.target_flags([module])
    assert flags.on == ("SystemOut", "WildcardImport")
    assert flags.off == ("MissingSummary", "YodaCondition")
    assert flags.annotated_packages == ("org.example",) and flags.only_null_marked
    assert flags.dropped == ("-XepDisableAllChecks", "-XepExcludedPaths", "-XepOpt:NullAway:UnannotatedSubPackages")
    plan = errorprone.nullaway_plan([], None, flags)
    assert plan.flags == ("-XepOpt:NullAway:AnnotatedPackages=org.example", "-XepOpt:NullAway:OnlyNullMarked=true")
    assert errorprone.nullaway_plan([], ("org.other",), flags).flags == (
        "-XepOpt:NullAway:AnnotatedPackages=org.other",
    )
    plugin = errorprone.plugin_argument(("SystemOut",), plan, True, flags.on)
    assert plugin.index("-Xep:SystemOut:WARN") < plugin.index("-Xep:SystemOut:OFF")


def test_javac_s_processor_discovery_is_kept_when_the_build_names_no_processor_path() -> None:
    module = java_build.JavaModule(folder="", classes=Path("/x"))
    found = errorprone.recorded_job(module, ("-classpath", "/w/a.jar:/w/b.jar", "/w/A.java"), 0, _PLUGIN, True)
    assert found.options[found.options.index("-processorpath") + 1] == ":".join(
        [*errorprone.PLUGIN_PATH, "/w/a.jar", "/w/b.jar"]
    )
    none = errorprone.recorded_job(module, ("-classpath", "/w/a.jar", "-proc:none", "/w/A.java"), 0, _PLUGIN, False)
    assert none.options[none.options.index("-processorpath") + 1] == ":".join(errorprone.PLUGIN_PATH)
    assert "-Xlint:-deprecation" in none.options


def test_the_plugin_argument_follows_the_skip_setting_nullaway_and_the_inline_mode() -> None:
    plan = errorprone.NullAwayPlan(("-XepOpt:NullAway:OnlyNullMarked=true",), "on")
    honored = errorprone.plugin_argument(("MissingSummary",), plan, True)
    assert "-Xep:MissingSummary:OFF" in honored and "-XepOpt:NullAway:OnlyNullMarked=true" in honored
    assert "-XepIgnoreSuppressionAnnotations" not in honored and "-XepAllErrorsAsWarnings" in honored
    strict = errorprone.plugin_argument(("NullAway", "deprecation"), plan, False)
    assert "-XepIgnoreSuppressionAnnotations" in strict and "-Xep:NullAway:OFF" in strict
    assert "OnlyNullMarked" not in strict and "-Xep:deprecation:OFF" not in strict
    assert "-Xep:NullAway:OFF" in errorprone.plugin_argument((), errorprone.NullAwayPlan((), ""), True)


def test_nullaway_runs_on_annotated_code_or_on_the_packages_that_the_setting_names(tmp_path: Path) -> None:
    marked = tmp_path / "Marked.java"
    marked.write_text("package a.b;\nimport org.jspecify.annotations.NullMarked;\n@NullMarked\nclass Marked {}\n")
    nullable = tmp_path / "Nullable.java"
    nullable.write_text("package c.d;\nimport javax.annotation.Nullable;\nclass N { @Nullable String s; }\n")
    qualified = tmp_path / "Qualified.java"
    qualified.write_text("package e;\nclass Q { @org.jetbrains.annotations.Nullable String s; }\n")
    comment = tmp_path / "Comment.java"
    comment.write_text("package f;\n/** Returns {@code @Nullable} values. */\nclass C {}\n")
    assert errorprone.nullaway_plan([marked, nullable], None).flags == ("-XepOpt:NullAway:OnlyNullMarked=true",)
    assert errorprone.nullaway_plan([nullable, qualified, comment], None).flags == (
        "-XepOpt:NullAway:AnnotatedPackages=c.d,e",
    )
    assert not errorprone.nullaway_plan([comment], None).on
    assert errorprone.nullaway_plan([comment], ("org.example",)).flags == (
        "-XepOpt:NullAway:AnnotatedPackages=org.example",
    )


def test_findings_take_their_row_level_and_message_and_generated_code_is_omitted(tmp_path: Path) -> None:
    runner = _FakeCommandRunner([
        [
            _ep("ReturnValueIgnored", "/work/src/a/src/main/java/p/A.java", 3),
            _ep("ReturnValueIgnored", "/work/src/a/src/main/java/p/A.java", 3),
            _ep("EqualsNaN", "/work/src/a/src/main/java/p/A.java", 2),
            _ep("MissingSummary", "/work/src/a/src/main/java/p/A.java", 1),
            _ep("StringSplitter", "/work/src/a/src/main/java/p/A.java", 2,
                'String.split("Zq7MarkerSecret91key") has surprising behavior'),
            _diagnostic("compiler.warn.has.been.deprecated", "/work/src/a/src/main/java/p/A.java", 4,
                        "old() in p.Old has been deprecated", "MANDATORY_WARNING"),
            _ep("ReturnValueIgnored", "/work/src/a/target/generated-sources/annotations/p/G.java", 9),
            _ep("ReturnValueIgnored", "/jobs/0/generated/p/H.java", 9),
            _diagnostic("compiler.warn.proc.messager", "/work/src/a/src/main/java/p/A.java", 1, "a note"),
        ],
        [_ep("ReferenceEquality", "/work/src/b/src/main/java/q/B.java", 3)],
    ])
    result = _run(tmp_path, runner)
    assert result.status is base.RunnerStatus.RAN, result.message
    assert sorted(_rows(result)) == [
        ("errorprone.EqualsNaN", "a/src/main/java/p/A.java", 2, "error"),
        ("errorprone.MissingSummary", "a/src/main/java/p/A.java", 1, "note"),
        ("errorprone.ReferenceEquality", "b/src/main/java/q/B.java", 3, "note"),
        ("errorprone.ReturnValueIgnored", "a/src/main/java/p/A.java", 3, "warning"),
        ("errorprone.StringSplitter", "a/src/main/java/p/A.java", 2, "warning"),
        ("javac.deprecation", "a/src/main/java/p/A.java", 4, "note"),
    ]
    results = result.sarif["runs"][0]["results"]
    messages = {item["ruleId"]: item["message"]["text"] for item in results}
    assert messages["errorprone.ReturnValueIgnored"] == "Something is off. Error Prone check ReturnValueIgnored."
    assert "Zq7Marker" not in json.dumps(result.sarif) and '"[string]"' in messages["errorprone.StringSplitter"]
    assert messages["javac.deprecation"] == "old() in p.Old has been deprecated. javac lint deprecation."
    rows = {item["ruleId"]: item["properties"]["forepass/row"] for item in results}
    assert rows["errorprone.MissingSummary"] == "T06-17" and rows["javac.deprecation"] == "T06-09"
    assert "omitted 2 finding(s) in generated code" in result.message
    assert "1 module(s) had no record" in result.message and "1 module(s) did not compile" in result.message


def test_each_module_becomes_a_job_from_its_record_or_its_source_folders(tmp_path: Path) -> None:
    runner = _FakeCommandRunner()
    _run(tmp_path, runner)
    (recorded, recorded_sources), (fallback, fallback_sources) = runner.jobs
    assert recorded_sources == ["/work/src/a/src/main/java/p/A.java"]
    assert recorded[recorded.index("-source") + 1] == "17"
    assert fallback_sources == ["/work/src/b/src/main/java/q/B.java"]
    assert fallback[fallback.index("--release") + 1] == "8"
    assert fallback[fallback.index("-classpath") + 1] == (
        "/work/src/b/target/classes:/work/m2/lib.jar:/work/src/a/target/classes"
    )
    argv = runner.calls[0]
    assert argv[argv.index("--network") + 1] == "none"
    assert any(item.endswith(":/work:ro") for item in argv) and argv[-2:] == ["/jobs/0", "/jobs/1"]
    assert not (tmp_path / "out" / "run-1" / "scratch" / "errorprone").exists()


def test_compile_errors_crashes_and_a_pass_that_read_nothing_are_named(tmp_path: Path) -> None:
    error = _diagnostic("compiler.err.cant.resolve", "/work/src/a/src/main/java/p/A.java", 2,
                        'cannot find symbol "Zq7MarkerSecret92key"', "ERROR")
    runner = _FakeCommandRunner([[error], []], ["errors", "crash java.lang.IllegalStateException: Zq7Marker boom"])
    result = _run(tmp_path, runner)
    assert result.status is base.RunnerStatus.RAN
    # Neither javac's text nor the exception's reaches the report, since each can quote the target (#513).
    assert "compile errors in 1 module(s)" in result.message
    assert "/a: javac error compiler.err.cant.resolve in a/src/main/java/p/A.java at line 2" in result.message
    assert "failed in 1 module(s). It failed in /b: it stopped with java.lang.IllegalStateException." in result.message
    assert "Zq7Marker" not in result.message and "boom" not in result.message
    nothing = _run(tmp_path / "n", _FakeCommandRunner([], ["crash x", ""]))
    assert nothing.status is base.RunnerStatus.FAILED
    assert "wrote no status for 1 job(s)" in nothing.message


def test_an_invalid_block_tag_that_the_javadoc_plugin_declares_is_omitted(tmp_path: Path) -> None:
    pom = (
        "<project><build><plugins><plugin><artifactId>maven-javadoc-plugin</artifactId><configuration><tags>"
        "<tag><name>noextend</name><placement>a</placement></tag></tags></configuration></plugin></plugins>"
        "</build></project>"
    )
    stage = _FakeStage(tmp_path / "work", {"a/pom.xml": pom, "a/src/main/java/p/A.java": "package p;\nclass A {}\n",
                                            "b/src/main/java/q/B.java": "package q;\nclass B {}\n"})
    assert errorprone.declared_javadoc_tags(tmp_path / "work") == {"noextend"}
    runner = _FakeCommandRunner([[
        _ep("InvalidBlockTag", "/work/src/a/src/main/java/p/A.java", 1, "Tag name `noextend` is unknown."),
        _ep("InvalidBlockTag", "/work/src/a/src/main/java/p/A.java", 2, "Tag name `returns` is unknown."),
    ]])
    result = _run(tmp_path, runner, stage=stage)
    assert [rule for rule, _, line, _ in _rows(result)] == ["errorprone.InvalidBlockTag"]
    assert "omitted 1 InvalidBlockTag finding(s)" in result.message


def test_the_settings_are_checked_and_a_target_s_own_flags_are_named(tmp_path: Path) -> None:
    unknown = _run(tmp_path, _FakeCommandRunner(), {"errorprone_skip": ["NoSuchCheck"]})
    assert unknown.status is base.RunnerStatus.FAILED and "NoSuchCheck" in unknown.message
    with pytest.raises(ForePassError):
        Configuration(raw={"errorprone_skip": ["bad name!"]}).errorprone_skip()
    with pytest.raises(ForePassError):
        Configuration(raw={"nullaway_annotated_packages": []}).nullaway_annotated_packages()
    assert Configuration(raw={"nullaway_annotated_packages": ["org.example"]}).nullaway_annotated_packages() == (
        "org.example",
    )
    runner = _FakeCommandRunner()
    stage = _FakeStage(tmp_path / "w2")
    module = stage.build.modules[0]
    record = (*module.javac[0][:-1], "-Xplugin:ErrorProne -Xep:MissingSummary:OFF", module.javac[0][-1])
    stage.build = java_build.JavaBuild(
        path="forepass", status=base.RunnerStatus.RAN, message="built",
        modules=(java_build.JavaModule(module.folder, module.classes, module.classpath, module.sources,
                                       module.release, "", True, (record,)),), workdir=stage.build.workdir,
    )
    result = _run(tmp_path / "s", runner, {"errorprone_skip": ["UnusedVariable"]}, mode="never", stage=stage)
    plugin = next(item for item in runner.jobs[0][0] if item.startswith("-Xplugin:"))
    assert "-Xep:UnusedVariable:OFF" in plugin and "-XepIgnoreSuppressionAnnotations" in plugin
    assert "disable 1 check(s), such as MissingSummary" in result.message
    assert "ignored each @SuppressWarnings annotation" in result.message


def test_no_build_a_missing_image_and_a_bad_exit_are_reported(tmp_path: Path) -> None:
    assert _run(tmp_path, _FakeCommandRunner(), stage=None).status is base.RunnerStatus.SKIPPED
    missing = _run(tmp_path / "m", _FakeCommandRunner(exit_code=125, stderr="Unable to find image"))
    assert missing.status is base.RunnerStatus.SKIPPED and "containers/errorprone/build.sh" in missing.message
    bad = _run(tmp_path / "b", _FakeCommandRunner(exit_code=1, stderr="java.lang.OutOfMemoryError"))
    assert bad.status is base.RunnerStatus.FAILED and "OutOfMemoryError" not in bad.message
    assert "exited with status" in bad.message


def test_the_note_categories_and_the_scope_apply(tmp_path: Path) -> None:
    runner = _FakeCommandRunner([[_ep("MissingSummary", "/work/src/a/src/main/java/p/A.java", 1)],
                                 [_ep("MissingSummary", "/work/src/b/src/main/java/q/B.java", 1)]])
    scope = scan_scope.ScanScope(exclude_paths=("b",))
    result = _run(tmp_path, runner, {"note_categories": ["8"]}, scope=scope)
    assert _rows(result) == [("errorprone.MissingSummary", "a/src/main/java/p/A.java", 1, "warning")]
    assert "omitted 1 finding(s) in files out of the scan scope" in result.message


def test_error_prone_pmd_and_spotbugs_findings_of_one_issue_merge_at_one_line() -> None:
    nan = [
        {"tool": "errorprone", "ruleId": "errorprone.EqualsNaN"},
        {"tool": "pmd", "ruleId": "pmd.errorprone.ComparisonWithNaN"},
        {"tool": "spotbugs", "ruleId": "spotbugs.correctness.FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER"},
    ]
    keys = {categories.same_issue_key(item["ruleId"]) for item in nan}
    assert keys == {"java-nan-comparison"}
    assert categories.twin_key("errorprone.EqualsIncompatibleType") == "errorprone.EqualsIncompatibleType"
    assert categories.same_issue_key("errorprone.EqualsIncompatibleType") == "java-equals-unrelated-types"
    assert categories.twin_key("errorprone.InfiniteRecursion") == "java-infinite-recursion"
    assert core is not None


def test_the_suppression_finder_counts_the_names_that_the_javac_pass_honors() -> None:
    lines = [
        '@SuppressWarnings("ReturnValueIgnored") // the result is a cache warm-up',
        '@SuppressWarnings("NumericEquality")',
        '@SuppressWarnings("NullAway.Init")',
        '@SuppressWarnings("deprecation")',
        '@SuppressWarnings("unchecked")',
        '@SuppressWarnings("rawtypes")',
    ]
    hits = suppression_comments.scan_lines(lines, java=True)
    assert [(hit.tool, hit.line, hit.has_reason) for hit in hits] == [
        ("java", 1, True), ("java", 2, False), ("java", 3, False), ("java", 4, False),
    ]


def test_the_finder_counts_the_pass_s_values_only_where_the_pass_compiles_by_default(tmp_path: Path) -> None:
    root = tmp_path / "target"
    annotated = '@SuppressWarnings("ReferenceEquality")\nclass X {}\n'
    _write(root, {
        "a/src/main/java/p/A.java": annotated,
        "a/src/test/java/p/T.java": annotated,
        "b/src/main/java/q/B.java": '@SuppressWarnings("PMD.UnusedPrivateField")\nclass B {}\n',
        "b/src/test/java/q/U.java": '@SuppressWarnings("deprecation")\nclass U {}\n',
    })
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=root, layout=layout)
    stage = _FakeStage(tmp_path / "work")

    def found(raw: dict, build: object) -> tuple[list[str], str]:
        result = suppression_comments.SuppressionCommentRunner(Configuration(raw=raw), build).run(context)
        uris = sorted(item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                      for item in result.sarif["runs"][0]["results"])
        return uris, result.message

    honored, message = found({}, stage)
    assert honored == ["a/src/main/java/p/A.java", "b/src/main/java/q/B.java"]
    assert "skipped 2 @SuppressWarnings annotation(s)" in message
    everywhere, message = found({"errorprone_suppressions": "everywhere"}, stage)
    assert len(everywhere) == 4 and "skipped" not in message
    assert found({}, None)[0] == ["b/src/main/java/q/B.java"]
    with pytest.raises(ForePassError):
        Configuration(raw={"errorprone_suppressions": "sometimes"}).errorprone_suppressions()


def test_jobs_of_java_22_to_25_run_in_a_container_of_their_own_on_jdk_25(tmp_path: Path) -> None:
    # The driver runs the javac of its own JVM, so each JDK needs its own container (#476).
    stage = _FakeStage(tmp_path / "work")
    first, second, failed = stage.build.modules
    stage.build = dataclasses.replace(stage.build, modules=(first, dataclasses.replace(second, release="25"), failed))
    runner = _FakeCommandRunner()
    result = _run(tmp_path, runner, stage=stage)
    assert len(runner.calls) == 2, result.message
    homes = [next(item for item in call if item.startswith("JAVA_HOME=")) for call in runner.calls]
    assert homes == ["JAVA_HOME=/opt/java/openjdk", "JAVA_HOME=/opt/java/jdk25"]
    assert runner.calls[0][-1] == "/jobs/0" and runner.calls[1][-1] == "/jobs/1"
    assert "1 module(s) compile for Java 22 to 25, so the pass compiled them on JDK 25" in result.message


def test_jobs_of_java_21_and_older_share_one_container_on_jdk_21(tmp_path: Path) -> None:
    runner = _FakeCommandRunner()
    result = _run(tmp_path, runner)
    assert len(runner.calls) == 1 and "JAVA_HOME=/opt/java/openjdk" in runner.calls[0]
    assert "on JDK 25" not in result.message


def test_a_module_with_a_broken_diagnostic_line_or_a_crash_is_not_checked(tmp_path: Path) -> None:
    class _Broken(_FakeCommandRunner):
        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            done = super().run(args, timeout=timeout)
            jobs_dir = Path(next(item.split(":")[0] for item in args if item.endswith(":/jobs:rw")))
            with (jobs_dir / "0" / "diagnostics.jsonl").open("a", encoding="utf-8") as handle:
                handle.write('{"kind": "WARN\n')
            return done

    def roots(result: base.RunnerResult) -> set[str]:
        return {path.split("/")[0] for path in result.unchecked_paths}

    clean = roots(_run(tmp_path / "clean", _FakeCommandRunner([[], []], ["ok", "ok"])))
    # One line of the first module's record is unreadable, so its earlier findings do not count as fixed.
    broken = _run(tmp_path / "broken", _Broken([[], []], ["ok", "ok"]))
    assert broken.status is base.RunnerStatus.RAN
    assert roots(broken) - clean == {"a"}
    # The second module's pass crashed, so it is not checked either.
    crashed = _run(tmp_path / "crashed", _FakeCommandRunner([[], []], ["ok", "crash java.lang.IllegalStateException"]))
    assert roots(crashed) - clean == {"b"}
