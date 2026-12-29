# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 3293846d-c101-4938-bf0c-a12e21b97f93
# Created: 2026

# COMPONENT: ForePassPmdRunnerTests
# PURPOSE: Tests the PMD runner: its rule set, the files it reads, the classpath, the report, and the categories.
# RELATES: [[ForePassPmdRunner]] [[ForePassCategories]] [[ForePassJavaBuild]]
# FLOW: pytest -> planted targets -> PmdRunner with a fake container -> results
# SECURITY: Writes only under pytest's temporary folder. The canned reports have the shape of PMD 7.30.0's JSON.

import dataclasses
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import java_build, pmd

_LOCK = tool_lock.loads(
    '[tools.pmd]\nversion = "7.30.0"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/pmd:7.30.0-jdk25"\n'
)
_NS = {"r": "http://pmd.sourceforge.net/ruleset/2.0.0"}
_ROWS = re.compile(r"^T(0[1-9]|1[0-9])-\d\d$")


def _violation(rule: str, category: str, line: int, **extra: object) -> dict:
    return {
        "beginline": line,
        "begincolumn": 1,
        "endline": line,
        "endcolumn": 2,
        "description": f"The {rule} message.",
        "rule": rule,
        "ruleset": "Error Prone",
        "priority": 3,
        "externalInfoUrl": f"https://docs.pmd-code.org/snapshot/pmd_rules_java_{category}.html#{rule.lower()}",
        **extra,
    }


def _report(files: dict | None = None, suppressed: dict | None = None, errors: list | None = None, **extra) -> str:
    return json.dumps({
        "formatVersion": 0,
        "pmdVersion": "7.30.0",
        "files": [{"filename": name, "violations": items} for name, items in (files or {}).items()],
        "suppressedViolations": [{"filename": name, "violations": items} for name, items in (suppressed or {}).items()],
        "processingErrors": errors or [],
        "configurationErrors": extra.get("configuration", []),
    })


class _FakeCommandRunner:
    """Records the scan inputs that PMD would read, and returns a canned report."""

    def __init__(self, stdout: str = "", exit_code: int = 4, stderr: str = "") -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self.calls: list[list[str]] = []
        self.inputs: dict[str, str] = {}

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        folder = next(item.split(":")[0] for item in args if item.endswith(":/forepass-inputs:ro"))
        self.inputs = {path.name: path.read_text(encoding="utf-8") for path in Path(folder).iterdir() if path.is_file()}
        return self._result


class _FakeStage:
    """Stands in for the Java build stage, with one compiled module."""

    def __init__(self, workdir: Path) -> None:
        classes = workdir / "src" / "target" / "classes"
        classes.mkdir(parents=True)
        jar = workdir / "m2" / "lib.jar"
        jar.parent.mkdir(parents=True)
        jar.write_text("jar")
        module = java_build.JavaModule(folder="", classes=classes, classpath=(jar, classes))
        self.build = java_build.JavaBuild(
            path="forepass", status=base.RunnerStatus.RAN, message="built", modules=(module,), workdir=workdir
        )

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _run(
    tmp_path: Path,
    root: Path,
    runner: _FakeCommandRunner,
    raw: dict | None = None,
    mode: str = "always",
    stage: object = None,
) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(
        target_path=root, layout=layout, scope=scan_scope.ScanScope(), inline_suppressions=mode
    )
    return pmd.PmdRunner(_LOCK, Configuration(raw=raw or {}), runner, build=stage).run(context)


def _rows(result: base.RunnerResult) -> list[tuple[str, str, int, str]]:
    return [
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"], item["level"])
        for item in result.sarif["runs"][0]["results"]
    ]


def test_each_default_rule_has_a_taxonomy_row_and_a_category() -> None:
    category_map = categories.CategoryMap()
    for name, (pmd_category, row) in categories.PMD_RULES.items():
        assert _ROWS.match(row), name
        assert pmd_category in ("errorprone", "multithreading", "security", "performance", "bestpractices"), name
        expected = row[1:3].lstrip("0")
        assert category_map.category_of("pmd", f"pmd.{pmd_category}.{name}") == expected, name
    assert len(categories.PMD_RULES) == 63
    assert category_map.category_of("pmd", "pmd.codestyle.ShortVariable") == "12"
    assert category_map.category_of("pmd", "pmd.performance.UseIndexOfChar") == "8"
    # A default rule's name under another category is an extra rule of that category.
    assert category_map.category_of("pmd", "pmd.design.EmptyCatchBlock") == "12"
    assert pmd.ERROR_RULES <= set(categories.PMD_RULES)


def test_the_rule_set_names_each_default_rule_with_its_properties_and_the_extra_rules() -> None:
    xml = pmd.rule_set(("performance", "bestpractices/SystemPrintln", "errorprone/EmptyCatchBlock"))
    root = ET.fromstring(xml)
    refs = [rule.get("ref") for rule in root.findall("r:rule", _NS)]
    assert "category/java/errorprone.xml/EmptyCatchBlock" in refs
    assert refs.count("category/java/errorprone.xml/EmptyCatchBlock") == 1
    assert "category/java/bestpractices.xml/SystemPrintln" in refs
    performance = next(
        rule for rule in root.findall("r:rule", _NS) if rule.get("ref") == "category/java/performance.xml"
    )
    assert [item.get("name") for item in performance.findall("r:exclude", _NS)] == [
        "UseIOStreamsWithApacheCommonsFileItem"
    ]
    catch = next(rule for rule in root.findall("r:rule", _NS) if rule.get("ref", "").endswith("/EmptyCatchBlock"))
    assert catch.find("r:properties/r:property", _NS).get("value") == "true"
    # Each default rule, the second CloseResource for thread pools, and the probe of thread pools (#509).
    assert len(ET.fromstring(pmd.rule_set()).findall("r:rule", _NS)) == 65


def test_pmd_reads_the_java_files_of_the_scope_without_resource_fixtures(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {
        "src/main/java/p/A.java": "class A {}\n",
        "src/test/java/p/ATest.java": "class ATest {}\n",
        "src/test/resources/project/src/main/java/B.java": "class B {}\n",
        "target/generated-sources/C.java": "class C {}\n",
        "README.md": "# x\n",
    })
    runner = _FakeCommandRunner(_report(), exit_code=0)
    result = _run(tmp_path, root, runner)
    assert result.status is base.RunnerStatus.RAN, result.message
    assert runner.inputs["pmd-files.txt"].splitlines() == [
        "/src/src/main/java/p/A.java", "/src/src/test/java/p/ATest.java"
    ]
    assert "omitted 1 Java file(s) under a resources folder" in result.message
    call = runner.calls[0]
    for argument in ("--network", "none", "--read-only", "--show-suppressed", "--relativize-paths-with"):
        assert argument in call
    assert "--aux-classpath" not in call and "No Java build ran" in result.message


def test_the_report_gives_levels_categories_and_notes(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"src/A.java": "class A {\n  void f() {}\n  int g;\n}\n"})
    report = _report({
        "src/A.java": [
            _violation("BrokenNullCheck", "errorprone", 2),
            _violation("EmptyCatchBlock", "errorprone", 2),
            _violation("UnusedPrivateField", "bestpractices", 3),
            _violation("SystemPrintln", "bestpractices", 3),
        ]
    })
    result = _run(tmp_path, root, _FakeCommandRunner(report))
    assert _rows(result) == [
        ("pmd.errorprone.BrokenNullCheck", "src/A.java", 2, "error"),
        ("pmd.errorprone.EmptyCatchBlock", "src/A.java", 2, "warning"),
        ("pmd.bestpractices.UnusedPrivateField", "src/A.java", 3, "note"),
        ("pmd.bestpractices.SystemPrintln", "src/A.java", 3, "note"),
    ]
    kept = _run(tmp_path, root, _FakeCommandRunner(report), {"note_categories": []})
    assert _rows(kept)[2][3] == "warning"


def test_suppressed_violations_are_honored_only_in_the_default_mode(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"src/A.java": "class A {}\n"})
    report = _report(
        suppressed={
            "src/A.java": [_violation("EmptyCatchBlock", "errorprone", 1, suppressiontype="nopmd", usermsg="x")]
        }
    )
    honored = _run(tmp_path, root, _FakeCommandRunner(report))
    assert _rows(honored) == [] and "honored 1 violation(s)" in honored.message
    for mode in ("forepass", "never"):
        reported = _run(tmp_path, root, _FakeCommandRunner(report), mode=mode)
        assert [row[0] for row in _rows(reported)] == ["pmd.errorprone.EmptyCatchBlock"]
        text = reported.sarif["runs"][0]["results"][0]["message"]["text"]
        assert "NOPMD comment" in text and "reported 1 violation(s)" in reported.message


def test_the_build_s_classpath_goes_to_pmd_in_a_file(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"src/main/java/A.java": "class A {}\n"})
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    runner = _FakeCommandRunner(_report(), exit_code=0)
    result = _run(tmp_path, root, runner, stage=stage)
    call = runner.calls[0]
    assert call[call.index("--aux-classpath") + 1] == "file:/forepass-inputs/pmd-classpath.txt"
    assert runner.inputs["pmd-classpath.txt"].splitlines() == [
        "/work/src/target/classes", "/work/m2/lib.jar", "/opt/java/openjdk/lib/jrt-fs.jar"
    ]
    assert any(item.endswith(":/work:ro") for item in call)
    assert "classpath of 1 built module(s)" in result.message


def test_a_build_that_compiled_no_module_gives_no_classpath_and_says_so(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"src/main/java/A.java": "class A {}\n"})
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    failed = java_build.JavaModule(folder="", classes=None, reason="a plugin failed")
    stage.build = java_build.JavaBuild(
        path="forepass", status=base.RunnerStatus.FAILED, message="failed", modules=(failed,),
        workdir=stage.build.workdir,
    )
    runner = _FakeCommandRunner(_report(), exit_code=0)
    result = _run(tmp_path, root, runner, stage=stage)
    assert "--aux-classpath" not in runner.calls[0]
    assert "The Java build compiled no module." in result.message


def test_a_file_that_does_not_parse_is_named_and_a_bad_exit_fails(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"src/A.java": "class A {\n"})
    errors = [{"filename": "src/A.java", "message": "ParseException"}]
    result = _run(tmp_path, root, _FakeCommandRunner(_report(errors=errors), exit_code=5))
    assert result.status is base.RunnerStatus.RAN and "could not parse 1 file(s): 'src/A.java'" in result.message
    assert result.unchecked_paths == frozenset({"src/A.java"})
    failed = _run(tmp_path, root, _FakeCommandRunner("", exit_code=2, stderr="Invalid auxiliary classpath"))
    assert failed.status is base.RunnerStatus.FAILED and "Invalid auxiliary classpath" not in failed.message
    assert "exited with status 2" in failed.message
    unknown_rule = _run(tmp_path, root, _FakeCommandRunner("", exit_code=1, stderr="Unable to find rule 'Foo'"))
    assert unknown_rule.status is base.RunnerStatus.FAILED and "Unable to find rule" not in unknown_rule.message
    assert "exited with status 1" in unknown_rule.message
    # An entry of the setting that PMD's error names is named, and none of PMD's own text (#513).
    stderr = "Unable to find referenced rule SystemPrintn; PRIVATE-MARKER-6607"
    named = _run(tmp_path, root, _FakeCommandRunner("", exit_code=1, stderr=stderr),
                 {"pmd_extra_rules": ["bestpractices/SystemPrintn", "design"]})
    assert "pmd_extra_rules, which PMD may not know: bestpractices/SystemPrintn." in named.message
    assert "PRIVATE" not in named.message and "referenced" not in named.message
    configuration = [{"rule": "LoosePackageCoupling", "message": "No packages or classes specified"}]
    partial = _run(tmp_path, root, _FakeCommandRunner(_report(configuration=configuration)))
    assert partial.status is base.RunnerStatus.RAN
    assert "1 rule(s) did not run" in partial.message
    assert "LoosePackageCoupling (No packages or classes specified)" in partial.message


def test_a_report_that_does_not_parse_fails_and_a_comma_path_goes_on_the_command_line(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"src/A.java": "class A {}\n", "src/a,b/B.java": "class B {}\n"})
    for stdout in ("", "not json", "[]", '{"pmdVersion": "7.30.0"}'):
        result = _run(tmp_path, root, _FakeCommandRunner(stdout, exit_code=4, stderr="boom"))
        assert result.status is base.RunnerStatus.FAILED, stdout
        assert "no report that ForePass can read" in result.message
    runner = _FakeCommandRunner(_report(), exit_code=0)
    _run(tmp_path, root, runner)
    assert runner.inputs["pmd-files.txt"].splitlines() == ["/src/src/A.java"]
    assert runner.calls[0][-2:] == ["--", "/src/src/a,b/B.java"]


def test_a_missing_image_or_no_java_file_skips(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"README.md": "# x\n"})
    assert _run(tmp_path, root, _FakeCommandRunner()).status is base.RunnerStatus.SKIPPED
    _write(root, {"A.java": "class A {}\n"})
    missing = _FakeCommandRunner(exit_code=125, stderr="Unable to find image 'forepass/pmd:7.30.0-jdk25' locally")
    result = _run(tmp_path, root, missing)
    assert result.status is base.RunnerStatus.SKIPPED and "containers/pmd/build.sh" in result.message


def test_the_extra_rules_setting_is_checked() -> None:
    assert Configuration(raw={"pmd_extra_rules": ["design", "codestyle/ShortVariable"]}).pmd_extra_rules() == (
        "design", "codestyle/ShortVariable"
    )
    for bad in (["style"], ["errorprone/"], ["errorprone/lower"], [3]):
        with pytest.raises(ForePassError, match="pmd_extra_rules"):
            Configuration(raw={"pmd_extra_rules": bad}).pmd_extra_rules()


def test_close_resource_checks_pmd_s_default_types_and_skips_objects_that_a_framework_owns(tmp_path: Path) -> None:
    assert Configuration(raw={}).pmd_close_resource_types() == configuration.PMD_CLOSE_RESOURCE_TYPES
    assert configuration.PMD_CLOSE_RESOURCE_TYPES[0] == "java.lang.AutoCloseable"
    default = ET.fromstring(pmd.rule_set())
    rule = next(item for item in default.findall("r:rule", _NS)
                if item.get("ref", "").endswith("/CloseResource") and item.get("name") is None)
    values = {item.get("name"): item.get("value") for item in rule.iter(f"{{{_NS['r']}}}property")}
    assert values["types"] == "java.lang.AutoCloseable,java.sql.Connection,java.sql.Statement,java.sql.ResultSet"
    # A shutdown counts as a close only for a thread pool, in the second CloseResource (#509).
    assert "closeTargets" not in values
    # PMD's own allowed types stay, since ForePass does not set the property.
    assert "allowedResourceTypes" not in values and "violationSuppressXPath" not in values
    pools = next(item for item in default.findall("r:rule", _NS) if item.get("name") == pmd.EXECUTOR_RULE)
    pool_values = {item.get("name"): item.get("value") for item in pools.iter(f"{{{_NS['r']}}}property")}
    assert pool_values["types"] == "java.util.concurrent.ExecutorService"
    assert pool_values["closeTargets"] == "shutdown,shutdownNow"
    assert pool_values["allowedResourceMethodPatterns"] == values["allowedResourceMethodPatterns"]
    # The second check honors @SuppressWarnings("PMD.CloseResource") too.
    assert pool_values["violationSuppressXPath"] == pmd.EXECUTOR_SUPPRESS_XPATH
    assert "'PMD.CloseResource'" in pmd.EXECUTOR_SUPPRESS_XPATH
    methods = values["allowedResourceMethodPatterns"].split(",")
    # PMD's own defaults stay, since the property replaces them, and ForePass's entries follow.
    assert methods == [*pmd.PMD_ALLOWED_METHODS, *pmd.FOREPASS_ALLOWED_METHODS]
    assert "jakarta.servlet.http.HttpServletResponse#getWriter()" in methods
    assert "org.mockito.Mockito#mock(_*)" in methods
    assert all(configuration._PMD_METHOD_PATTERN.fullmatch(item) for item in methods)
    narrow = Configuration(raw={"pmd_close_resource_types": ["java.io.Closeable"]})
    narrowed = pmd.rule_set((), narrow.pmd_close_resource_types())
    assert '<property name="types" value="java.io.Closeable"/>' in narrowed
    # A setting that names no thread pool type has no second check and no probe, so the first one keeps each pool.
    assert pmd.EXECUTOR_RULE not in narrowed and pmd.POOL_PROBE_RULE not in narrowed
    for bad in ([], ["java.io.Closeable,java.sql.Connection"], ["a b"], [1], "java.io.Closeable\"/>"):
        with pytest.raises(ForePassError, match="pmd_close_resource_types"):
            Configuration(raw={"pmd_close_resource_types": bad}).pmd_close_resource_types()
    added = Configuration(raw={"pmd_close_resource_allowed_methods": ["org.example.Pool#borrow()", "_#lease(_*)"]})
    assert added.pmd_close_resource_allowed_methods() == ("org.example.Pool#borrow()", "_#lease(_*)")
    xml = pmd.rule_set((), None, added.pmd_close_resource_allowed_methods())
    assert ",org.example.Pool#borrow(),_#lease(_*)" in xml and "org.mockito.Mockito#mock(_*)" in xml
    for bad in (["org.example.Pool"], ["a.B#c(int,long)"], ["a.B#c()\"/>"], [3], "a.B#c("):
        with pytest.raises(ForePassError, match="pmd_close_resource_allowed_methods"):
            Configuration(raw={"pmd_close_resource_allowed_methods": bad}).pmd_close_resource_allowed_methods()
    root = tmp_path / "target"
    _write(root, {"src/A.java": "class A {}\n"})
    runner = _FakeCommandRunner(_report(), exit_code=0)
    raw = {
        "pmd_close_resource_types": ["jakarta.ws.rs.client.Client"],
        "pmd_close_resource_allowed_methods": ["a.B#c()"],
    }
    _run(tmp_path, root, runner, raw=raw)
    assert 'value="jakarta.ws.rs.client.Client"' in runner.inputs["pmd-rules.xml"]
    assert ",a.B#c()" in runner.inputs["pmd-rules.xml"]


@pytest.mark.parametrize(("release", "home"), [(None, "/opt/java/openjdk"), ("1.8", "/opt/java/openjdk"),
                                               ("22", "/opt/java/jdk25"), ("25", "/opt/java/jdk25")])
def test_pmd_reads_the_jdk_s_types_from_jdk_25_when_a_module_compiles_for_java_22_to_25(
    tmp_path: Path, release: str | None, home: str
) -> None:
    root = tmp_path / "target"
    _write(root, {"src/main/java/A.java": "class A {}\n"})
    stage = _FakeStage(tmp_path / "copy" / "scratch" / "java-build")
    stage.build = dataclasses.replace(
        stage.build, modules=tuple(dataclasses.replace(module, release=release) for module in stage.build.modules)
    )
    runner = _FakeCommandRunner(_report(), exit_code=0)
    _run(tmp_path, root, runner, stage=stage)
    assert f"JAVA_HOME={home}" in runner.calls[0]
    assert runner.inputs["pmd-classpath.txt"].splitlines()[-1] == f"{home}/lib/jrt-fs.jar"


def test_the_first_close_resource_check_and_the_probe_add_nothing_on_a_thread_pool() -> None:
    def violation(rule: str, line: int, kind: str | None = None) -> dict:
        item = {
            "beginline": line, "begincolumn": 9, "rule": rule, "ruleset": "Error Prone",
            "externalInfoUrl": "https://docs.pmd-code.org/latest/pmd_rules_java_errorprone.html#closeresource",
            "description": "Ensure that resources like this object are closed after use",
        }
        return {**item, "suppressiontype": kind} if kind else item

    report = {
        "files": [{"filename": "/src/A.java", "violations": [
            # A pool with no shutdown: the second check reports it, and the first one's report goes.
            violation(pmd.EXECUTOR_RULE, 3), violation("CloseResource", 3), violation(pmd.POOL_PROBE_RULE, 3),
            # A stream, which only the first check sees.
            violation("CloseResource", 5),
        ]}],
        "suppressedViolations": [{"filename": "/src/A.java", "violations": [
            # An annotation hid a pool with a shutdown in the first check, and the probe kept its place.
            violation("CloseResource", 7, "annotation"), violation(pmd.POOL_PROBE_RULE, 7, "annotation"),
            # An annotation hid a stream.
            violation("CloseResource", 11, "annotation"),
        ]}],
        "processingErrors": [], "configurationErrors": [],
    }
    result = pmd.to_findings(json.dumps(report), None, honor_in_source=False)
    assert sorted(item.start_line for item in result.findings) == [3, 5, 11]
    assert result.suppressed == 1


def test_a_finding_keeps_the_page_of_its_rule() -> None:
    # PMD names the page of its rule in externalInfoUrl (#514).
    report = json.loads(_report({"src/main/java/A.java": [_violation("EmptyCatchBlock", "errorprone", 4)]}))
    result = pmd.to_findings(json.dumps(report), None, honor_in_source=False)
    assert [item.properties for item in result.findings] == [
        {sarif.HELP_URI: "https://docs.pmd-code.org/snapshot/pmd_rules_java_errorprone.html#emptycatchblock"}]
