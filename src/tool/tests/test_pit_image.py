# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9776d4ab-6920-42ed-9d5a-90632a22aa47
# Created: 2026

# COMPONENT: ForePassPitImageTests
# PURPOSE: Runs `forepass mutate` with the real build and PIT images on a planted Maven project of three modules.
# RELATES: [[ForePassPitRunner]] [[ForePassMutateTrack]] [[ForePassJavaBuildStage]]
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1. PIT needs the planted project's
#           test framework, which no image holds, so ForePass's own build downloads JUnit from Maven Central under
#           the planted project's network grant. PIT itself runs with no network.

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from forepass.core import tool_lock
from forepass.core.configuration import Configuration
from forepass.runners.code_security import pit
from forepass.tracks import mutate

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1" or os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
    reason="Set FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1 to run the PIT image tests.",
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>demo</groupId>
  <artifactId>{artifact}</artifactId>
  <version>1</version>
  <packaging>{packaging}</packaging>
  {parent}
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
  {body}
</project>
"""
_PARENT = "<parent><groupId>demo</groupId><artifactId>root</artifactId><version>1</version></parent>"


def _module(name: str, dependency: str, pitest: str = "") -> str:
    plugins = f"<build><plugins>{pitest}</plugins></build>" if pitest else ""
    return _POM.format(artifact=name, packaging="jar", parent=_PARENT,
                       body=f"<dependencies>{dependency}</dependencies>{plugins}")


_JUNIT5 = "<dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId>" \
          "<version>5.11.4</version><scope>test</scope></dependency>"
_JUNIT4 = "<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version>" \
          "<scope>test</scope></dependency>"
_PITEST = "<plugin><groupId>org.pitest</groupId><artifactId>pitest-maven</artifactId><version>1.31.0</version>" \
          "<configuration><excludedMethods><param>clamp</param></excludedMethods></configuration></plugin>"

_FILES = {
    "pom.xml": _POM.format(artifact="root", packaging="pom", parent="",
                           body="<modules><module>a</module><module>b</module><module>c</module></modules>"),
    "a/pom.xml": _module("a", _JUNIT5, _PITEST),
    "a/src/main/java/demo/a/Calc.java": """package demo.a;

public class Calc {
    public static boolean isAdult(int age) {
        return age >= 18;
    }

    public static int clamp(int value) {
        if (value > 100) {
            return 100;
        }
        return value;
    }

    @DoNotMutate
    public static int kept(int value) {
        return value + 1;
    }

    @interface DoNotMutate {}
}
""",
    "a/src/test/java/demo/a/CalcTest.java": """package demo.a;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class CalcTest {
    @Test
    void adult() {
        assertTrue(Calc.isAdult(40));
    }

    @Test
    void needsANetwork() {
        throw new IllegalStateException("no network");
    }
}
""",
    "b/pom.xml": _module("b", _JUNIT4),
    "b/src/main/java/demo/b/Util.java": """package demo.b;

public class Util {
    public static int twice(int value) {
        return value * 2;
    }
}
""",
    "b/src/test/java/demo/b/UtilTest.java": """package demo.b;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class UtilTest {
    @Test
    public void twice() {
        assertEquals(4, Util.twice(2));
    }
}
""",
    "c/pom.xml": _module("c", ""),
    "c/src/main/java/demo/c/Plain.java": (
        "package demo.c;\n\npublic class Plain {\n    int one() {\n        return 1;\n    }\n}\n"
    ),
}


def _plant(root: Path) -> Path:
    target = root / "target-project"
    for relative, text in _FILES.items():
        (target / relative).parent.mkdir(parents=True, exist_ok=True)
        (target / relative).write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(target)], check=True)
    return target


def _run(tmp_path: Path, target: Path, mode: str | None = None, modules: tuple[str, ...] = ()):
    config = Configuration(raw={"network": {"maven": "resolve"}, "pit_threads": 2})
    return mutate.run_mutate_track(target=str(target), output_root=str(tmp_path / "out"), lock=_LOCK, config=config,
                                   inline_suppressions=mode, modules=modules, force_success=True)


def _lines(outcome) -> list[tuple[str, str, int]]:
    result = next(item for item in outcome.results if item.tool_id == "pit")
    return sorted(
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"])
        for item in result.sarif["runs"][0]["results"]
    )


def test_pit_mutates_junit_5_and_junit_4_modules_and_skips_a_module_without_tests(tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    outcome = _run(tmp_path, _plant(tmp_path))
    result = next(item for item in outcome.results if item.tool_id == "pit")
    assert result.status.name == "RAN", result.message
    # The weak test passes for each change of the comparison. clamp has no test, but the module's pitest-maven
    # configuration excludes it, and D36 drops that. kept carries PIT's @DoNotMutate.
    assert _lines(outcome) == [
        ("pit.no-coverage", "a/src/main/java/demo/a/Calc.java", 9),
        ("pit.no-coverage", "a/src/main/java/demo/a/Calc.java", 10),
        ("pit.no-coverage", "a/src/main/java/demo/a/Calc.java", 12),
        ("pit.survived", "a/src/main/java/demo/a/Calc.java", 5),
    ]
    assert "ran on 2 module(s)" in result.message and "did not finish" not in result.message
    assert "demo.a.CalcTest.needsANetwork()" in result.message
    assert "PIT setting(s) excludedMethods of module a" in result.message
    assert outcome.layout.run_dir.parent == tmp_path / "out" / "mutate" / "all"


def test_a_strict_mode_mutates_annotated_code_and_a_slice_runs_one_module(tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    target = _plant(tmp_path)
    strict = _run(tmp_path, target, mode="never")
    assert ("pit.no-coverage", "a/src/main/java/demo/a/Calc.java", 17) in _lines(strict)
    sliced = _run(tmp_path, target, modules=("b",))
    assert _lines(sliced) == []
    result = next(item for item in sliced.results if item.tool_id == "pit")
    assert "ran on 1 module(s)" in result.message and "KILLED" in result.message
    assert sliced.layout.run_dir.parent.name == pit.Slice(modules=("b",)).key


def test_a_maven_module_of_java_25_compiles_on_jdk_25_and_pit_mutates_it(tmp_path: Path) -> None:
    # The javac wrapper of the Java build image picks JDK 25 for release 25, and PIT runs the module on JDK 25 (#476).
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    target = tmp_path / "java25"
    files = {
        "pom.xml": _POM.format(artifact="root", packaging="pom", parent="",
                               body="<modules><module>d</module></modules>"),
        "d/pom.xml": _module("d", _JUNIT5).replace("<maven.compiler.release>17<", "<maven.compiler.release>25<"),
        "d/src/main/java/demo/d/Size.java": (
            "package demo.d;\n\nimport module java.base;\n\npublic class Size {\n"
            "    public static int count(List<String> items) {\n        return items.size() * 2;\n    }\n}\n"
        ),
        "d/src/test/java/demo/d/SizeTest.java": (
            "package demo.d;\n\nimport static org.junit.jupiter.api.Assertions.assertEquals;\n\n"
            "import java.util.List;\nimport org.junit.jupiter.api.Test;\n\nclass SizeTest {\n    @Test\n"
            "    void counts() {\n        assertEquals(4, Size.count(List.of(\"a\", \"b\")));\n    }\n}\n"
        ),
    }
    for relative, text in files.items():
        (target / relative).parent.mkdir(parents=True, exist_ok=True)
        (target / relative).write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(target)], check=True)
    outcome = _run(tmp_path, target)
    build = next(item for item in outcome.results if item.tool_id == "java-build")
    assert "compiled 1 of 1 module(s)" in build.message, build.message
    result = next(item for item in outcome.results if item.tool_id == "pit")
    assert result.status.name == "RAN" and "ran on 1 module(s)" in result.message, result.message
    assert "KILLED" in result.message, result.message


# A Maven module of Java and Groovy code (#483). GMavenPlus writes the Groovy classes into target/classes, beside the
# Java ones. PIT's own filter FGROOVY drops the Groovy class's mutants. The Spock spec is the only test of positive().
# JUnit's BOM keeps one JUnit Platform: Maven takes the nearest version, so spock-core's own would win.
_GROOVY_POM = _POM.format(artifact="groovy", packaging="jar", parent="", body="""<dependencyManagement><dependencies>
    <dependency><groupId>org.junit</groupId><artifactId>junit-bom</artifactId><version>5.11.4</version>
      <type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.apache.groovy</groupId><artifactId>groovy</artifactId>
      <version>4.0.24</version></dependency>
    """ + _JUNIT5 + """
    <dependency><groupId>org.spockframework</groupId><artifactId>spock-core</artifactId>
      <version>2.3-groovy-4.0</version><scope>test</scope></dependency>
  </dependencies>
  <build><plugins><plugin><groupId>org.codehaus.gmavenplus</groupId><artifactId>gmavenplus-plugin</artifactId>
    <version>5.1.0</version><executions><execution><goals><goal>addSources</goal><goal>addTestSources</goal>
    <goal>compile</goal><goal>compileTests</goal></goals></execution></executions></plugin></plugins></build>""")
_GROOVY = {
    "pom.xml": _GROOVY_POM,
    "src/main/java/demo/Calc.java": (
        "package demo;\n\npublic class Calc {\n    public int add(int a, int b) {\n        return a + b;\n    }\n\n"
        "    public boolean positive(int x) {\n        return x > 0;\n    }\n}\n"
    ),
    "src/main/groovy/demo/Greeter.groovy": (
        "package demo\n\nclass Greeter {\n    String hello(String name) {\n"
        "        name ? \"hi $name\" : 'hi'\n    }\n}\n"
    ),
    "src/test/java/demo/CalcTest.java": (
        "package demo;\n\nimport static org.junit.jupiter.api.Assertions.assertEquals;\n\n"
        "import org.junit.jupiter.api.Test;\n\nclass CalcTest {\n    @Test\n    void adds() {\n"
        "        assertEquals(\"hi x\", new Greeter().hello(\"x\"));\n        assertEquals(3, new Calc().add(1, 2));\n"
        "    }\n}\n"
    ),
    "src/test/groovy/demo/CalcSpec.groovy": (
        "package demo\n\nimport spock.lang.Specification\n\nclass CalcSpec extends Specification {\n"
        "    def 'positive'() {\n        expect:\n        new Calc().positive(1)\n        !new Calc().positive(0)\n"
        "    }\n}\n"
    ),
}


def test_pit_runs_a_maven_module_s_spock_specs_and_its_own_filter_skips_the_groovy_class(tmp_path: Path) -> None:
    target = tmp_path / "groovy"
    for relative, text in _GROOVY.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    config = Configuration(raw={"network": {"maven": "resolve"}})
    outcome = mutate.run_mutate_track(target=str(target), output_root=str(tmp_path / "out"), lock=_LOCK,
                                      config=config)
    result = next(item for item in outcome.results if item.tool_id == "pit")
    assert (target / "src/main/groovy").is_dir()
    assert "SURVIVED" not in result.message and "NO_COVERAGE" not in result.message, result.message
    assert "failing test" not in result.message and "no source file" not in result.message, result.message
    assert result.sarif["runs"][0]["results"] == [], result.message
    # Calc alone gives the 5 mutants, as in the Gradle plant. FGROOVY already skips Greeter, so no note counts it.
    assert "made 5 mutant(s): 5 KILLED" in result.message and "did not mutate" not in result.message, result.message


# A Maven module of Java and Kotlin code (#483). kotlin-maven-plugin writes the Kotlin classes into target/classes,
# and PIT has no filter for them. The plugin reads src/main/kotlin only when sourceDirs names it, as Kotlin's Maven
# documentation shows. The Java test covers twice(), and no test runs half().
_KOTLIN_POM = _POM.format(artifact="kotlin", packaging="jar", parent="", body="""<dependencyManagement><dependencies>
    <dependency><groupId>org.junit</groupId><artifactId>junit-bom</artifactId><version>5.11.4</version>
      <type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.jetbrains.kotlin</groupId><artifactId>kotlin-stdlib</artifactId>
      <version>2.2.0</version></dependency>
    """ + _JUNIT5 + """
  </dependencies>
  <build><plugins><plugin><groupId>org.jetbrains.kotlin</groupId><artifactId>kotlin-maven-plugin</artifactId>
    <version>2.2.0</version><configuration><sourceDirs><sourceDir>src/main/kotlin</sourceDir></sourceDirs>
    </configuration><executions><execution><id>compile</id><goals><goal>compile</goal></goals>
    </execution></executions></plugin></plugins></build>""")
_KOTLIN = {
    "pom.xml": _KOTLIN_POM,
    "src/main/java/demo/Calc.java": (
        "package demo;\n\npublic class Calc {\n    public int add(int a, int b) {\n        return a + b;\n    }\n}\n"
    ),
    "src/main/kotlin/demo/Util.kt": (
        "package demo\n\nfun twice(x: Int): Int = x * 2\n\nfun half(x: Int): Int = x / 2\n"
    ),
    "src/test/java/demo/CalcTest.java": (
        "package demo;\n\nimport static org.junit.jupiter.api.Assertions.assertEquals;\n\n"
        "import org.junit.jupiter.api.Test;\n\nclass CalcTest {\n    @Test\n    void adds() {\n"
        "        assertEquals(4, UtilKt.twice(2));\n        assertEquals(3, new Calc().add(1, 2));\n    }\n}\n"
    ),
}


def _kotlin_run(tmp_path: Path, other: bool):
    target = tmp_path / "kotlin"
    for relative, text in _KOTLIN.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    config = Configuration(raw={"network": {"maven": "resolve"}, "pit_other_languages": other})
    outcome = mutate.run_mutate_track(target=str(target), output_root=str(tmp_path / f"out-{other}"), lock=_LOCK,
                                      config=config)
    return next(item for item in outcome.results if item.tool_id == "pit")


def test_pit_skips_the_kotlin_classes_of_a_maven_module_unless_a_setting_asks(tmp_path: Path) -> None:
    skipped = _kotlin_run(tmp_path, other=False)
    assert "PIT did not mutate 1 class(es) of the root module whose source file is Kotlin" in skipped.message, \
        skipped.message
    assert "no source file" not in skipped.message and skipped.sarif["runs"][0]["results"] == [], skipped.message
    mutated = _kotlin_run(tmp_path, other=True)
    uris = {item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for item in mutated.sarif["runs"][0]["results"]}
    assert uris == {"src/main/kotlin/demo/Util.kt"}, mutated.message
    assert "did not mutate" not in mutated.message and "no source file" not in mutated.message, mutated.message
