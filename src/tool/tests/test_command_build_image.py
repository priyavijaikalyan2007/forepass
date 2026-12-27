# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4f6ecc57-04d4-4ea4-b5fb-ed83440b80ac
# Created: 2026

# COMPONENT: ForePassCommandBuildImageTests
# PURPOSE: Runs `forepass mutate` and `forepass fuzz` on a planted project that names its own build command (#468).
# RELATES: [[ForePassJavaBuild]] [[ForePassPitRunner]] [[ForePassJazzerRunner]]
# FLOW: pytest -> planted project -> an offline Maven repository in it -> the target's command -> PIT and Jazzer
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1. The setup downloads the planted
#           project's dependencies once. The target's command, PIT, and Jazzer run with no network.

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.runners import base
from forepass.runners.code_security import java_build, jazzer
from forepass.tracks import fuzz, mutate

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1" or os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
    reason="Set FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1 to run the command build image tests.",
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_IMAGE = _LOCK.get("java-build").source
_REPOSITORY = "offline-repo"
_DEPENDENCY_PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.11.0"
_DEPENDENCY = "<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>"
_POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>demo</groupId>
  <artifactId>own-build</artifactId>
  <version>1</version>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
  <dependencyManagement><dependencies>
    {bom}
      <type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    {dependencies}
  </dependencies>
  {build}
</project>
"""


def _pom(*dependencies: tuple[str, str], build: str = "") -> str:
    return _POM.format(
        build=build,
        bom=_DEPENDENCY.format(group="org.junit", artifact="junit-bom", version="5.11.4"),
        dependencies="\n    ".join(
            _DEPENDENCY.format(group=group, artifact=artifact, version=version) + "<scope>test</scope></dependency>"
            for group, artifact, version in dependencies
        ),
    )


_JUPITER = ("org.junit.jupiter", "junit-jupiter", "5.11.4")
_JAZZER = ("com.code-intelligence", "jazzer-junit", "0.29.1")
# The command compiles the tests and writes the test-scope classpath only when the run needs the tests, as the
# variable FOREPASS_TESTS says. The code track gets the main code and its compile-scope classpath.
_COMMAND = (
    'if [ "$FOREPASS_TESTS" = true ]; then goal=test-compile; scope=test; else goal=compile; scope=compile; fi;'
    f" mvn -o -B -ntp -Dmaven.repo.local=/work/src/{_REPOSITORY} $goal {_DEPENDENCY_PLUGIN}:build-classpath"
    " -Dmdep.outputFile=forepass-classpath.txt -DincludeScope=$scope"
)
_CALC = {
    # Plain JUnit 5 names no launcher, so ForePass copies it for PIT, with the grant.
    # The project's PIT settings leave twice out. Per D36, ForePass reads them from the pom and drops that one.
    "pom.xml": _pom(_JUPITER, build=(
        "<build><plugins><plugin><groupId>org.pitest</groupId><artifactId>pitest-maven</artifactId>"
        "<version>1.31.0</version><configuration><excludedMethods>twice</excludedMethods></configuration>"
        "</plugin></plugins></build>"
    )),
    "src/main/java/demo/Calc.java": (
        "package demo;\n\npublic class Calc {\n    public static boolean isAdult(int age) {\n"
        "        return age >= 18;\n    }\n\n    public static int twice(int value) {\n"
        "        return value * 2;\n    }\n}\n"
    ),
    "src/test/java/demo/CalcTest.java": (
        "package demo;\n\nimport static org.junit.jupiter.api.Assertions.assertTrue;\n\n"
        "import org.junit.jupiter.api.Test;\n\nclass CalcTest {\n    @Test\n    void adult() {\n"
        "        assertTrue(Calc.isAdult(40));\n    }\n}\n"
    ),
}
_PARSER = {
    "pom.xml": _pom(_JUPITER, _JAZZER),
    "src/main/java/demo/Parser.java": (
        "package demo;\n\npublic class Parser {\n    public static int parse(byte[] data) {\n"
        "        if (data.length > 3 && data[0] == 'F' && data[1] == 'U' && data[2] == 'Z' && data[3] == 'Z') {\n"
        '            throw new IllegalStateException("planted crash");\n        }\n        return data.length;\n'
        "    }\n}\n"
    ),
    "src/test/java/demo/ParserFuzzTest.java": (
        "package demo;\n\nimport com.code_intelligence.jazzer.junit.FuzzTest;\n\nclass ParserFuzzTest {\n"
        "    @FuzzTest\n    void parse(byte[] data) {\n        Parser.parse(data);\n    }\n}\n"
    ),
}


def _plant(root: Path, files: dict[str, str]) -> Path:
    """Plants a project, and fills its offline repository once, with the network, as the target's image would."""
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    for relative, text in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text, encoding="utf-8")
    setup = (
        f"mvn -B -ntp -q -Dmaven.repo.local=/p/{_REPOSITORY} test-compile {_DEPENDENCY_PLUGIN}:build-classpath"
        " -Dmdep.outputFile=/tmp/cp.txt -DincludeScope=test"
        f" && mvn -B -ntp -q -Dmaven.repo.local=/p/{_REPOSITORY} compile {_DEPENDENCY_PLUGIN}:build-classpath"
        " -Dmdep.outputFile=/tmp/cp.txt -DincludeScope=compile && rm -rf /p/target"
    )
    subprocess.run(
        ["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp", "--user",
         f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", "-v", f"{root}:/p", "-w", "/p", "--entrypoint", "sh",
         _IMAGE, "-c", setup],
        capture_output=True, text=True, check=True,
    )
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def _config(**extra: object) -> Configuration:
    return Configuration(raw={
        "java_build_command": _COMMAND,
        "java_build_image": _IMAGE,
        "network": {"maven": "resolve"},
        **extra,
    })


def _result(outcome, tool_id: str):
    return next(item for item in outcome.results if item.tool_id == tool_id)


def test_pit_runs_on_a_target_with_its_own_build_command(tmp_path: Path) -> None:
    target = _plant(tmp_path / "calc", _CALC)
    # The command runs with no network and the repository has no launcher, so only ForePass's copy gives it.
    assert not (target / _REPOSITORY / "org/junit/platform/junit-platform-launcher").exists()
    outcome = mutate.run_mutate_track(target=str(target), output_root=str(tmp_path / "out"), lock=_LOCK,
                                      config=_config(pit_threads=2), force_success=True)
    result = _result(outcome, "pit")
    assert result.status.name == "RAN", result.message
    found = sorted(
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"])
        for item in result.sarif["runs"][0]["results"]
    )
    # The test checks 40 only, so a change of the comparison survives. No test runs twice.
    assert found == [
        ("pit.no-coverage", "src/main/java/demo/Calc.java", 9),
        ("pit.survived", "src/main/java/demo/Calc.java", 5),
    ], result.message
    build = _result(outcome, "java-build")
    assert "target's build command" in build.message, build.message
    assert "PIT did not use the PIT setting(s) excludedMethods" in result.message


def test_jazzer_runs_on_a_target_with_its_own_build_command(tmp_path: Path) -> None:
    target = _plant(tmp_path / "parser", _PARSER)
    outcome = fuzz.run_fuzz_track(target=str(target), output_root=str(tmp_path / "out"), lock=_LOCK,
                                  config=_config(fuzz_minutes=0.5, fuzz_input_seconds=3), force_success=True)
    result = _result(outcome, "jazzer")
    assert result.status.name == "RAN", result.message
    found = {
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"])
        for item in result.sarif["runs"][0]["results"]
    }
    assert (jazzer.RULE_CRASH, "src/main/java/demo/Parser.java", 6) in found, result.message


def test_the_code_track_s_build_gets_the_main_code_only(tmp_path: Path) -> None:
    # forepass code builds with FOREPASS_TESTS=false, so the same command compiles no test.
    target = _plant(tmp_path / "calc", _CALC)
    stage = java_build.JavaBuildStage(lock=_LOCK, config=_config(), command_runner=process.SubprocessRunner())
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    try:
        build = stage.result(base.RunnerContext(target_path=target, layout=layout))
        assert build.path == "command" and build.status is base.RunnerStatus.RAN, build.message
        (module,) = build.built_modules
        assert (module.classes / "demo" / "Calc.class").is_file()
        assert module.test_classes is None
        assert not (build.workdir / "src" / "target" / "test-classes").exists()
        assert not any(path.name.startswith("junit-") for path in module.classpath)
    finally:
        stage.cleanup()
