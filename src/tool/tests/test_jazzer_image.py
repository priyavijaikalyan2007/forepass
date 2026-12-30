# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 347ec3f9-a07a-48fd-b9ee-fefe05674fb3
# Created: 2026

# COMPONENT: ForePassJazzerImageTests
# PURPOSE: Runs `forepass fuzz` with the real build and Jazzer images on a planted Maven project with a crash, an OS
#   command injection, an endless loop, and an allocation loop.
# RELATES: [[ForePassJazzerRunner]] [[ForePassFuzzTrack]] [[ForePassJavaBuildStage]]
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1. ForePass's own build downloads
#           JUnit and an older Jazzer from Maven Central under the planted project's network grant. Jazzer itself
#           runs with no network.

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from forepass.core import tool_lock
from forepass.core.configuration import Configuration
from forepass.runners.code_security import jazzer
from forepass.tracks import fuzz

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1" or os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
    reason="Set FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1 to run the Jazzer image tests.",
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_DEPENDENCY = "<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>"
_POM = f"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>demo</groupId>
  <artifactId>fuzzed</artifactId>
  <version>1</version>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
  <dependencyManagement><dependencies>
    {_DEPENDENCY.format(group="org.junit", artifact="junit-bom", version="5.11.4")}
      <type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    {_DEPENDENCY.format(group="org.junit.jupiter", artifact="junit-jupiter", version="5.11.4")}
      <scope>test</scope></dependency>
    {_DEPENDENCY.format(group="com.code-intelligence", artifact="jazzer-junit", version="0.29.1")}
      <scope>test</scope></dependency>
  </dependencies>
</project>
"""
_PARSER = """package demo;

public class Parser {
    public static int parse(byte[] data) {
        if (data.length > 3 && data[0] == 'F' && data[1] == 'U' && data[2] == 'Z' && data[3] == 'Z') {
            throw new IllegalStateException("planted crash");
        }
        return data.length;
    }

    public static void spin(String text) {
        while (text != null && text.startsWith("LOOP")) {
            Thread.onSpinWait();
        }
    }

    public static void run(String command) throws java.io.IOException {
        new ProcessBuilder(command).start();
    }

    public static int grow(byte[] data) {
        if (data.length > 1 && data[0] == 'M' && data[1] == 'M') {
            java.util.List<byte[]> kept = new java.util.ArrayList<>();
            while (true) {
                kept.add(new byte[1 << 20]);
            }
        }
        return data.length;
    }
}
"""
_FILES = {
    "pom.xml": _POM,
    "src/main/java/demo/Parser.java": _PARSER,
    # Jazzer's own harness form, in the main code, with no Jazzer dependency.
    "src/main/java/demo/RawFuzzer.java": """package demo;

public class RawFuzzer {
    public static void fuzzerTestOneInput(byte[] data) {
        Parser.parse(data);
    }
}
""",
    "src/test/java/demo/ParserFuzzTest.java": """package demo;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.code_intelligence.jazzer.mutation.annotation.NotNull;

class ParserFuzzTest {
    @FuzzTest
    void parse(byte[] data) {
        Parser.parse(data);
    }

    @FuzzTest
    void shell(@NotNull String command) {
        try {
            Parser.run(command);
        } catch (java.io.IOException | IllegalArgumentException ignored) {
            // A command that does not start is fine.
        }
    }

    @FuzzTest
    void spin(String text) {
        Parser.spin(text);
    }

    @FuzzTest
    void grow(byte[] data) {
        Parser.grow(data);
    }
}
""",
    # A corpus that the project keeps seeds ForePass's corpus. Its seed is the command that Jazzer's detector for OS
    # command injection watches for, so the detector fires on the first input when ForePass turns it back on. A
    # fuzzer that had to find that input in its 30 seconds missed it once under the load of the full suite.
    ".cifuzz-corpus/demo.ParserFuzzTest/shell/seed-1": "jazze",
    # The target turns off the bug detector for OS command injection. Per decision D36, ForePass turns it back on.
    "src/test/resources/junit-platform.properties": (
        "jazzer.disabled_hooks=com.code_intelligence.jazzer.sanitizers.OsCommandInjection\n"
    ),
}


def _plant(root: Path) -> Path:
    target = root / "target-project"
    for relative, text in _FILES.items():
        (target / relative).parent.mkdir(parents=True, exist_ok=True)
        (target / relative).write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(target)], check=True)
    return target


def _run(tmp_path: Path, target: Path, classes: tuple[str, ...] = ()):
    config = Configuration(raw={"network": {"maven": "resolve"}, "fuzz_minutes": 0.5, "fuzz_input_seconds": 3})
    return fuzz.run_fuzz_track(target=str(target), output_root=str(tmp_path / "out"), lock=_LOCK, config=config,
                               classes=classes, force_success=True)


def _result(outcome):
    return next(item for item in outcome.results if item.tool_id == "jazzer")


def _findings(outcome) -> set[tuple[str, str, int, str]]:
    return {
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"], item["message"]["text"].split(" ")[2])
        for item in _result(outcome).sarif["runs"][0]["results"]
    }


def test_jazzer_finds_each_planted_failure_and_replays_it_on_the_next_run(tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    target = _plant(tmp_path)
    first = _run(tmp_path, target)
    result = _result(first)
    assert result.status.name == "RAN", result.message
    found = _findings(first)
    parser = "src/main/java/demo/Parser.java"
    assert (jazzer.RULE_CRASH, parser, 6, "demo.ParserFuzzTest::parse") in found, result.message
    assert (jazzer.RULE_CRASH, parser, 6, "demo.RawFuzzer::fuzzerTestOneInput") in found
    assert any(rule == jazzer.RULE_TIMEOUT and path == parser and line in (12, 13) for rule, path, line, _t in found)
    security = [item for item in result.sarif["runs"][0]["results"] if item["ruleId"] == jazzer.RULE_SECURITY]
    assert security and security[0]["level"] == "error"
    assert security[0]["properties"]["forepass/row"] == "T01-03"
    # Jazzer wraps the JVM's OutOfMemoryError as a low-severity issue, and the runner reads it as out of memory.
    assert (jazzer.RULE_OUT_OF_MEMORY, parser, 25, "demo.ParserFuzzTest::grow") in found
    assert "ran 5 fuzz test(s)" in result.message
    assert "The root module names Jazzer 0.29.1" in result.message
    assert "parameter(s) disabled_hooks" in result.message
    state = tmp_path / "out" / "fuzz" / "state"
    assert (state / "corpus" / ".cifuzz-corpus" / "demo.ParserFuzzTest" / "shell" / "seed-1").is_file()
    stored = sorted(path.name for path in (state / "inputs" / "demo.ParserFuzzTest" / "parse").iterdir())
    assert stored and all(name.startswith("crash-") for name in stored)

    # The next run replays each stored input first, so the same input still gives the finding.
    second = _run(tmp_path, target)
    assert (jazzer.RULE_CRASH, parser, 6, "demo.ParserFuzzTest::parse") in _findings(second)
    assert sorted(path.name for path in (state / "inputs" / "demo.ParserFuzzTest" / "parse").iterdir()) == stored
    assert "pass now" not in _result(second).message

    # After a fix, a run on a slice of one fuzz test moves its stored input into the corpus.
    (target / "src/main/java/demo/Parser.java").write_text(
        _PARSER.replace('throw new IllegalStateException("planted crash");', "return -1;"), encoding="utf-8"
    )
    third = _run(tmp_path, target, classes=("demo.RawFuzzer",))
    message = _result(third).message
    assert "ran 1 fuzz test(s)" in message and "1 stored failing input(s) pass now" in message
    assert _findings(third) == set()
    assert third.layout.run_dir.parent.name.startswith("slice-")
    corpus = state / "corpus" / ".cifuzz-corpus" / "demo.RawFuzzer" / "fuzzerTestOneInput"
    assert any(path.name.startswith("crash-") for path in corpus.iterdir())
