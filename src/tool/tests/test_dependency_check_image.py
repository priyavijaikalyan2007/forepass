# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7a44faa5-35e9-484e-825f-29012aabda14
# Created: 2026

"""Image tests of the Dependency-Check runner, on a planted target, with the NVD data download (#458).

They need the image forepass/dependency-check:13.1.0, the Maven image of the Java build, and the network.
"""

import os
import urllib.request
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.runners import base
from forepass.runners.code_security import dependency_check, java_build

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1" or os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
    reason="Set FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1 to run the Dependency-Check image tests.",
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_COMMONS_TEXT = "https://repo1.maven.org/maven2/org/apache/commons/commons-text/1.9/commons-text-1.9.jar"
_POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>demo</groupId>
  <artifactId>managed</artifactId>
  <version>1</version>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
  <dependencyManagement><dependencies><dependency><groupId>com.fasterxml.jackson</groupId>
    <artifactId>jackson-bom</artifactId><version>2.9.8</version><type>pom</type><scope>import</scope>
  </dependency></dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId>
      <version>2.5.0</version></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version>
      <scope>test</scope></dependency>
  </dependencies>
</project>
"""
_HINTS = (
    '<?xml version="1.0"?>\n<hints xmlns="https://jeremylong.github.io/DependencyCheck/dependency-hint.1.4.xsd">\n'
    '  <hint><given><fileName contains="nothing-matches-this"/></given>\n'
    '    <add><evidence type="product" source="hint" name="product" value="x" confidence="HIGHEST"/></add>\n'
    '    <remove><evidence type="vendor" source="pom" name="groupid" value="y" confidence="HIGHEST"/></remove>\n'
    '  </hint>\n</hints>\n'
)


def _plant(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    files: dict[str, str | bytes] = {
        "managed/pom.xml": _POM,
        "managed/src/main/java/demo/B.java": "package demo;\n\npublic class B {\n}\n",
        "config/hints.xml": _HINTS,
        "broken/broken.jar": b"PK\x03\x04 not a real archive",
    }
    with urllib.request.urlopen(_COMMONS_TEXT, timeout=60) as response:  # noqa: S310 - a fixed https URL
        files["lib/commons-text-1.9.jar"] = response.read()
    for relative, content in files.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return target


def test_dependency_check_reads_the_resolved_jars_and_the_archives_offline(tmp_path: Path) -> None:
    target = _plant(tmp_path)
    config = Configuration(raw={"network": {"maven": "resolve", "nvd": "download"}})
    runner = process.SubprocessRunner()
    build = java_build.JavaBuildStage(lock=_LOCK, config=config, command_runner=runner)
    context = base.RunnerContext(target_path=target, layout=output_layout.OutputLayout(tmp_path / "out", "run-1"))
    try:
        result = dependency_check.DependencyCheckRunner(_LOCK, config, runner, build=build).run(context)
    finally:
        build.cleanup()
    assert result.status is base.RunnerStatus.RAN, result.message
    results = result.sarif["runs"][0]["results"]
    found = {(item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], item["message"]["text"].split()[0])
             for item in results}
    # A version that a BOM manages, and a transitive one through spring-boot-starter.
    assert ("managed/pom.xml", "com.fasterxml.jackson.core:jackson-databind") in found, result.message
    assert ("managed/pom.xml", "org.yaml:snakeyaml") in found, result.message
    assert ("lib/commons-text-1.9.jar", "org.apache.commons:commons-text") in found, result.message
    text4shell = [item for item in results if "CVE-2022-42889" in item["message"]["text"]]
    assert text4shell and text4shell[0]["level"] == "warning"
    assert all(item["level"] == "error" for item in results if "CISA lists it" in item["message"]["text"])
    assert all(item["properties"]["forepass/issue"].count("#CVE-") == 1 for item in results)
    junit = [item["message"]["text"] for item in results if item["message"]["text"].startswith("junit:junit 4.12")]
    assert all("It is a test dependency." in text for text in junit), junit
    assert result.unchecked_paths == frozenset({"broken/broken.jar"}), result.message
    assert result.unchecked_units == frozenset()
    assert "The NVD data was last modified on" in result.message
    assert "did not use the remove entries of config/hints.xml" in result.message
    assert not (tmp_path / "out" / "run-1" / "scratch" / dependency_check.TOOL_ID).exists()
    cache = tmp_path / "out" / dependency_check.DATABASE_FOLDER
    assert (cache / dependency_check.DATABASE_FILE).is_file()
    assert not (cache / "odc.update.lock").exists()


def test_dependency_check_skips_without_the_grant(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "lib").mkdir(parents=True)
    (target / "lib" / "a.jar").write_bytes(b"PK")
    context = base.RunnerContext(target_path=target, layout=output_layout.OutputLayout(tmp_path / "out", "run-1"))
    result = dependency_check.DependencyCheckRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner()).run(
        context)
    assert result.status is base.RunnerStatus.SKIPPED
    assert 'nvd = "download"' in result.message
