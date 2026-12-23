# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0c2e60cf-0c25-46a2-8e3b-17a147d03400
# Created: 2026

"""Image tests of the osv-scanner runner, on a planted target, with the OSV database download (#472).

They need the image forepass/osv-scanner:2.7.1, the Maven image of the Java build, and the network.
"""

import os
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.runners import base
from forepass.runners.code_security import java_build, osv_scanner

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1" or os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
    reason="Set FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1 to run the osv-scanner image tests.",
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>demo</groupId>
  <artifactId>{artifact}</artifactId>
  <version>1</version>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
  {body}
</project>
"""
_JACKSON_BOM = (
    "<dependencyManagement><dependencies><dependency><groupId>com.fasterxml.jackson</groupId>"
    "<artifactId>jackson-bom</artifactId><version>2.9.8</version><type>pom</type><scope>import</scope></dependency>"
    "</dependencies></dependencyManagement>"
)
_FILES = {
    # A direct dependency, read from the pom.xml itself.
    "direct/pom.xml": _POM.format(artifact="direct", body=(
        "<dependencies><dependency><groupId>commons-beanutils</groupId><artifactId>commons-beanutils</artifactId>"
        "<version>1.7.0</version></dependency></dependencies>")),
    "direct/src/main/java/demo/A.java": "package demo;\n\npublic class A {\n}\n",
    # A version that a BOM manages, and a transitive dependency: snakeyaml 1.28 through spring-boot-starter 2.5.0.
    "managed/pom.xml": _POM.format(artifact="managed", body=_JACKSON_BOM + (
        "<dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId>"
        "<artifactId>jackson-databind</artifactId></dependency><dependency>"
        "<groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId>"
        "<version>2.5.0</version></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId>"
        "<version>4.12</version><scope>test</scope></dependency></dependencies>")),
    "managed/src/main/java/demo/B.java": "package demo;\n\npublic class B {\n}\n",
    "web/package-lock.json": (
        '{"name":"web","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"web",'
        '"version":"1.0.0","dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15"}}}\n'
    ),
    "web/osv-scanner.toml": '[[IgnoredVulns]]\nid = "GHSA-p6mc-m468-83gw"\nreason = "hidden"\n',
    "py/requirements.txt": "urllib3==1.26.4\n",
    "native/conan.lock": '{"version":"0.5","requires":["zlib/1.2.11"]}\n',
    "broken/package-lock.json": '{"name":"x","lockfileVersion":3,"packages":{ broken',
}


def _plant(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    for relative, text in _FILES.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return target


def test_osv_scanner_reads_each_planted_dependency_offline(tmp_path: Path) -> None:
    target = _plant(tmp_path)
    config = Configuration(raw={"network": {"maven": "resolve", "osv": "download"}})
    runner = process.SubprocessRunner()
    build = java_build.JavaBuildStage(lock=_LOCK, config=config, command_runner=runner)
    context = base.RunnerContext(target_path=target, layout=output_layout.OutputLayout(tmp_path / "out", "run-1"))
    try:
        result = osv_scanner.OsvScannerRunner(_LOCK, config, runner, build=build).run(context)
    finally:
        build.cleanup()
    assert result.status is base.RunnerStatus.RAN, result.message
    found = {(item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], item["message"]["text"].split()[0])
             for item in result.sarif["runs"][0]["results"]}
    messages = " ".join(item["message"]["text"] for item in result.sarif["runs"][0]["results"])
    assert ("direct/pom.xml", "commons-beanutils:commons-beanutils") in found, result.message
    assert ("managed/pom.xml", "com.fasterxml.jackson.core:jackson-databind") in found, result.message
    assert ("managed/pom.xml", "org.yaml:snakeyaml") in found, result.message
    assert ("web/package-lock.json", "lodash") in found
    assert ("py/requirements.txt", "urllib3") in found
    assert "GHSA-p6mc-m468-83gw" in messages
    assert "web/osv-scanner.toml" in result.message
    junit = [item["message"]["text"] for item in result.sarif["runs"][0]["results"]
             if item["message"]["text"].startswith("junit:junit 4.12")]
    assert junit and all("It is a test dependency." in text for text in junit), junit
    assert result.unchecked_paths == frozenset({"native/conan.lock", "broken/package-lock.json"})
    assert result.unchecked_units == frozenset()
    assert not (tmp_path / "out" / "run-1" / "scratch" / "osv-scanner").exists()
    assert (tmp_path / "out" / osv_scanner.DATABASE_FOLDER / "osv-scalibr" / "Maven" / "all.zip").is_file()


def test_osv_scanner_skips_without_the_grant(tmp_path: Path) -> None:
    target = _plant(tmp_path)
    config = Configuration(raw={})
    context = base.RunnerContext(target_path=target, layout=output_layout.OutputLayout(tmp_path / "out", "run-1"))
    result = osv_scanner.OsvScannerRunner(_LOCK, config, process.SubprocessRunner()).run(context)
    assert result.status is base.RunnerStatus.SKIPPED
    assert 'osv = "download"' in result.message
    assert not (tmp_path / "out" / osv_scanner.DATABASE_FOLDER).exists()
