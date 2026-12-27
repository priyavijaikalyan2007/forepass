# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 231c1646-4862-4578-975e-2c76d922fd71
# Created: 2026

# COMPONENT: ForePassArchitectureImageTests
# PURPOSE: Runs ArchUnit and jdeps on planted classes, and checks the rules of [architecture] and the merged view.
# RELATES: [[ForePassArchUnitRunner]] [[ForePassJdepsRunner]] [[ForePassArchitectureRules]]
# FLOW: pytest -> planted sources -> javac in the Java build's image -> real ArchUnit and jdeps runs -> results
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1, offline, on planted code under pytest's temporary folder.

import os
import subprocess
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.normalizer import core as normalizer
from forepass.runners import base
from forepass.runners.code_security import archunit, java_build, jdeps

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_SOURCES = "src/main/java"
_ROOT = f"{_SOURCES}/com/example"

_SECTION = {
    "components": [
        {"name": "web", "java": ["com.example.web.."]},
        {"name": "service", "java": ["com.example.service.."]},
        {"name": "data", "java": ["com.example.data.."]},
        {"name": "domain", "java": ["com.example.domain.."]},
    ],
    "layers": ["web", "service", "data"],
    "forbidden": [{"from": "domain", "to": ["web"]}],
}

# Each class that breaks a rule carries "// FINDING <rule>" on its declaration line. Both tools read each use here.
_AGREED = {
    f"{_ROOT}/web/Page.java": "package com.example.web;\n\npublic class Page {\n}\n",
    f"{_ROOT}/web/Controller.java": (
        "package com.example.web;\n"
        "\n"
        "import com.example.data.Repo;\n"
        "import com.example.service.Orders;\n"
        "\n"
        "public class Controller { // FINDING layer-violation\n"
        "    private final Orders orders = new Orders();\n"
        "\n"
        "    public Object direct() {\n"
        "        return new Repo().load();\n"
        "    }\n"
        "}\n"
    ),
    f"{_ROOT}/service/Orders.java": (
        "package com.example.service;\n"
        "\n"
        "import com.example.data.Repo;\n"
        "\n"
        "public class Orders {\n"
        "    public Object all() {\n"
        "        return new Repo().load();\n"
        "    }\n"
        "}\n"
    ),
    f"{_ROOT}/data/Repo.java": (
        "package com.example.data;\n"
        "\n"
        "import com.example.web.Page;\n"
        "\n"
        "/** Data that builds a page breaks the layers, and closes a cycle. */\n"
        "public class Repo { // FINDING layer-violation component-cycle\n"
        "    public Object load() {\n"
        "        return new Page();\n"
        "    }\n"
        "}\n"
    ),
    f"{_ROOT}/domain/Order.java": (
        "package com.example.domain;\n"
        "\n"
        "public record Order(com.example.web.Page page) { // FINDING forbidden-dependency\n"
        "}\n"
    ),
}

# One use that only ArchUnit reads, an annotation, and one that only jdeps reads, a constant that javac inlines.
_DIFFERENT = {
    f"{_ROOT}/web/Marker.java": (
        "package com.example.web;\n\nimport java.lang.annotation.*;\n\n"
        "@Retention(RetentionPolicy.CLASS)\npublic @interface Marker {\n}\n"
    ),
    f"{_ROOT}/web/Names.java": (
        'package com.example.web;\n\npublic final class Names {\n    public static final String NAME = "n";\n}\n'
    ),
    f"{_ROOT}/data/Tagged.java": "package com.example.data;\n\n@com.example.web.Marker\npublic class Tagged {\n}\n",
    f"{_ROOT}/data/Named.java": (
        "package com.example.data;\n\npublic class Named {\n"
        "    public String name() {\n        return com.example.web.Names.NAME;\n    }\n}\n"
    ),
}


def _write(target: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")


def _javac(sources: Path, out: Path, names: list[str], classpath: Path | None = None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    mounts = ["-v", f"{sources}:/s:ro", "-v", f"{out}:/out"]
    extra: list[str] = []
    if classpath is not None:
        mounts += ["-v", f"{classpath}:/cp:ro"]
        extra = ["--module-path", "/cp"]
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp",
         "--user", f"{os.getuid()}:{os.getgid()}", *mounts, "--entrypoint", "javac", _LOCK.get("java-build").source,
         "-nowarn", "-g", "-d", "/out", *extra, *(f"/s/{name}" for name in names)],
        capture_output=True, text=True, check=True,
    )


class _StubBuild:
    """Stands in for the Java build stage."""

    def __init__(self, workdir: Path, modules: tuple[java_build.JavaModule, ...]) -> None:
        self.build = java_build.JavaBuild(
            path="forepass", status=base.RunnerStatus.RAN, message="built", modules=modules, workdir=workdir
        )

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


def _plant(tmp_path: Path, files: dict[str, str]) -> tuple[Path, _StubBuild]:
    target = tmp_path / "t"
    _write(target, files)
    workdir = tmp_path / "copy"
    classes = workdir / "target" / "classes"
    _javac(target / _SOURCES, classes, [name.removeprefix(f"{_SOURCES}/") for name in files])
    module = java_build.JavaModule(folder="", classes=classes, sources=(_SOURCES,), release="21")
    return target, _StubBuild(workdir, (module,))


def _run(tmp_path: Path, target: Path, build: _StubBuild, raw: dict) -> dict[str, base.RunnerResult]:
    results = {}
    for tool, runner_class in (("archunit", archunit.ArchUnitRunner), ("jdeps", jdeps.JdepsRunner)):
        layout = output_layout.OutputLayout(output_root=tmp_path / f"out-{tool}", run_id="run-1")
        context = base.RunnerContext(target_path=target, layout=layout, inline_suppressions="always")
        runner = runner_class(_LOCK, Configuration(raw=raw), process.SubprocessRunner(), build=build)
        result = runner.run(context)
        assert result.status is base.RunnerStatus.RAN, result.message
        results[tool] = result
    return results


def _found(result: base.RunnerResult) -> list[tuple[str, int, str]]:
    return sorted(
        (
            item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].removeprefix(f"{_ROOT}/"),
            item["locations"][0]["physicalLocation"]["region"]["startLine"],
            item["ruleId"].split(".", 1)[1],
        )
        for item in result.sarif["runs"][0]["results"]
    )


def _markers(files: dict[str, str]) -> list[tuple[str, int, str]]:
    return sorted(
        (name.removeprefix(f"{_ROOT}/"), number, rule)
        for name, text in files.items()
        for number, line in enumerate(text.splitlines(), 1)
        if "// FINDING " in line
        for rule in line.split("// FINDING ")[1].split()
    )


def test_both_tools_find_each_planted_case_and_the_merged_view_counts_each_once(tmp_path: Path) -> None:
    target, build = _plant(tmp_path, _AGREED)
    results = _run(tmp_path, target, build, {"architecture": _SECTION})
    expected = _markers(_AGREED)
    assert _found(results["archunit"]) == expected
    assert _found(results["jdeps"]) == expected
    merged = normalizer.normalize(list(results.values()), categories=categories.CategoryMap()).merged()
    assert len(merged) == len(expected)
    assert {item.tools for item in merged} == {("archunit", "jdeps")}
    assert {item.category for item in merged} == {"7"}
    skip = next(item for item in results["archunit"].sarif["runs"][0]["results"] if "skips" in item["message"]["text"])
    assert skip["message"]["text"].endswith("ArchUnit 1.5.1 read the use at line(s) 10.")


def test_layers_skip_allows_the_controller_that_skips_the_service(tmp_path: Path) -> None:
    target, build = _plant(tmp_path, _AGREED)
    results = _run(tmp_path, target, build, {"architecture": {**_SECTION, "layers_skip": True}})
    for result in results.values():
        assert ("web/Controller.java", 6, "layer-violation") not in _found(result)


def test_each_tool_reads_a_use_that_the_other_misses(tmp_path: Path) -> None:
    target, build = _plant(tmp_path, _DIFFERENT)
    section = {**_SECTION, "layers": ["web", "data"], "forbidden": []}
    results = _run(tmp_path, target, build, {"architecture": section})
    assert _found(results["archunit"]) == [("data/Tagged.java", 4, "layer-violation")]
    assert _found(results["jdeps"]) == [("data/Named.java", 3, "layer-violation")]


def test_without_components_each_tool_counts_the_package_cycles(tmp_path: Path) -> None:
    target, build = _plant(tmp_path, _AGREED)
    for result in _run(tmp_path, target, build, {}).values():
        assert result.sarif["runs"][0]["results"] == []
        assert "read 4 package(s). 3 of them form 1 cycle group(s)" in result.message


def test_jdeps_reads_a_module_folder_and_resolves_no_module(tmp_path: Path) -> None:
    # jdeps given the folder resolves its module first, and stops on a multi-release jar, as on JUnit's assertj-core.
    sources = tmp_path / "src"
    _write(sources, {
        "lib/module-info.java": "module lib { exports lib.api; }\n",
        "lib/lib/api/Api.java": "package lib.api;\n\npublic class Api {\n}\n",
        "app/module-info.java": "module app { requires lib; }\n",
        "app/app/web/Main.java": "package app.web;\n\npublic class Main {\n    lib.api.Api api;\n}\n",
        "manifest.txt": "Multi-Release: true\n",
    })
    workdir = tmp_path / "copy"
    lib, app, jars = workdir / "lib" / "classes", workdir / "app" / "classes", workdir / "jars"
    _javac(sources / "lib", lib, ["module-info.java", "lib/api/Api.java"])
    jars.mkdir()
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp",
         "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{lib}:/classes:ro", "-v", f"{sources}:/s:ro", "-v",
         f"{jars}:/jars", "--entrypoint", "jar", _LOCK.get("java-build").source, "--create", "--file",
         "/jars/lib.jar", "--manifest", "/s/manifest.txt", "-C", "/classes", "."],
        capture_output=True, text=True, check=True,
    )
    _javac(sources / "app", app, ["module-info.java", "app/web/Main.java"], classpath=jars)
    modules = (
        java_build.JavaModule(folder="lib", classes=lib, sources=("src/lib",), release="21"),
        java_build.JavaModule(
            folder="app", classes=app, classpath=(jars / "lib.jar",), sources=("src/app",), release="17"
        ),
    )
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path, layout=layout, inline_suppressions="always")
    build = _StubBuild(workdir, modules)
    runner = jdeps.JdepsRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), build=build)
    result = runner.run(context)
    assert result.status is base.RunnerStatus.RAN, result.message
    assert "could not read" not in result.message
    assert "read 2 package(s)" in result.message
