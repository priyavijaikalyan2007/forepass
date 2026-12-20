# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e77faf87-eb70-41a8-b4d9-dc0a11f89587
# Created: 2026

# COMPONENT: ForePassJavaClassesTests
# PURPOSE: Tests the class file header reader, its index, and the services check that reads class files.
# RELATES: [[ForePassJavaClasses]] [[ForePassJavaServicesCheck]]
# FLOW: pytest -> class files built byte by byte -> ClassIndex and the services check -> results
# SECURITY: Writes only under pytest's temporary folder.

import struct
import zipfile
from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.runners import base
from forepass.runners.code_security import java_build as jb
from forepass.runners.code_security import java_classes as jc
from forepass.runners.code_security import java_services as jsv

_SERVICE = "org/keycloak/events/EventListenerProviderFactory"
_BASE = "org/keycloak/provider/ProviderFactory"


def _class_bytes(name: str, super_name: str | None = "java/lang/Object", interfaces: tuple[str, ...] = (),
                 access: int = 0x0021) -> bytes:
    """Builds a class file with a constant pool of class entries, and a long to test the two-slot rule."""
    pool = bytearray()
    count = 1
    indexes: dict[str, int] = {}

    def add_class(value: str) -> int:
        nonlocal count
        if value in indexes:
            return indexes[value]
        encoded = value.encode()
        pool.extend(struct.pack(">BH", 1, len(encoded)) + encoded)
        pool.extend(struct.pack(">BH", 7, count))
        indexes[value] = count + 1
        count += 2
        return indexes[value]

    pool.extend(struct.pack(">Bq", 5, 42))
    count += 2
    this_index = add_class(name)
    super_index = add_class(super_name) if super_name else 0
    interface_indexes = [add_class(item) for item in interfaces]
    header = struct.pack(">IHHH", 0xCAFEBABE, 0, 65, count)
    tail = struct.pack(f">HHHH{len(interface_indexes)}H", access, this_index, super_index, len(interface_indexes),
                       *interface_indexes)
    return header + bytes(pool) + tail + struct.pack(">HHH", 0, 0, 0)


def _write_class(folder: Path, name: str, **kwargs: object) -> None:
    path = folder / f"{name}.class"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_class_bytes(name, **kwargs))


def test_the_header_reader_reads_the_names_and_refuses_other_bytes() -> None:
    header = jc.read_header(_class_bytes("ex/A", "ex/Base", ("ex/I", "ex/J"), access=0x0601))
    assert (header.name, header.super_name, header.interfaces) == ("ex/A", "ex/Base", ("ex/I", "ex/J"))
    assert header.is_interface and header.is_abstract and header.is_public
    assert jc.read_header(_class_bytes("java/lang/Object", None)).super_name is None
    for data in (b"", b"\x00" * 20, _class_bytes("ex/A")[:30]):
        with pytest.raises(jc.ClassFileError):
            jc.read_header(data)


def test_the_index_walks_supertypes_through_folders_and_jars(tmp_path: Path) -> None:
    classes = tmp_path / "classes"
    _write_class(classes, "ex/Good", super_name="ex/Base")
    _write_class(classes, "ex/Base", interfaces=(_SERVICE,))
    _write_class(classes, "ex/Bad", super_name="java/util/AbstractList")
    _write_class(classes, "ex/Unknown", super_name="lib/Missing")
    jar = tmp_path / "spi.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr(f"{_SERVICE}.class", _class_bytes(_SERVICE, interfaces=(_BASE,), access=0x0601))
        archive.writestr(f"{_BASE}.class", _class_bytes(_BASE, access=0x0601))
    index = jc.ClassIndex([classes, jar])
    assert index.is_subtype("ex/Good", _SERVICE) is True
    assert index.is_subtype("ex/Good", _BASE) is True
    # A class of the Java platform cannot implement a Keycloak interface, so the walk needs no platform class.
    assert index.is_subtype("ex/Bad", _SERVICE) is False
    assert index.is_subtype("ex/Unknown", _SERVICE) is None
    assert index.header("ex/Nothing") is None


def test_the_index_refuses_a_root_or_a_class_linked_outside_its_folder(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write_class(outside, "ex/Good")
    work = tmp_path / "work"
    (work / "classes" / "ex").mkdir(parents=True)
    (work / "classes" / "ex" / "Good.class").symlink_to(outside / "ex" / "Good.class")
    (work / "linked").symlink_to(outside)
    index = jc.ClassIndex([work / "classes", work / "linked"], within=work)
    assert index.header("ex/Good") is None


def _project(tmp_path: Path) -> tuple[Path, jb.JavaBuild]:
    root = tmp_path / "target"
    services = root / "src/main/resources/META-INF/services"
    services.mkdir(parents=True)
    (services / "org.keycloak.events.EventListenerProviderFactory").write_text(
        "ex.Good\nex.Bad\norg.keycloak.events.log.LogFactory\norg.keycloak.events.NoSuch\n"
        "org.keycloak.events.AbstractFactory\n"
    )
    java = root / "src/main/java/ex"
    java.mkdir(parents=True)
    (java / "Good.java").write_text(
        "package ex;\nimport org.keycloak.events.EventListenerProviderFactory;\n"
        "public class Good implements EventListenerProviderFactory {}\n"
    )
    (java / "Bad.java").write_text("package ex;\npublic class Bad {}\n")
    work = tmp_path / "out" / "run-1" / "scratch" / jb.TOOL_ID
    classes = work / "src" / "target" / "classes"
    _write_class(classes, "ex/Good", interfaces=(_SERVICE,))
    _write_class(classes, "ex/Bad")
    jar = work / "m2" / "kc.jar"
    jar.parent.mkdir(parents=True)
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr(f"{_SERVICE}.class", _class_bytes(_SERVICE, access=0x0601))
        archive.writestr("org/keycloak/events/log/LogFactory.class",
                         _class_bytes("org/keycloak/events/log/LogFactory", interfaces=(_SERVICE,)))
        archive.writestr("org/keycloak/events/AbstractFactory.class",
                         _class_bytes("org/keycloak/events/AbstractFactory", interfaces=(_SERVICE,), access=0x0421))
    module = jb.JavaModule(folder="", classes=classes, classpath=(jar,))
    return root, jb.JavaBuild("forepass", base.RunnerStatus.RAN, "built", (module,), work)


class _Stage:
    def __init__(self, build: jb.JavaBuild) -> None:
        self.build = build

    def result(self, context: base.RunnerContext) -> jb.JavaBuild:
        return self.build


def test_the_services_check_reads_the_class_files_of_the_build(tmp_path: Path) -> None:
    root, build = _project(tmp_path)
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = jsv.JavaServicesRunner(build=_Stage(build)).run(base.RunnerContext(target_path=root, layout=layout))
    found = sorted(
        (row["ruleId"], row["locations"][0]["physicalLocation"]["region"]["startLine"], row["level"])
        for row in result.sarif["runs"][0]["results"]
    )
    assert found == sorted(
        [(jsv.RULE_UNLOADABLE, 5, "error"), (jsv.RULE_MISSING, 4, "warning"), (jsv.RULE_NOT_SUBTYPE, 2, "error")]
    )
    assert "checked 5 line(s) against the class files" in result.message
    assert "needs the build's classpath" not in result.message


def test_without_a_build_the_services_check_says_it_read_no_class_file(tmp_path: Path) -> None:
    root, build = _project(tmp_path)
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    empty = jb.JavaBuild("none", base.RunnerStatus.SKIPPED, "no build")
    result = jsv.JavaServicesRunner(build=_Stage(empty)).run(base.RunnerContext(target_path=root, layout=layout))
    assert [row["ruleId"] for row in result.sarif["runs"][0]["results"]] == []
    assert "did not read class files" in result.message and "needs the build's classpath" in result.message


def _found(tmp_path: Path, build: jb.JavaBuild, root: Path) -> list[tuple[str, int]]:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = jsv.JavaServicesRunner(build=_Stage(build)).run(base.RunnerContext(target_path=root, layout=layout))
    return sorted(
        (row["ruleId"], row["locations"][0]["physicalLocation"]["region"]["startLine"])
        for row in result.sarif["runs"][0]["results"]
    )


def test_an_incomplete_index_reports_no_missing_class(tmp_path: Path) -> None:
    root, build = _project(tmp_path)
    module = build.modules[0]
    unknown = jb.JavaModule(folder="", classes=module.classes, classpath=module.classpath, classpath_known=False)
    assert (jsv.RULE_MISSING, 4) not in _found(tmp_path, jb.JavaBuild("user", base.RunnerStatus.RAN, "", (unknown,),
                                                                     build.workdir), root)
    dropped = jb.JavaModule(folder="", classes=module.classes, classpath=(*module.classpath, tmp_path / "gone.jar"))
    found = _found(tmp_path, jb.JavaBuild("forepass", base.RunnerStatus.RAN, "", (dropped,), build.workdir), root)
    assert (jsv.RULE_MISSING, 4) not in found and (jsv.RULE_NOT_SUBTYPE, 2) in found


def test_a_package_of_another_jvm_language_reports_no_missing_class(tmp_path: Path) -> None:
    root, build = _project(tmp_path)
    kotlin = root / "src/main/kotlin/org/keycloak/events"
    kotlin.mkdir(parents=True)
    (kotlin / "NoSuch.kt").write_text("package org.keycloak.events\nclass NoSuch\n")
    assert (jsv.RULE_MISSING, 4) not in _found(tmp_path, build, root)


def test_a_services_file_of_a_module_that_did_not_compile_is_not_read_against_its_parent(tmp_path: Path) -> None:
    root, build = _project(tmp_path)
    services = root / "child/src/main/resources/META-INF/services"
    services.mkdir(parents=True)
    (services / "org.keycloak.events.EventListenerProviderFactory").write_text("org.keycloak.events.Other\n")
    failed = jb.JavaModule(folder="child", classes=None, reason="failed")
    build = jb.JavaBuild("forepass", base.RunnerStatus.RAN, "", (*build.modules, failed), build.workdir)
    assert not any(rule == jsv.RULE_MISSING and line == 1 for rule, line in _found(tmp_path, build, root))


def test_a_class_that_only_the_build_holds_is_read_from_its_class_file(tmp_path: Path) -> None:
    root, build = _project(tmp_path)
    services = root / "src/main/resources/META-INF/services/org.keycloak.events.EventListenerProviderFactory"
    services.write_text("ex.Good\nex.Generated\nex.GeneratedBad\n")
    classes = build.modules[0].classes
    _write_class(classes, "ex/Generated", interfaces=(_SERVICE,))
    _write_class(classes, "ex/GeneratedBad")
    # The sources declare package ex, so without the build both lines would be missing-provider-class warnings.
    assert _found(tmp_path, build, root) == [(jsv.RULE_NOT_SUBTYPE, 3)]
