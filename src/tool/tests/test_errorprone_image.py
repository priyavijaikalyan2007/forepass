# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6a2d8e15-4f7c-4b39-a0e6-9c1b5d3f7e28
# Created: 2026

# COMPONENT: ForePassErrorProneImageTests
# PURPOSE: Runs the self-built Error Prone image on planted code, and checks ForePass's check list against it.
# RELATES: [[ForePassErrorProneRunner]] [[ForePassSpotBugsImageTests]] [[ForePassCategories]] [[ForePassJavaBuild]]
# FLOW: pytest -> planted sources -> javac with Error Prone and NullAway in the image -> results and merged view
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1, offline, on planted code under pytest's temporary folder.

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from test_spotbugs_image import _ERROR_CASES, _PAIR_FILES, _SOURCES, _WORKING_CASES, _compile, _found, _markers

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.normalizer import core as normalizer
from forepass.runners import base
from forepass.runners.code_security import errorprone, java_build, pmd, spotbugs

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
RULE = errorprone.RULE_PREFIX


def _image_checks() -> list[str]:
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--user", "1000:1000",
         "--entrypoint", "java", _LOCK.get("errorprone").source,
         "-cp", "/opt/forepass/errorprone:/opt/errorprone/lib/*", "ForePassChecks"],
        capture_output=True, text=True, check=True,
    )
    return result.stdout.splitlines()


def test_the_check_list_matches_the_image_and_each_check_has_a_row_in_its_category() -> None:
    listed = [
        line for line in errorprone.CHECKS_FILE.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    assert _image_checks() == listed
    category_map = categories.CategoryMap()
    missing = [name for name in errorprone.known_checks() if categories.errorprone_row(f"{RULE}{name}") is None]
    assert missing == []
    assert {category_map.category_of("errorprone", f"{RULE}{name}") for name in errorprone.known_checks()} <= set(
        str(number) for number in range(1, 20)
    )


def _target(tmp_path: Path, files: dict[str, str]):
    """Compiles the planted files, and puts the sources in the build's copy, where the pass reads them."""
    target, build = _compile(tmp_path, files)
    shutil.copytree(target, build.build.workdir / "src", dirs_exist_ok=True)
    return target, build


def _context(tmp_path: Path, target: Path, mode: str = "always") -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, inline_suppressions=mode)


def _errorprone(tmp_path: Path, target: Path, build, raw: dict | None = None, mode: str = "always"):
    runner = errorprone.ErrorProneRunner(_LOCK, Configuration(raw=raw or {}), process.SubprocessRunner(), build=build)
    result = runner.run(_context(tmp_path, target, mode))
    assert result.status is base.RunnerStatus.RAN, result.message
    return result


def test_each_error_check_fires_only_on_a_true_case_of_its_twin(tmp_path: Path) -> None:
    files = {f"{_SOURCES}/p/E.java": _ERROR_CASES}
    target, build = _target(tmp_path, files)
    result = _errorprone(tmp_path, target, build)
    errors = [(name, line, rule) for name, line, rule, level in _found(result) if level == "error"]
    true_lines = {(name, line) for name, line, _ in _markers(files, "// TRUE ")}
    assert {rule for _, _, rule in errors} == errorprone.ERROR_CHECKS
    assert [item for item in errors if (item[0], item[1]) not in true_lines] == []
    # Error Prone's double-checked locking check is a warning, as SpotBugs' is.
    warnings = {(name, line) for name, line, rule, level in _found(result) if rule == "DoubleCheckedLocking"}
    assert {(name, line) for name, line, rule in _markers(files, "// WARNING ") if rule == "DC_DOUBLECHECK"} <= warnings


def test_checks_that_report_working_code_are_warnings(tmp_path: Path) -> None:
    target, build = _target(tmp_path, _WORKING_CASES)
    result = _errorprone(tmp_path, target, build)
    found = {(name, line, rule): level for name, line, rule, level in _found(result)}
    twins = {"DC_DOUBLECHECK": "DoubleCheckedLocking", "EC_UNRELATED_TYPES": "EqualsIncompatibleType",
             "GC_UNRELATED_TYPES": "CollectionIncompatibleType"}
    wanted = [(name, line, twins[rule]) for name, line, rule in _markers(_WORKING_CASES, "// WARNING ")]
    assert {item: found.get(item) for item in wanted} == dict.fromkeys(wanted, "warning")


def _partners() -> dict[str, set[str]]:
    """Returns the names of the PMD and SpotBugs rules that share an issue with each Error Prone check."""
    by_key: dict[str, set[str]] = {}
    for rule_id, key in categories.SAME_ISSUE_RULES.items():
        if key.startswith("java-") and not rule_id.startswith(RULE):
            by_key.setdefault(key, set()).add(rule_id.split(".")[-1])
    return {
        rule_id.removeprefix(RULE): by_key.get(key, set())
        for rule_id, key in categories.SAME_ISSUE_RULES.items() if rule_id.startswith(RULE)
    }


# GuardedBy and NullAway share an issue with SpotBugs and Infer. Error Prone reads its own @GuardedBy, and NullAway
# reads JSpecify's @NullMarked, by their names, so each stands in here as source.
_SHARED_CASES = {
    f"{_SOURCES}/com/google/errorprone/annotations/concurrent/GuardedBy.java": (
        "package com.google.errorprone.annotations.concurrent;\n"
        "import java.lang.annotation.*;\n"
        "@Retention(RetentionPolicy.CLASS)\n"
        "public @interface GuardedBy { String value(); }\n"
    ),
    f"{_SOURCES}/g/G.java": (
        "package g;\n"
        "import com.google.errorprone.annotations.concurrent.GuardedBy;\n"
        "public class G {\n"
        "    @GuardedBy(\"this\")\n"
        "    private int count;\n"
        "    public synchronized void add() { count++; }\n"
        "    public void reset() { count = 0; } // PAIR IS2_INCONSISTENT_SYNC\n"
        "}\n"
    ),
    f"{_SOURCES}/org/jspecify/annotations/NullMarked.java": (
        "package org.jspecify.annotations;\n"
        "import java.lang.annotation.*;\n"
        "@Retention(RetentionPolicy.RUNTIME)\n"
        "public @interface NullMarked {}\n"
    ),
    f"{_SOURCES}/org/jspecify/annotations/Nullable.java": (
        "package org.jspecify.annotations;\n"
        "import java.lang.annotation.*;\n"
        "@Target(ElementType.TYPE_USE)\n"
        "@Retention(RetentionPolicy.RUNTIME)\n"
        "public @interface Nullable {}\n"
    ),
    f"{_SOURCES}/n/L.java": (
        "package n;\n"
        "import org.jspecify.annotations.NullMarked;\n"
        "import org.jspecify.annotations.Nullable;\n"
        "@NullMarked\n"
        "public class L {\n"
        "    static String name(boolean flag) {\n"
        "        String value = flag ? \"x\" : null;\n"
        "        return value.trim(); // PAIR NP_NULL_ON_SOME_PATH\n"
        "    }\n"
        "    static @Nullable String find(boolean flag) {\n"
        "        return flag ? \"x\" : null;\n"
        "    }\n"
        "    static int size(boolean flag) {\n"
        "        String value = find(flag);\n"
        "        return value.length(); // PAIR NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE\n"
        "    }\n"
        "}\n"
    ),
}


def test_error_prone_reports_each_issue_that_it_shares_with_pmd_or_spotbugs_at_their_line(tmp_path: Path) -> None:
    files = {**_PAIR_FILES, f"{_SOURCES}/p/E.java": _ERROR_CASES, **_SHARED_CASES}
    target, build = _target(tmp_path, files)
    result = _errorprone(tmp_path, target, build)
    found = {(name, line, rule) for name, line, rule, _ in _found(result)}
    markers = [item for marker in ("// PAIR ", "// TRUE ", "// WARNING ") for item in _markers(files, marker)]
    wanted = sorted({
        (name, line, check)
        for check, partners in _partners().items()
        for name, line, rule in markers if rule in partners
    })
    assert [item for item in wanted if item not in found] == []
    assert {check for _, _, check in wanted} == set(_partners())
    # The merged view counts each shared issue once, and names Error Prone with the other tools.
    low = spotbugs.SpotBugsRunner(_LOCK, Configuration(raw={"spotbugs_threshold": "low"}), process.SubprocessRunner(),
                                  build=build).run(_context(tmp_path, target))
    rules = pmd.PmdRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), build=build).run(
        _context(tmp_path, target)
    )
    merged = normalizer.normalize([result, low, rules]).merged()
    joined = {(item.uri, item.start_line) for item in merged if "errorprone" in item.tools and len(item.tools) > 1}
    assert [item for item in {(name, line) for name, line, _ in wanted} if item not in joined] == []


_NULL_MARKED = {
    f"{_SOURCES}/org/jspecify/annotations/NullMarked.java": (
        "package org.jspecify.annotations;\n"
        "import java.lang.annotation.*;\n"
        "@Retention(RetentionPolicy.RUNTIME)\n"
        "public @interface NullMarked {}\n"
    ),
    f"{_SOURCES}/org/jspecify/annotations/Nullable.java": (
        "package org.jspecify.annotations;\n"
        "import java.lang.annotation.*;\n"
        "@Target(ElementType.TYPE_USE)\n"
        "@Retention(RetentionPolicy.RUNTIME)\n"
        "public @interface Nullable {}\n"
    ),
    f"{_SOURCES}/p/M.java": (
        "package p;\n"
        "import org.jspecify.annotations.NullMarked;\n"
        "import org.jspecify.annotations.Nullable;\n"
        "@NullMarked\n"
        "public class M {\n"
        "    @Nullable String find(int key) { return key > 0 ? \"x\" : null; }\n"
        "    int size(int key) { return find(key).length(); } // NULLAWAY\n"
        "    int safe(int key) { String s = find(key); return s == null ? 0 : s.length(); }\n"
        "}\n"
    ),
    f"{_SOURCES}/q/U.java": (
        "package q;\n"
        "public class U {\n"
        "    String name;\n"
        "    int size() { return name.length(); }\n"
        "}\n"
    ),
}


def test_nullaway_checks_the_code_that_jspecify_marks_and_honors_its_suppression(tmp_path: Path) -> None:
    target, build = _target(tmp_path, _NULL_MARKED)
    result = _errorprone(tmp_path, target, build)
    nulls = [(name, line) for name, line, rule, level in _found(result) if rule == "NullAway"]
    assert nulls == [(f"{_SOURCES}/p/M.java", 7)]
    assert "NullAway checked the code that JSpecify's @NullMarked marks" in result.message
    off = _errorprone(tmp_path, target, build, {"errorprone_skip": ["NullAway"]})
    assert not [rule for _, _, rule, _ in _found(off) if rule == "NullAway"]
    # NullAway checks @NullMarked code in any package, and the setting adds the packages that it names.
    named = _errorprone(tmp_path, target, build, {"nullaway_annotated_packages": ["q"]})
    assert [(name, line) for name, line, rule, _ in _found(named) if rule == "NullAway"] == [
        (f"{_SOURCES}/p/M.java", 7), (f"{_SOURCES}/q/U.java", 3)
    ]


_NULLABLE_ONLY = {
    f"{_SOURCES}/javax/annotation/Nullable.java": (
        "package javax.annotation;\n"
        "import java.lang.annotation.*;\n"
        "@Retention(RetentionPolicy.RUNTIME)\n"
        "public @interface Nullable {}\n"
    ),
    f"{_SOURCES}/r/N.java": (
        "package r;\n"
        "import javax.annotation.Nullable;\n"
        "public class N {\n"
        "    @Nullable String find(int key) { return key > 0 ? \"x\" : null; }\n"
        "    int size(int key) { return find(key).length(); }\n"
        "    @SuppressWarnings(\"NullAway\") int hidden(int key) { return find(key).length(); }\n"
        "}\n"
    ),
}


def test_nullaway_checks_the_packages_that_use_a_nullable_annotation(tmp_path: Path) -> None:
    target, build = _target(tmp_path, _NULLABLE_ONLY)
    result = _errorprone(tmp_path, target, build)
    assert [(name, line) for name, line, rule, _ in _found(result) if rule == "NullAway"] == [
        (f"{_SOURCES}/r/N.java", 5)
    ]
    assert "r" in result.message.split("their subpackages: ")[1]
    # NullAway checks its own @SuppressWarnings names, so it honors them in each mode, and the summary says so.
    strict = _errorprone(tmp_path, target, build, mode="never")
    assert [line for _, line, rule, _ in _found(strict) if rule == "NullAway"] == [5]
    assert "NullAway still honors" in strict.message


_SUPPRESSED = {
    f"{_SOURCES}/p/S.java": (
        "package p;\n"
        "public class S {\n"
        "    private int x;\n"
        "    @SuppressWarnings(\"SelfAssignment\") void hidden() { x = x; }\n"
        "    void shown() { x = x; }\n"
        "    @SuppressWarnings(\"deprecation\") Integer old() { return new Integer(3); }\n"
        "    Integer older() { return new Integer(4); }\n"
        "}\n"
    ),
}


def test_error_prone_honors_suppress_warnings_only_in_the_mode_always(tmp_path: Path) -> None:
    target, build = _target(tmp_path, _SUPPRESSED)
    honored = _errorprone(tmp_path, target, build)
    assert [line for _, line, rule, _ in _found(honored) if rule == "SelfAssignment"] == [5]
    for mode in ("forepass", "never"):
        strict = _errorprone(tmp_path, target, build, mode=mode)
        assert [line for _, line, rule, _ in _found(strict) if rule == "SelfAssignment"] == [4, 5]
        assert "ignored each @SuppressWarnings annotation" in strict.message
    removal = {line for _, line, rule, _ in _found(honored) if rule == "removal"}
    assert 7 in removal
    skipped = _errorprone(tmp_path, target, build, {"errorprone_skip": ["SelfAssignment", "deprecation"]})
    found = {rule for _, _, rule, _ in _found(skipped)}
    assert "SelfAssignment" not in found and not found & {"deprecation", "removal"}


def test_no_secret_value_reaches_a_message(tmp_path: Path) -> None:
    planted = (
        "package p;\n"
        "public class P {\n"
        "    String a() { return String.format(\"Zq7MarkerSecret91 %d\", \"Zq7MarkerSecret92\"); }\n"
        "    boolean b(String s) { return s == \"Zq7MarkerSecret93\"; }\n"
        "    String[] c(String s) { return s.split(\"Zq7MarkerSecret94\"); }\n"
        "    void d() { \"Zq7MarkerSecret95\".trim(); }\n"
        "}\n"
    )
    target, build = _target(tmp_path, {f"{_SOURCES}/p/P.java": planted})
    result = _errorprone(tmp_path, target, build)
    assert len(_found(result)) >= 3
    assert "Zq7Marker" not in json.dumps(result.sarif) and "Zq7Marker" not in result.message


def test_a_clean_target_gives_no_finding(tmp_path: Path) -> None:
    clean = (
        "package p;\n"
        "import java.util.List;\n"
        "/** Holds names. */\n"
        "public final class C {\n"
        "    private final List<String> names;\n"
        "    /** Copies the names. */\n"
        "    public C(List<String> names) { this.names = List.copyOf(names); }\n"
        "    /** Returns the count of names. */\n"
        "    public int count() { return names.size(); }\n"
        "}\n"
    )
    target, build = _target(tmp_path, {f"{_SOURCES}/p/C.java": clean})
    result = _errorprone(tmp_path, target, build)
    assert _found(result) == []
    assert "reported 0 finding(s)" in result.message


def test_the_java_build_wrapper_records_each_call_and_passes_maven_s_jvm_options(tmp_path: Path) -> None:
    meta = tmp_path / "meta"
    meta.mkdir()
    (tmp_path / "args").write_text('"-version"\n')
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp",
         "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{tmp_path / 'args'}:/in/args:ro",
         "-v", f"{meta}:/work/meta", "-e", "MAVEN_OPTS=-XshowSettings:properties", "--entrypoint",
         java_build.JAVAC_RECORD, _LOCK.get("java-build").source, "@/in/args"],
        capture_output=True, text=True, check=True,
    )
    assert "javac 21" in result.stdout + result.stderr
    assert "java.home" in result.stderr
    records = list((meta / "javac").glob("*.args"))
    assert [java_build.parse_javac_record(path.read_text()) for path in records] == [["-version"]]


def test_a_recorded_call_and_a_module_without_one_both_run(tmp_path: Path) -> None:
    target, build = _target(tmp_path, {f"{_SOURCES}/p/E.java": _ERROR_CASES})
    module = build.build.modules[0]
    workdir = build.build.workdir
    source = f"/work/src/{_SOURCES}/p/E.java"
    # An option can hold a line break, as a POM's multi-line <arg> does.
    record = ("-d", f"/work/{module.classes.relative_to(workdir).as_posix()}", "-g", "-Xlint:all", "-Werror",
              "-Aforepass.note=one\ntwo", source)
    recorded = java_build.JavaModule(module.folder, module.classes, module.classpath, module.sources, javac=(record,))
    build.build = java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="built",
                                       modules=(recorded,), workdir=workdir)
    from_record = _errorprone(tmp_path, target, build)
    assert "had no record" not in from_record.message
    assert {rule for _, _, rule, level in _found(from_record) if level == "error"} == errorprone.ERROR_CHECKS


def test_a_target_s_own_flags_add_checks_and_do_not_hide_findings(tmp_path: Path) -> None:
    planted = (
        "package p;\n"
        "public class O {\n"
        "    private int x;\n"
        "    void same() { x = x; }\n"
        "    void print() { System.out.println(\"x\"); }\n"
        "}\n"
    )
    target, build = _target(tmp_path, {f"{_SOURCES}/p/O.java": planted})
    module = build.build.modules[0]
    workdir = build.build.workdir
    record = (
        "-d", f"/work/{module.classes.relative_to(workdir).as_posix()}",
        "-Xplugin:ErrorProne -Xep:SystemOut:WARN -Xep:SelfAssignment:OFF", f"/work/src/{_SOURCES}/p/O.java",
    )
    recorded = java_build.JavaModule(module.folder, module.classes, module.classpath, module.sources, javac=(record,))
    build.build = java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="built",
                                       modules=(recorded,), workdir=workdir)
    result = _errorprone(tmp_path, target, build)
    found = {(line, rule) for _, line, rule, _ in _found(result)}
    assert {(4, "SelfAssignment"), (5, "SystemOut")} <= found
    assert "enable 1 check(s) that are off by default, such as SystemOut" in result.message
    assert "disable 1 check(s), such as SelfAssignment" in result.message
