# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 50f7b3bf-68b8-4b4f-8801-fd2604fa3560
# Created: 2026

# COMPONENT: ForePassSpotBugsImageTests
# PURPOSE: Runs the self-built SpotBugs image on planted classes, and checks ForePass's pattern lists against it.
# RELATES: [[ForePassSpotBugsRunner]] [[ForePassPmdRunner]] [[ForePassCategories]]
# FLOW: pytest -> planted sources -> javac in the image -> real SpotBugs and PMD runs -> results
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1, offline, on planted code under pytest's temporary folder.

import functools
import json
import os
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import SPOTBUGS_CATEGORY_NAMES, Configuration
from forepass.normalizer import categories
from forepass.normalizer import core as normalizer
from forepass.runners import base
from forepass.runners.code_security import java_build, pmd, spotbugs

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_SOURCES = "src/main/java"


@functools.cache
def _pattern_table() -> dict[str, tuple[str, str | None]]:
    """Returns the SpotBugs category and the CWE of each bug pattern in the pinned image, from each findbugs.xml."""
    script = (
        "cd /tmp && jar xf /opt/spotbugs/lib/spotbugs.jar findbugs.xml && cat findbugs.xml && printf '\\n@@\\n'"
        " && rm findbugs.xml && jar xf /opt/findsecbugs/findsecbugs-plugin.jar findbugs.xml && cat findbugs.xml"
    )
    done = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--entrypoint", "sh",
         _LOCK.get("spotbugs").source, "-c", script],
        capture_output=True, text=True, check=True,
    )
    patterns: dict[str, tuple[str, str | None]] = {}
    for part in done.stdout.split("\n@@\n"):
        for item in ET.fromstring(part.strip()).findall("BugPattern"):
            patterns[item.get("type")] = (item.get("category"), item.get("cweid"))
    return patterns


def _bug_patterns() -> dict[str, str]:
    """Returns the SpotBugs category of each bug pattern in the pinned image."""
    return {pattern: category for pattern, (category, _) in _pattern_table().items()}


def test_each_pattern_that_forepass_names_is_in_the_pinned_image() -> None:
    patterns = _bug_patterns()
    assert set(patterns.values()) == set(SPOTBUGS_CATEGORY_NAMES)
    named = {*spotbugs.ERROR_PATTERNS, *categories.SPOTBUGS_PATTERN_CATEGORIES}
    assert not named - set(patterns), sorted(named - set(patterns))
    for rule_id in categories.SAME_ISSUE_RULES:
        if rule_id.startswith(categories.SPOTBUGS_RULE_PREFIX):
            spotbugs_category, pattern = rule_id.removeprefix(categories.SPOTBUGS_RULE_PREFIX).split(".")
            assert patterns.get(pattern, "").lower() == spotbugs_category, rule_id


def test_the_pattern_list_matches_the_image_and_each_pattern_has_a_decided_row() -> None:
    patterns = _bug_patterns()
    assert spotbugs.known_patterns() == patterns
    assert spotbugs.known_cwes() == {pattern: cwe for pattern, (_, cwe) in _pattern_table().items() if cwe}
    category_map = categories.CategoryMap()
    for pattern, spotbugs_category in patterns.items():
        rule_id = f"spotbugs.{spotbugs_category.lower()}.{pattern}"
        category = category_map.category_of("spotbugs", rule_id)
        assert category is not None, rule_id
        row = categories.spotbugs_row(rule_id, None)
        if spotbugs_category == "SECURITY" and row is None:
            continue
        assert row is None or int(row[1:3]) == int(category), f"{rule_id} row {row} is not in category {category}"


def test_each_pattern_has_a_row_in_its_category_or_reports_no_defect() -> None:
    patterns = _pattern_table()
    category_map = categories.CategoryMap()
    unplaced, misplaced = [], []
    for pattern, (spotbugs_category, cwe) in patterns.items():
        rule_id = f"spotbugs.{spotbugs_category.lower()}.{pattern}"
        row = categories.spotbugs_row(rule_id, cwe)
        if row is None and pattern not in categories.SPOTBUGS_NOT_DEFECTS:
            unplaced.append(rule_id)
        if row is not None and int(row[1:3]) != int(category_map.category_of("spotbugs", rule_id)):
            misplaced.append(rule_id)
    assert (unplaced, misplaced) == ([], [])
    grouped = {name for names in categories._SPOTBUGS_GROUPED_ROWS.values() for name in names}
    assert grouped | categories.SPOTBUGS_NOT_DEFECTS <= set(patterns)


def _compile(tmp_path: Path, files: dict[str, str]) -> "tuple[Path, _StubBuild]":
    """Writes the planted target, compiles it in the SpotBugs image, and returns the target and its build."""
    target = tmp_path / "t"
    for name, text in files.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")
    workdir = tmp_path / "copy" / "scratch" / "java-build"
    classes = workdir / "src" / "target" / "classes"
    classes.mkdir(parents=True)
    names = [name.removeprefix(f"{_SOURCES}/") for name in files if name.startswith(_SOURCES)]
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp",
         "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{target / _SOURCES}:/s:ro", "-v", f"{classes}:/out",
         "--entrypoint", "javac", _LOCK.get("spotbugs").source, "-nowarn", "-g", "-d", "/out",
         *(f"/s/{name}" for name in names)],
        capture_output=True, text=True, check=True,
    )
    return target, _StubBuild(workdir, classes)


class _StubBuild:
    """Stands in for the Java build stage, with the planted classes as the one module's classes."""

    def __init__(self, workdir: Path, classes: Path) -> None:
        module = java_build.JavaModule(folder="", classes=classes, classpath=(), sources=(_SOURCES,))
        self.build = java_build.JavaBuild(
            path="forepass", status=base.RunnerStatus.RAN, message="built", modules=(module,), workdir=workdir
        )

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


def _context(tmp_path: Path, target: Path, mode: str = "always") -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, inline_suppressions=mode)


def _spotbugs(tmp_path: Path, target: Path, build: _StubBuild, raw: dict | None = None, mode: str = "always"):
    runner = spotbugs.SpotBugsRunner(_LOCK, Configuration(raw=raw or {}), process.SubprocessRunner(), build=build)
    result = runner.run(_context(tmp_path, target, mode))
    assert result.status is base.RunnerStatus.RAN, result.message
    return result


def _found(result: base.RunnerResult) -> list[tuple[str, int | None, str, str]]:
    return sorted((
        (
            item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            item["locations"][0]["physicalLocation"].get("region", {}).get("startLine"),
            item["ruleId"].split(".")[-1],
            item["level"],
        )
        for item in result.sarif["runs"][0]["results"]
    ), key=lambda row: (row[0], row[1] or 0, row[2]))


def _markers(files: dict[str, str], marker: str) -> list[tuple[str, int, str]]:
    return sorted(
        (name, number, rule)
        for name, text in files.items()
        for number, line in enumerate(text.splitlines(), 1)
        if marker in line
        for rule in line.split(marker)[1].split()
    )


# Each error pattern's true case carries "// TRUE <pattern>". Each other method is a near miss that gives no error. A
# "// WARNING <pattern>" line is a case that a pattern reports as a warning, because such code can work.
_ERROR_CASES = (
    "package p;\n"
    "\n"
    "import java.util.List;\n"
    "\n"
    "public class E {\n"
    "    private Object cached;\n"
    "    private volatile Object safe;\n"
    "    private int x;\n"
    "\n"
    "    boolean broken(String s) { return s != null || s.length() > 0; } // TRUE NP_ALWAYS_NULL\n"
    "    boolean fine(String s) { return s != null && s.length() > 0; }\n"
    "    boolean late(String s) { return s.length() > 0 && s != null; }"
    " // WARNING RCN_REDUNDANT_NULLCHECK_WOULD_HAVE_BEEN_A_NPE\n"
    "    boolean early(String s) { return s != null && s.length() > 0; }\n"
    "    boolean nan(double d) { return d == Double.NaN; } // TRUE FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER\n"
    "    boolean notNan(double d) { return Double.isNaN(d); }\n"
    "    Integer[] cast(List<Integer> list) { return (Integer[]) list.toArray(); }"
    " // TRUE BC_IMPOSSIBLE_DOWNCAST_OF_TOARRAY\n"
    "    Integer[] typed(List<Integer> list) { return list.toArray(new Integer[0]); }\n"
    "    boolean mismatch(List<String> names) { return names.contains(Integer.valueOf(1)); }"
    " // WARNING GC_UNRELATED_TYPES\n"
    "    boolean match(List<String> names) { return names.contains(\"a\"); }\n"
    "    boolean unrelated(String s) { return s.equals(Integer.valueOf(1)); } // WARNING EC_UNRELATED_TYPES\n"
    "    boolean related(String s, CharSequence c) { return s.equals(c); }\n"
    "    void same() { x = x; } // TRUE SA_FIELD_SELF_ASSIGNMENT\n"
    "    void set(int x) { this.x = x; }\n"
    "    int local(int a) { a = a; return a; } // TRUE SA_LOCAL_SELF_ASSIGNMENT\n"
    "    int copy(int a) { int b = a; return b; }\n"
    "    int forever(int n) { return forever(n) + 1; } // TRUE IL_INFINITE_RECURSIVE_LOOP\n"
    "    int countdown(int n) { return n <= 0 ? 0 : countdown(n - 1) + 1; }\n"
    "    Object dcl() {\n"
    "        if (cached == null) { synchronized (this) { if (cached == null) { cached = new Object(); } } }"
    " // WARNING DC_DOUBLECHECK\n"
    "        return cached;\n"
    "    }\n"
    "    Object dclVolatile() {\n"
    "        if (safe == null) { synchronized (this) { if (safe == null) { safe = new Object(); } } }\n"
    "        return safe;\n"
    "    }\n"
    "}\n"
)


def test_each_error_pattern_fires_only_on_its_true_case(tmp_path: Path) -> None:
    files = {f"{_SOURCES}/p/E.java": _ERROR_CASES}
    target, build = _compile(tmp_path, files)
    result = _spotbugs(tmp_path, target, build)
    errors = [(name, line, rule) for name, line, rule, level in _found(result) if level == "error"]
    assert errors == _markers(files, "// TRUE ")
    assert {rule for _, _, rule in errors} == spotbugs.ERROR_PATTERNS
    warnings = {(name, line, rule) for name, line, rule, level in _found(result) if level == "warning"}
    assert [item for item in _markers(files, "// WARNING ") if item not in warnings] == []


# Code that works, which a pattern of the same kind as the error patterns reports. Each line carries its pattern.
_WORKING_CASES = {
    f"{_SOURCES}/p/Point.java": (
        "package p;\npublic final class Point { private final int x; Point(int x) { this.x = x; } }\n"
    ),
    f"{_SOURCES}/p/Sq.java": (
        "package p;\npublic class Sq {\n"
        "    public boolean equals(Object o) { return o instanceof Sq || o instanceof Ci; }\n"
        "    public int hashCode() { return 1; }\n}\n"
    ),
    f"{_SOURCES}/p/Ci.java": (
        "package p;\npublic class Ci {\n"
        "    public boolean equals(Object o) { return o instanceof Sq || o instanceof Ci; }\n"
        "    public int hashCode() { return 1; }\n}\n"
    ),
    f"{_SOURCES}/p/W.java": (
        "package p;\n"
        "import java.util.List;\n"
        "public class W {\n"
        "    private Point point;\n"
        "    Point lazy() {\n"
        "        if (point == null) { synchronized (this) { if (point == null) { point = new Point(1); } } }"
        " // WARNING DC_DOUBLECHECK\n"
        "        return point;\n"
        "    }\n"
        "    boolean cross(Sq s, Ci c) { return s.equals(c); } // WARNING EC_UNRELATED_TYPES\n"
        "    boolean inCross(List<Sq> all, Ci c) { return all.contains(c); } // WARNING GC_UNRELATED_TYPES\n"
        "}\n"
    ),
}


def test_patterns_that_report_working_code_are_warnings(tmp_path: Path) -> None:
    target, build = _compile(tmp_path, _WORKING_CASES)
    result = _spotbugs(tmp_path, target, build, {"spotbugs_threshold": "low"})
    found = {(name, line, rule): level for name, line, rule, level in _found(result)}
    wanted = _markers(_WORKING_CASES, "// WARNING ")
    assert {item: found.get(item) for item in wanted} == dict.fromkeys(wanted, "warning")


# Each "// PAIR" line names the PMD rule and the SpotBugs patterns that report its issue at that line. Together the
# lines cover each PMD and SpotBugs group of `categories.SAME_ISSUE_RULES`.
_PAIR_CASES = (
    "package p;\n"
    "\n"
    "import java.io.FileInputStream;\n"
    "import java.io.IOException;\n"
    "import java.io.InputStream;\n"
    "import java.sql.Connection;\n"
    "import java.sql.DriverManager;\n"
    "import java.sql.SQLException;\n"
    "import java.util.List;\n"
    "\n"
    "public class X {\n"
    "    private int x;\n"
    "    static int counter;\n"
    "    private static X instance;\n"
    "    X(int v) { this.x = v; counter = v; }"
    " // PAIR AssignmentToNonFinalStatic ST_WRITE_TO_STATIC_FROM_INSTANCE_METHOD\n"
    "    static X get() {\n"
    "        if (instance == null) { instance = new X(0); } // PAIR NonThreadSafeSingleton LI_LAZY_INIT_STATIC\n"
    "        return instance;\n"
    "    }\n"
    "    void floats() { for (float f = 0; f < 1; f += 0.1f) { } }"
    " // PAIR DontUseFloatTypeForLoopIndices FL_FLOATS_AS_LOOP_COUNTERS\n"
    "    int hashcode() { return 1; } // PAIR SuspiciousHashcodeMethodName NM_LCASE_HASHCODE\n"
    "    int dead(int a) { int b = a * 2; b = 3; return a; } // PAIR UnusedAssignment DLS_DEAD_LOCAL_STORE\n"
    "    static java.text.SimpleDateFormat fmt = new java.text.SimpleDateFormat(\"yyyy\", java.util.Locale.ROOT);\n"
    "\n"
    "    boolean eqNull(String s) { return s.equals(null); } // PAIR EqualsNull EC_NULL_ARG\n"
    "    String upper(String s) { return s.toUpperCase(); } // PAIR UseLocaleWithCaseConversions DM_CONVERT_CASE\n"
    "    boolean nan(double d) { return d == Double.NaN; } // PAIR ComparisonWithNaN FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER\n"
    "    Integer[] cast(List<Integer> list) { return (Integer[]) list.toArray(); }"
    " // PAIR ClassCastExceptionWithToArray BC_IMPOSSIBLE_DOWNCAST_OF_TOARRAY\n"
    "    void same() { x = x; } // PAIR IdempotentOperations SA_FIELD_SELF_ASSIGNMENT\n"
    "    int local(int a) { a = a; return a; } // PAIR IdempotentOperations SA_LOCAL_SELF_ASSIGNMENT\n"
    "    void run(Thread t) { t.run(); } // PAIR DontCallThreadRun RU_INVOKE_RUN\n"
    "    synchronized void wake() { notify(); } // PAIR UseNotifyAllInsteadOfNotify NO_NOTIFY_NOT_NOTIFYALL\n"
    "    void fin() throws Throwable { finalize(); } // PAIR AvoidCallingFinalize FI_EXPLICIT_INVOCATION\n"
    "    int sw(int a) { switch (a) { case 1: a++; case 2: return a; default: return 0; } }"
    " // PAIR ImplicitSwitchFallThrough SF_SWITCH_FALLTHROUGH\n"
    "    private void unused() { } // PAIR UnusedPrivateMethod UPM_UNCALLED_PRIVATE_METHOD\n"
    "    boolean broken(String s) { return s != null || s.length() > 0; } // PAIR BrokenNullCheck NP_ALWAYS_NULL\n"
    "    boolean late(String s) { return s.length() > 0 && s != null; }"
    " // PAIR MisplacedNullCheck RCN_REDUNDANT_NULLCHECK_WOULD_HAVE_BEEN_A_NPE\n"
    "    void jumbled() { for (int i = 0; i < 3; i++) { for (int j = 0; j < 3; i++) { } } }"
    " // PAIR JumbledIncrementer IL_INFINITE_LOOP\n"
    "    boolean mismatch(List<String> names) { return names.contains(Integer.valueOf(1)); }"
    " // PAIR CollectionTypeMismatch GC_UNRELATED_TYPES\n"
    "    int stream(String f) throws IOException { InputStream in = new FileInputStream(f); return in.read(); }"
    " // PAIR CloseResource OS_OPEN_STREAM OBL_UNSATISFIED_OBLIGATION\n"
    "    boolean jdbc(String url) throws SQLException { Connection c = DriverManager.getConnection(url);"
    " return c.isReadOnly(); } // PAIR CloseResource ODR_OPEN_DATABASE_RESOURCE\n"
    "    String date() { return fmt.format(new java.util.Date()); }"
    " // PAIR UnsynchronizedStaticFormatter STCAL_INVOKE_ON_STATIC_DATE_FORMAT_INSTANCE\n"
    "    Integer box() { return new Integer(3); } // PAIR PrimitiveWrapperInstantiation DM_NUMBER_CTOR\n"
    "    java.math.BigDecimal dec() { return new java.math.BigDecimal(0.1); }"
    " // PAIR AvoidDecimalLiteralsInBigDecimalConstructor DMI_BIGDECIMAL_CONSTRUCTED_FROM_DOUBLE\n"
    "    byte[] key() { return new javax.crypto.spec.SecretKeySpec(\"0123456789abcdef\".getBytes(), \"AES\")"
    ".getEncoded(); } // PAIR HardCodedCryptoKey HARD_CODE_KEY\n"
    "    void iv() { byte[] iv = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};"
    " new javax.crypto.spec.IvParameterSpec(iv); } // PAIR InsecureCryptoIv STATIC_IV\n"
    "    public boolean equals(Object o) { return o == this; }"
    " // PAIR OverrideBothEqualsAndHashcode HE_EQUALS_USE_HASHCODE\n"
    "}\n"
)


_PAIR_FILES = {
    f"{_SOURCES}/p/X.java": _PAIR_CASES,
    f"{_SOURCES}/p/Z1.java": (
        "package p;\n"
        "public class Z1 implements Comparable<Z1> {\n"
        "    int v;\n"
        "    public int compareTo(Z1 o) { return Integer.compare(v, o.v); }"
        " // PAIR OverrideBothEqualsAndHashCodeOnComparable EQ_COMPARETO_USE_OBJECT_EQUALS\n"
        "}\n"
    ),
    f"{_SOURCES}/p/Z2.java": (
        "package p;\n"
        "public class Z2 {\n"
        "    public boolean equals(Z2 other) { return other != null; }"
        " // PAIR SuspiciousEqualsMethodName EQ_SELF_USE_OBJECT\n"
        "}\n"
    ),
}


def test_pmd_and_spotbugs_report_each_shared_issue_at_one_line(tmp_path: Path) -> None:
    files = _PAIR_FILES
    target, build = _compile(tmp_path, files)
    # The low threshold shows the twins that SpotBugs ranks below its default, such as DM_CONVERT_CASE.
    low = _spotbugs(tmp_path, target, build, {"spotbugs_threshold": "low"})
    found = {(name, line, rule) for name, line, rule, _ in _found(low)}
    result = pmd.PmdRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), build=build).run(
        _context(tmp_path, target)
    )
    assert result.status is base.RunnerStatus.RAN, result.message
    found |= {(name, line, rule) for name, line, rule, _ in _found(result)}
    wanted = _markers(files, "// PAIR ")
    assert [item for item in wanted if item not in found] == []
    # The merged view counts each pair once, and names both tools.
    merged = normalizer.normalize([low, result]).merged()
    lines = sorted({(name, line) for name, line, _ in wanted})
    joined = {(item.uri, item.start_line) for item in merged if set(item.tools) == {"pmd", "spotbugs"}}
    assert [item for item in lines if item not in joined] == []
    # The groups that hold a PMD rule. Error Prone's lines are in its own image test.
    with_pmd = {key for rule_id, key in categories.SAME_ISSUE_RULES.items() if rule_id.startswith("pmd.")}
    groups = {
        rule_id.split(".")[-1] for rule_id, key in categories.SAME_ISSUE_RULES.items()
        if key in with_pmd and key.startswith("java-") and rule_id.startswith(("pmd.", "spotbugs."))
    }
    assert groups == {rule for _, _, rule in wanted}


_SUPPRESSED = {
    "src/main/java/edu/umd/cs/findbugs/annotations/SuppressFBWarnings.java": (
        "package edu.umd.cs.findbugs.annotations;\n"
        "import java.lang.annotation.*;\n"
        "@Retention(RetentionPolicy.CLASS)\n"
        "public @interface SuppressFBWarnings { String[] value() default {}; String justification() default \"\"; }\n"
    ),
    "src/main/java/p/S.java": (
        "package p;\n"
        "import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;\n"
        "public class S {\n"
        "    private int x;\n"
        "    @SuppressFBWarnings(value = \"SA_FIELD_SELF_ASSIGNMENT\", justification = \"planted\")\n"
        "    void hidden() { x = x; }\n"
        "    void shown() { x = x; }\n"
        "    public java.util.Date when;\n"
        "}\n"
    ),
}


def test_spotbugs_honors_its_annotation_in_each_mode_and_the_skip_setting_drops_patterns(tmp_path: Path) -> None:
    target, build = _compile(tmp_path, _SUPPRESSED)
    strict = _spotbugs(tmp_path, target, build, mode="never")
    assert [(line, rule) for _, line, rule, _ in _found(strict) if rule.startswith("SA_")] == [
        (7, "SA_FIELD_SELF_ASSIGNMENT")
    ]
    assert "SpotBugs still honors each @SuppressFBWarnings annotation" in strict.message
    skipped = _spotbugs(tmp_path, target, build, {"spotbugs_skip": ["CORRECTNESS"]})
    assert not [rule for _, _, rule, _ in _found(skipped) if rule.startswith("SA_")]
    assert "omitting CORRECTNESS" in skipped.message


def test_no_secret_value_reaches_a_message(tmp_path: Path) -> None:
    planted = (
        "package p;\n"
        "import java.sql.*;\n"
        "public class P {\n"
        "    static final String PW = \"Zq7MarkerSecret91\";\n"
        "    Connection a(String url) throws SQLException {"
        " return DriverManager.getConnection(url, \"admin\", \"Zq7MarkerSecret92\"); }\n"
        "    Connection b(String url) throws SQLException { return DriverManager.getConnection(url, \"admin\", PW); }\n"
        "    byte[] key() { return new javax.crypto.spec.SecretKeySpec(\"Zq7MarkerSecret93\".getBytes(), \"AES\")"
        ".getEncoded(); }\n"
        "}\n"
    )
    target, build = _compile(tmp_path, {f"{_SOURCES}/p/P.java": planted})
    result = _spotbugs(tmp_path, target, build, {"spotbugs_threshold": "low"})
    rules = {rule for _, _, rule, _ in _found(result)}
    assert {"DMI_CONSTANT_DB_PASSWORD", "HARD_CODE_PASSWORD", "HARD_CODE_KEY"} <= rules
    assert "Zq7Marker" not in json.dumps(result.sarif)


def test_a_clean_target_gives_no_finding(tmp_path: Path) -> None:
    clean = (
        "package p;\n"
        "import java.util.List;\n"
        "public final class C {\n"
        "    private final List<String> names;\n"
        "    public C(List<String> names) { this.names = List.copyOf(names); }\n"
        "    public int count() { return names.size(); }\n"
        "}\n"
    )
    target, build = _compile(tmp_path, {f"{_SOURCES}/p/C.java": clean})
    result = _spotbugs(tmp_path, target, build)
    assert _found(result) == []
    assert "reported 0 finding(s)" in result.message
