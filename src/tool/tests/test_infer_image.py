# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9e98b663-9a4f-4d95-b4a6-a232a93ebdd9
# Created: 2026

# COMPONENT: ForePassInferImageTests
# PURPOSE: Runs the self-built Infer image on planted Java code, and checks ForePass's issue type list against it.
# RELATES: [[ForePassInferRunner]] [[ForePassSpotBugsRunner]] [[ForePassCategories]]
# FLOW: pytest -> planted sources -> javac -> real Infer and SpotBugs runs -> findings and merge keys
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1, offline, on planted code under pytest's temporary folder.

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from test_spotbugs_image import _SOURCES, _compile, _context, _spotbugs

from forepass.core import process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import infer

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_DATA = Path(__file__).resolve().parents[1] / "forepass" / "data" / "infer-issue-types.txt"

_PLANTED = {
    f"{_SOURCES}/demo/Planted.java": """package demo;

import java.io.FileInputStream;
import java.io.IOException;

public class Planted {
    private int count;

    public synchronized void add() {
        count++;
    }

    public void reset() {
        count = 0;
    }

    static String name(boolean flag) {
        String value = flag ? "x" : null;
        return value.trim();
    }

    static int read(String path) throws IOException {
        FileInputStream in = new FileInputStream(path);
        return in.read();
    }

    static String hidden(boolean flag) {
        String value = flag ? "x" : null;
        // @infer-ignore NULLPTR_DEREFERENCE
        return value.trim();
    }

    static String request() {
        return System.getenv("REQUEST");
    }

    static void execute(String command) {
    }

    static void flow() {
        execute(request());
    }

    @SuppressLint("Null Dereference")
    static String linted(boolean flag) {
        String value = flag ? "x" : null;
        return value.trim();
    }

    @IgnoreNullDereference
    static String named(boolean flag) {
        String value = flag ? "x" : null;
        return value.trim();
    }
}
""",
    f"{_SOURCES}/demo/User.java": """package demo;

public class User {
    private String cached;

    public synchronized void set(String value) {
        cached = value;
    }

    public String get() {
        return cached;
    }
}
""",
    f"{_SOURCES}/demo/SuppressLint.java": """package demo;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;

@Retention(RetentionPolicy.CLASS)
public @interface SuppressLint {
    String[] value();
}
""",
    f"{_SOURCES}/demo/IgnoreNullDereference.java": """package demo;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;

@Retention(RetentionPolicy.CLASS)
public @interface IgnoreNullDereference {
}
""",
}


def _image_list(kind: str) -> list[list[str]]:
    done = subprocess.run(
        ["docker", "run", "--rm", "--platform", infer.PLATFORM, "--network", "none", "--read-only", "--tmpfs", "/tmp",
         "-e", "HOME=/tmp", "--entrypoint", "infer", _LOCK.get("infer").source, "help", f"--list-{kind}"],
        capture_output=True, text=True, check=True,
    )
    # Each list goes to standard output, and its header to standard error.
    return [line.split(":") for line in dict.fromkeys(done.stdout.splitlines()) if line.count(":") >= 4]


def test_the_issue_type_list_matches_the_image() -> None:
    checkers = {fields[0]: fields for fields in _image_list("checkers")}
    java = {name for name, fields in checkers.items() if fields[3] != "No" and fields[1] != "Internal"}
    assert java == set(infer.JAVA_CHECKERS)
    expected = {
        fields[0]: (fields[6], "on" if fields[5] == "true" else "off", fields[1])
        for fields in _image_list("issue-types") if len(fields) >= 7 and fields[6] in java
    }
    listed = {}
    for line in _DATA.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, checker, enabled, _row, readable = line.split(maxsplit=4)
            listed[name] = (checker, enabled, readable)
    assert listed == expected


def _run(tmp_path: Path, mode: str = "always", config: str | None = None):
    target, build = _compile(tmp_path, _PLANTED)
    shutil.copytree(target, build.build.workdir / "src", dirs_exist_ok=True)
    if config is not None:
        (build.build.workdir / "src" / ".inferconfig").write_text(config, encoding="utf-8")
    runner = infer.InferRunner(_LOCK, Configuration(raw={"infer": True}), process.SubprocessRunner(), build=build)
    result = runner.run(_context(tmp_path, target, mode))
    assert result.status is base.RunnerStatus.RAN, result.message
    return target, build, result


def _found(result: base.RunnerResult, name: str = "Planted.java") -> set[tuple[str, int | None, str, str]]:
    return {
        (item["ruleId"].removeprefix("infer."), item["locations"][0]["physicalLocation"]["region"].get("startLine"),
         item["level"], item["properties"]["forepass/row"])
        for item in result.sarif["runs"][0]["results"]
        if item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(f"/{name}")
    }


def test_infer_finds_the_planted_race_null_and_leak(tmp_path: Path) -> None:
    _, _, result = _run(tmp_path, config='{"racerd": false, "report-block-list-path-regex": [".*"]}')
    assert _found(result) == {
        ("THREAD_SAFETY_VIOLATION", 14, "warning", "T04-01"),
        ("NULLPTR_DEREFERENCE", 19, "warning", "T19-01"),
        ("PULSE_RESOURCE_LEAK", 23, "note", "T08-12"),
    }
    assert _found(result, "User.java") == {("THREAD_SAFETY_VIOLATION", 11, "warning", "T04-01")}
    assert "does not use 2 option(s)" in result.message
    assert "1 finding(s) that an @infer-ignore comment hides" in result.message


def test_the_taint_options_of_the_target_add_a_taint_check(tmp_path: Path) -> None:
    config = (
        '{"pulse-taint-sources": [{"class_names": ["demo.Planted"], "method_names": ["request"]}],'
        ' "pulse-taint-sinks": [{"class_names": ["demo.Planted"], "method_names": ["execute"]}],'
        ' "pulse-taint-sanitizers": [{"class_names": ["demo.Planted"], "method_names": ["flow"]}]}'
    )
    _, _, result = _run(tmp_path, config=config)
    assert ("TAINT_ERROR", 41, "warning", "T01-41") in _found(result)
    assert "pulse-taint-sources, pulse-taint-sinks" in result.message
    assert "pulse-taint-sanitizers" in result.message


def test_a_strict_mode_reports_the_issue_that_a_comment_hides(tmp_path: Path) -> None:
    _, _, result = _run(tmp_path, mode="never")
    found = _found(result)
    assert ("NULLPTR_DEREFERENCE", 30, "warning", "T19-01") in found
    # Infer drops an issue under @SuppressLint or a named annotation before its report, in every mode.
    assert not {line for rule, line, _, _ in found if rule == "NULLPTR_DEREFERENCE"} & {47, 53}


def test_each_infer_finding_shares_its_line_and_issue_with_spotbugs(tmp_path: Path) -> None:
    target, build, result = _run(tmp_path)

    def place(item: dict) -> tuple[str, int, str]:
        location = item["locations"][0]["physicalLocation"]
        uri = location["artifactLocation"]["uri"]
        return uri, location["region"]["startLine"], categories.same_issue_key(item["ruleId"])

    found = {place(item): item["ruleId"] for item in _spotbugs(tmp_path, target, build).sarif["runs"][0]["results"]}
    partners = set()
    for item in result.sarif["runs"][0]["results"]:
        if item["ruleId"] == "infer.TAINT_ERROR":
            continue
        assert place(item) in found, item["ruleId"]
        partners.add(found[place(item)].split(".")[-1])
    assert {"IS2_INCONSISTENT_SYNC", "UG_SYNC_SET_UNSYNC_GET", "NP_NULL_ON_SOME_PATH"} <= partners, partners
