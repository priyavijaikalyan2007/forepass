# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d65ea500-70fc-4a3f-a48a-fefc09af1713
# Created: 2026

# COMPONENT: ForePassJazzerTests
# PURPOSE: Tests the Jazzer runner: fuzz test discovery from class files, the replay logs, the findings, the three
#   steps of each fuzz test, the fuzz settings, and the fuzz track's folders.
# RELATES: [[ForePassJazzerRunner]] [[ForePassFuzzTrack]] [[ForePassJavaClasses]]

import dataclasses
import datetime as dt
import json
import re
import struct
import zipfile
from pathlib import Path

import pytest

from forepass.core import output_layout, process, sarif, test_vm, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import java_build, java_classes, jazzer, pit
from forepass.tracks import fuzz

_FUZZ_TEST = "Lcom/code_intelligence/jazzer/junit/FuzzTest;"


def _class_file(name: str, methods: tuple[tuple[str, str, int, tuple[str, ...]], ...] = (),
                access: int = 0x0021, annotations: tuple[str, ...] = (), source: str | None = None,
                interfaces: tuple[str, ...] = ()) -> bytes:
    """Builds a class file with methods, and annotations whose element values exercise each skip rule."""
    pool = bytearray()
    count = 1
    utf8: dict[str, int] = {}

    def text(value: str) -> int:
        nonlocal count
        if value not in utf8:
            encoded = value.encode()
            pool.extend(struct.pack(">BH", 1, len(encoded)) + encoded)
            utf8[value] = count
            count += 1
        return utf8[value]

    def klass(value: str) -> int:
        nonlocal count
        index = text(value)
        pool.extend(struct.pack(">BH", 7, index))
        count += 1
        return count - 1

    def annotation_table(types: tuple[str, ...]) -> bytes:
        if not types:
            return struct.pack(">H", 0)
        body = bytearray(struct.pack(">H", len(types)))
        for item in types:
            # Each annotation carries a string, an enum array, and a nested annotation, as @FuzzTest(maxDuration)
            # and its kin do.
            body += struct.pack(">HH", text(item), 3)
            body += struct.pack(">HBH", text("maxDuration"), ord("s"), text("1m"))
            body += struct.pack(">HBH", text("modes"), ord("["), 2)
            body += struct.pack(">BHH", ord("e"), text("LMode;"), text("A"))
            body += struct.pack(">BHH", ord("e"), text("LMode;"), text("B"))
            body += struct.pack(">HB", text("inner"), ord("@")) + struct.pack(">HH", text("LInner;"), 1)
            body += struct.pack(">HBH", text("value"), ord("I"), 1)
        name_index = text("RuntimeVisibleAnnotations")
        return struct.pack(">HHI", 1, name_index, len(body)) + bytes(body)

    this_index = klass(name)
    super_index = klass("java/lang/Object")
    interface_indexes = [klass(item) for item in interfaces]
    method_bytes = bytearray(struct.pack(">H", len(methods)))
    for method_name, descriptor, method_access, types in methods:
        method_bytes += struct.pack(">HHH", method_access, text(method_name), text(descriptor))
        method_bytes += annotation_table(types)
    class_attributes = annotation_table(annotations)
    if source is not None:
        # A SourceFile attribute after the annotations, as javac and groovyc write it.
        kept = struct.unpack_from(">H", class_attributes, 0)[0]
        class_attributes = (struct.pack(">H", kept + 1) + class_attributes[2:]
                            + struct.pack(">HIH", text("SourceFile"), 2, text(source)))
    header = struct.pack(">IHHH", 0xCAFEBABE, 0, 65, count)
    return (header + bytes(pool) + struct.pack(">HHHH", access, this_index, super_index, len(interface_indexes))
            + b"".join(struct.pack(">H", index) for index in interface_indexes)
            + struct.pack(">H", 0) + bytes(method_bytes) + class_attributes)


def _write(folder: Path, name: str, data: bytes) -> None:
    path = folder / f"{name}.class"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def test_the_member_reader_reads_methods_and_annotations_past_element_values() -> None:
    data = _class_file("demo/T", (("<init>", "()V", 0x0001, ()), ("parse", "([B)V", 0x0000, (_FUZZ_TEST, "LOther;"))),
                       annotations=("LTag;",))
    members = java_classes.read_members(data)
    assert members.header.name == "demo/T" and members.annotations == ("LTag;",)
    assert [(m.name, m.descriptor, m.annotations) for m in members.methods] == [
        ("<init>", "()V", ()), ("parse", "([B)V", (_FUZZ_TEST, "LOther;")),
    ]
    assert java_classes.read_header(data).name == "demo/T"
    with pytest.raises(java_classes.ClassFileError):
        java_classes.read_members(data[:-3])


def test_discovery_finds_each_kind_of_fuzz_test_and_nothing_else(tmp_path: Path) -> None:
    tests, main = tmp_path / "test-classes", tmp_path / "classes"
    _write(tests, "demo/ParserFuzzTest", _class_file("demo/ParserFuzzTest", (
        ("parse", "([B)V", 0x0000, (_FUZZ_TEST,)),
        ("text", "(Ljava/lang/String;)V", 0x0000, ("LDeepFuzz;",)),
        ("helper", "()V", 0x0000, ()),
    )))
    # An annotation type that carries @FuzzTest marks its methods too.
    _write(tests, "DeepFuzz", _class_file("DeepFuzz", access=0x2601, annotations=(_FUZZ_TEST,)))
    _write(main, "demo/RawFuzzer", _class_file("demo/RawFuzzer", (("fuzzerTestOneInput", "([B)V", 0x0009, ()),)))
    _write(main, "demo/NotStatic", _class_file("demo/NotStatic", (("fuzzerTestOneInput", "([B)V", 0x0001, ()),)))
    _write(tests, "demo/Base", _class_file("demo/Base", (("parse", "([B)V", 0x0000, (_FUZZ_TEST,)),), access=0x0421))
    (tests / "demo/Broken.class").write_bytes(b"not a class")
    found = jazzer.discover([tests, main, tmp_path / "missing"], "core")
    assert [(test.module, test.name) for test in found] == [
        ("core", "demo.ParserFuzzTest::parse"),
        ("core", "demo.ParserFuzzTest::text"),
        ("core", "demo.RawFuzzer::fuzzerTestOneInput"),
    ]
    assert found[2].folder == "demo.RawFuzzer/fuzzerTestOneInput"
    assert jazzer.in_slice(found[0], ("demo.*",)) and not jazzer.in_slice(found[0], ("org.*",))
    assert jazzer.in_slice(found[0], ())


def test_the_targets_own_jazzer_jars_leave_the_classpath_with_their_version(tmp_path: Path) -> None:
    jars = [tmp_path / name for name in ("jazzer-junit-0.29.1.jar", "jazzer-0.29.1.jar", "jazzer-api-0.29.1.jar",
                                         "junit-jupiter-api-5.11.4.jar", "jazzer-extra-1.jar")]
    kept, version = jazzer.target_jazzer(jars)
    assert [path.name for path in kept] == ["junit-jupiter-api-5.11.4.jar", "jazzer-extra-1.jar"]
    assert version == "0.29.1"


def test_the_junit_properties_give_each_jazzer_parameter(tmp_path: Path) -> None:
    (tmp_path / "junit-platform.properties").write_text(
        "# comment\njazzer.disabled_hooks = a.B:c.D\njazzer.ignore:abc\njunit.other=1\n\njazzer.instrument x.*\n",
        encoding="utf-8",
    )
    assert jazzer.junit_properties([tmp_path]) == {"disabled_hooks": "a.B:c.D", "ignore": "abc", "instrument": "x.*"}
    assert jazzer.junit_properties([]) == {}
    assert jazzer.junit_properties([tmp_path / "missing"]) == {}


def test_the_junit_properties_come_from_the_first_folder_or_jar_of_the_classpath(tmp_path: Path) -> None:
    # Gradle keeps the file in build/resources/test, apart from the test classes, so it comes later (#468).
    classes, resources, later = tmp_path / "classes", tmp_path / "resources", tmp_path / "later"
    for folder in (classes, resources, later):
        folder.mkdir()
    (resources / "junit-platform.properties").write_text("jazzer.disabled_hooks=a.B\n", encoding="utf-8")
    (later / "junit-platform.properties").write_text("jazzer.disabled_hooks=c.D\n", encoding="utf-8")
    assert jazzer.junit_properties([classes, resources, later]) == {"disabled_hooks": "a.B"}
    jar = tmp_path / "lib.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("junit-platform.properties", "jazzer.instrument=x.*\n")
    assert jazzer.junit_properties([classes, jar, resources]) == {"instrument": "x.*"}


_CRASH_LOG = """INFO: Seed: 1
jazzer: Running 1 inputs 1 time(s) each.

== Java Exception: java.lang.IllegalStateException: planted crash
\tat demo.Parser.parse(Parser.java:6)
\tat demo.ParserFuzzTest.parse(ParserFuzzTest.java:8)
DEDUP_TOKEN: d86aef84aac98617
== libFuzzer crashing input ==
"""
_SECURITY_LOG = """== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical: OS Command Injection
Executing OS commands with attacker-controlled data can lead to remote code execution.
\tat com.code_intelligence.jazzer.sanitizers.OsCommandInjection.processImplStartHook(OsCommandInjection.kt:60)
\tat java.lang.ProcessBuilder.start(ProcessBuilder.java:1126)
\tat demo.Parser.run(Parser.java:18)
DEDUP_TOKEN: 7d030d7233a4e8d4
"""
_TIMEOUT_LOG = """ALARM: working on the last Unit for 4 seconds
==697== ERROR: libFuzzer: timeout after 4 seconds

Stack traces of all JVM threads:
Thread[#26,Notification Thread,9,system]

Thread[#1,main,5,main]
\tat com.code_intelligence.jazzer.runtime.TraceDataFlowNativeCallbacks.traceConstCmpInt(Native Method)
\tat app//demo.Parser.spin(Parser.java:12)
\tat java.base@21.0.13.1/java.lang.reflect.Method.invoke(Method.java:580)

Thread[#30,Other,5,main]
\tat app//demo.Other.run(Other.java:3)
"""
_PASS_LOG = "jazzer: Running 1 inputs 1 time(s) each.\nExecuted /inputs/crash-x in 6 ms\n"


def test_a_replay_log_gives_the_failure_or_none() -> None:
    crash = jazzer.read_failure("crash-" + "a" * 40, _CRASH_LOG)
    assert crash is not None and crash.kind == "crash" and crash.exception == "java.lang.IllegalStateException"
    assert crash.text == "planted crash" and crash.token == "d86aef84aac98617"
    assert crash.frames[0] == ("demo.Parser", "parse", "Parser.java", 6) and len(crash.frames) == 2
    timeout = jazzer.read_failure("timeout-" + "b" * 40, _TIMEOUT_LOG)
    assert timeout is not None and timeout.kind == "timeout" and timeout.token == ""
    # Only the main thread's frames count, and the class loader prefix goes.
    assert [frame[0] for frame in timeout.frames] == [
        "com.code_intelligence.jazzer.runtime.TraceDataFlowNativeCallbacks", "demo.Parser", "java.lang.reflect.Method",
    ]
    assert jazzer.read_failure("crash-" + "c" * 40, _PASS_LOG) is None
    oom = jazzer.read_failure("crash-" + "d" * 40, "== Java Exception: java.lang.OutOfMemoryError: Java heap space\n")
    assert oom is not None and oom.kind == "oom"
    # Jazzer wraps the JVM's own errors as a low-severity issue, as a real out-of-memory run showed.
    issue = "== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow: "
    wrapped = jazzer.read_failure("crash-" + "d" * 40, issue + "Out of memory (use '-Xmx1728m' to reproduce)\n")
    assert wrapped is not None and (wrapped.kind, wrapped.exception) == ("oom", "java.lang.OutOfMemoryError")
    deep = jazzer.read_failure("crash-" + "d" * 40, issue + "Stack overflow (use '-Xss1m' to reproduce)\n")
    assert deep is not None and (deep.kind, deep.exception) == ("crash", "java.lang.StackOverflowError")
    regex = jazzer.read_failure("crash-" + "d" * 40, issue + "Stack overflow during pattern compilation\n")
    assert regex is not None and regex.exception.endswith("FuzzerSecurityIssueLow")


def _source(root: Path, relative: str) -> None:
    (root / relative).parent.mkdir(parents=True, exist_ok=True)
    (root / relative).write_text("class X {}\n", encoding="utf-8")


def test_findings_sit_on_the_first_target_frame_with_their_rule_row_and_level(tmp_path: Path) -> None:
    _source(tmp_path, "src/main/java/demo/Parser.java")
    _source(tmp_path, "src/test/java/demo/ParserFuzzTest.java")
    test = jazzer.FuzzTest(module="", class_name="demo.ParserFuzzTest", method="parse")
    crash = jazzer.read_failure("crash-" + "a" * 40, _CRASH_LOG)
    security = jazzer.read_failure("crash-" + "e" * 40, _SECURITY_LOG)
    timeout = jazzer.read_failure("timeout-" + "b" * 40, _TIMEOUT_LOG)
    moved = jazzer.Failure(input_name="timeout-" + "f" * 40, kind="timeout",
                           frames=(("demo.Parser", "spin", "Parser.java", 13),))
    lost = jazzer.Failure(input_name="crash-" + "9" * 40, kind="crash", exception="java.lang.Error",
                          frames=(("lib.Thing", "go", "Thing.java", 3),))
    run = jazzer.TestRun(test=test, failures=[crash, crash, security, timeout, moved, lost])
    saved = {(test.name, crash.input_name): "fuzz/state/inputs/demo.ParserFuzzTest/parse/" + crash.input_name}
    found, unplaced = jazzer.findings([run], ["src/main/java", "src/test/java"], tmp_path, saved)
    assert unplaced == 1
    summary = [(item.rule_id, item.level, item.start_line, item.properties.get("forepass/row")) for item in found]
    # The same token gives one finding, and a timeout at another line of the same method is the same timeout.
    assert summary == [
        (jazzer.RULE_CRASH, "warning", 6, "T11-01"),
        (jazzer.RULE_SECURITY, "error", 18, "T01-03"),
        (jazzer.RULE_TIMEOUT, "warning", 12, "T11-01"),
    ]
    assert found[0].uri == "src/main/java/demo/Parser.java"
    assert "throws java.lang.IllegalStateException: planted crash" in found[0].message
    assert "saved at fuzz/state/inputs/demo.ParserFuzzTest/parse/crash-" in found[0].message
    # The fault can sit in a caller, so the message names the stack in the target's code.
    assert "runs through Parser.parse line 6, then ParserFuzzTest.parse line 8." in found[0].message
    assert "runs through" not in found[1].message
    assert "OS Command Injection, of severity critical" in found[1].message
    assert found[2].fingerprint_key.endswith(":demo.Parser#spin")
    assert jazzer.detector_row("Server Side Request Forgery (SSRF)") == "T01-05"
    assert jazzer.detector_row("XPath Injection") is None


def test_the_categories_split_detector_findings_from_crashes() -> None:
    assert categories.CategoryMap().category_of("jazzer", jazzer.RULE_SECURITY) == "1"
    assert categories.CategoryMap().category_of("jazzer", jazzer.RULE_CRASH) == "11"
    assert categories.CategoryMap().category_of("jazzer", jazzer.RULE_TIMEOUT) == "11"


def test_the_fuzz_settings_have_defaults_and_reject_values_of_the_wrong_kind() -> None:
    config = Configuration(raw={})
    assert (config.fuzz_minutes(), config.fuzz_input_seconds(), config.fuzz_memory_mb()) == (5.0, 25, 2560)
    assert config.fuzz_modules() == () and config.fuzz_classes() == ()
    chosen = Configuration(raw={"fuzz_minutes": 0.5, "fuzz_modules": ["core"], "fuzz_classes": ["org.a.*"]})
    assert (chosen.fuzz_minutes(), chosen.fuzz_modules(), chosen.fuzz_classes()) == (0.5, ("core",), ("org.a.*",))
    for raw, words in (
        ({"fuzz_minutes": 0}, "above 0"),
        ({"fuzz_input_seconds": 0}, "from 1 to 3600"),
        ({"fuzz_input_seconds": True}, "from 1 to 3600"),
        ({"fuzz_memory_mb": 512}, "from 1024 to 65536"),
        ({"fuzz_classes": ["org/a"]}, "class name globs"),
        ({"fuzz_modules": ["../x"]}, "fuzz_modules"),
    ):
        config = Configuration(raw=raw)
        with pytest.raises(ForePassError, match=re.escape(words)):
            (config.fuzz_minutes(), config.fuzz_input_seconds(), config.fuzz_memory_mb(), config.fuzz_classes(),
             config.fuzz_modules())
    sliced = fuzz.resolve_slice(Configuration(raw={"fuzz_classes": ["org.a.*"]}), ["core"], [])
    assert sliced == pit.Slice(modules=("core",), classes=("org.a.*",))


class _Stage:
    def __init__(self, build: java_build.JavaBuild) -> None:
        self.build = build

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


class _Runner:
    """Records each command, and writes what each container step would: replay logs, a fuzz log, new inputs."""

    def __init__(self, replays: dict[str, str] | None = None, new: dict[str, bytes] | None = None,
                 fuzz_log: str = "Done 100 runs in 1 second(s)\n", fuzz_exit: str = "0", stderr: str = "",
                 exit_code: int = 0) -> None:
        self.replays = replays or {}
        self.new = new or {}
        self.fuzz_log, self.fuzz_exit, self.stderr, self.exit_code = fuzz_log, fuzz_exit, stderr, exit_code
        self.calls: list[list[str]] = []

    def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(argv))
        out = Path(next(item for item in argv if item.endswith(":/out:rw")).rsplit(":", 2)[0])
        script = argv[-1]
        if "fuzz.log" in script:
            (out / "fuzz.log").write_text(self.fuzz_log, encoding="utf-8")
            (out / "fuzz.exit").write_text(self.fuzz_exit, encoding="utf-8")
            for name, data in self.new.items():
                (out / "new" / name).write_bytes(data)
        else:
            for name in re.findall(r"/inputs/([\w\-]+)", script):
                (out / f"{name}.log").write_text(self.replays.get(name, _PASS_LOG), encoding="utf-8")
        return process.CommandResult(exit_code=self.exit_code, stdout="", stderr=self.stderr)


def _build(tmp_path: Path, path: str = "forepass", properties: str = "") -> java_build.JavaBuild:
    work = tmp_path / "work"
    tests, main = work / "src/target/test-classes", work / "src/target/classes"
    _write(tests, "demo/ParserFuzzTest", _class_file("demo/ParserFuzzTest", (("parse", "([B)V", 0, (_FUZZ_TEST,)),)))
    _write(main, "demo/Parser", _class_file("demo/Parser"))
    if properties:
        (tests / "junit-platform.properties").write_text(properties, encoding="utf-8")
    _source(tmp_path / "t", "src/main/java/demo/Parser.java")
    module = java_build.JavaModule(
        folder="",
        classes=main,
        classpath=(work / "m2/jazzer-junit-0.29.1.jar", work / "m2/junit-jupiter-api-5.11.4.jar"),
        sources=("src/main/java",),
        test_classes=tests,
        test_sources=("src/test/java",),
    )
    return java_build.JavaBuild(path=path, status=base.RunnerStatus.RAN, message="built", modules=(module,),
                                workdir=work)


def _run(tmp_path: Path, runner: _Runner, build: java_build.JavaBuild,
         run_slice: pit.Slice = pit.Slice()) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out" / "fuzz" / "all", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path / "t", layout=layout, scope=scan_scope.ScanScope(),
                                 inline_suppressions="always")
    lock = tool_lock.ToolLock(tools={"jazzer": tool_lock.LockedTool(
        tool_id="jazzer", version="0.30.0", digest="self-built", license_class="A",
        source="forepass/jazzer:0.30.0-jdk25")})
    config = Configuration(raw={"fuzz_minutes": 1, "fuzz_input_seconds": 5})
    return jazzer.JazzerRunner(lock, config, runner, _Stage(build), tmp_path / "out" / "fuzz" / "state",
                               run_slice).run(context)


_STATE = Path("out/fuzz/state")


def test_a_new_failing_input_that_fails_again_is_a_finding_and_is_stored(tmp_path: Path) -> None:
    name, flaky = "crash-" + "a" * 40, "crash-" + "c" * 40
    runner = _Runner(replays={name: _CRASH_LOG}, new={name: b"FUZZ", flaky: b"x"})
    result = _run(tmp_path, runner, _build(tmp_path, properties="jazzer.disabled_hooks=a.B\njazzer.instrument=x\n"))
    assert result.status is base.RunnerStatus.RAN, result.message
    fuzz_argv, replay_argv = runner.calls
    for argv in runner.calls:
        assert argv[argv.index("--network") + 1] == "none"
        assert argv[argv.index("--tmpfs") + 1] == "/tmp:exec"
        assert f"{tmp_path / 'work'}:/work:ro" in argv
    script = fuzz_argv[-1]
    for option in ("--target_class=demo.ParserFuzzTest", "--target_method=parse", "-timeout=5",
                   "-rss_limit_mb=2560", "--keep_going=100", "--max_duration=60s", "-max_total_time=60",
                   "-artifact_prefix=/out/new/", "--disabled_hooks="):
        assert option in script
    assert "--instrument" not in script and "--ignore" not in script
    # The fuzz test runs in the module's folder, as Surefire runs tests, with the corpus mounted where JUnit's
    # Jazzer keeps it.
    assert any(item.endswith(":/work/src/.cifuzz-corpus:rw") for item in fuzz_argv)
    assert fuzz_argv[fuzz_argv.index("--workdir") + 1] == "/work/src"
    assert any(item.endswith(":/inputs:ro") for item in replay_argv)
    stored = tmp_path / _STATE / "inputs/demo.ParserFuzzTest/parse"
    assert sorted(path.name for path in stored.iterdir()) == [name]
    results = result.sarif["runs"][0]["results"]
    assert [item["ruleId"] for item in results] == [jazzer.RULE_CRASH]
    assert results[0]["properties"]["forepass/unit"] == "demo.ParserFuzzTest::parse"
    assert result.unchecked_units == frozenset()
    assert "1 failing input(s) did not fail again on replay" in result.message
    assert "The root module names Jazzer 0.29.1" in result.message
    assert "parameter(s) disabled_hooks of the junit-platform.properties of the root module" in result.message
    assert not (tmp_path / "out/fuzz/all/run-1/scratch/jazzer").exists()


def test_stored_inputs_replay_first_and_a_fixed_one_moves_into_the_corpus(tmp_path: Path) -> None:
    failing, fixed = "crash-" + "a" * 40, "crash-" + "b" * 40
    stored = tmp_path / _STATE / "inputs/demo.ParserFuzzTest/parse"
    stored.mkdir(parents=True)
    for name in (failing, fixed, "notes.txt"):
        (stored / name).write_bytes(b"x")
    runner = _Runner(replays={failing: _CRASH_LOG}, new={failing: b"x"})
    result = _run(tmp_path, runner, _build(tmp_path))
    replay_argv, fuzz_argv = runner.calls[:2]
    assert f"/inputs/{failing}" in replay_argv[-1] and "notes.txt" not in replay_argv[-1]
    # The known failure's token goes to Jazzer, so the fuzzing time looks for new ones.
    assert "--ignore=d86aef84aac98617" in fuzz_argv[-1]
    assert (tmp_path / _STATE / "corpus/.cifuzz-corpus/demo.ParserFuzzTest/parse" / fixed).is_file()
    assert not (stored / fixed).exists()
    # The new input has the same bytes as the stored one, so it is not replayed or reported twice.
    assert len(runner.calls) == 2
    assert len(result.sarif["runs"][0]["results"]) == 1
    assert "1 stored failing input(s) pass now, so they moved into the corpus" in result.message


def test_a_fuzz_test_that_does_not_start_is_a_problem_with_its_cause(tmp_path: Path) -> None:
    log = ("Exception in thread \"main\" org.junit.platform.commons.JUnitException: discovery failed\n"
           "\tat org.junit.X.y(X.java:1)\nCaused by: java.lang.NoSuchMethodError: 'boolean a.B.c()'\n")
    result = _run(tmp_path, _Runner(fuzz_log=log, fuzz_exit="1"), _build(tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "Jazzer did not run demo.ParserFuzzTest::parse" in result.message
    assert "it stopped with org.junit.platform.commons.JUnitException, caused by java.lang.NoSuchMethodError" in (
        result.message
    )
    # The exceptions' text can quote the target, so it stays out (#513).
    assert "discovery failed" not in result.message and "a.B.c" not in result.message


def test_a_missing_image_skips_with_the_build_hint(tmp_path: Path) -> None:
    result = _run(tmp_path, _Runner(stderr="Unable to find image 'forepass/jazzer:0.30.0-jdk25'", exit_code=125,
                                    fuzz_log="", fuzz_exit=""), _build(tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED and "containers/jazzer/build.sh" in result.message


@pytest.mark.parametrize("build_path, run_slice, expected", [
    ("none", pit.Slice(), "no Java build ran"),
    ("forepass", pit.Slice(classes=("org.*",)), "no compiled module has a fuzz test"),
    ("forepass", pit.Slice(modules=("web",)), "names no module of the build: web"),
])
def test_the_runner_skips_when_it_has_nothing_to_fuzz(tmp_path: Path, build_path: str, run_slice: pit.Slice,
                                                       expected: str) -> None:
    result = _run(tmp_path, _Runner(), _build(tmp_path, build_path), run_slice)
    assert result.status is base.RunnerStatus.SKIPPED
    assert expected in result.message


def test_a_properties_file_in_a_classpath_folder_still_turns_the_detectors_back_on(tmp_path: Path) -> None:
    # Gradle keeps the file in build/resources/test, which is on the classpath, not in the test classes (#468).
    build = _build(tmp_path)
    resources = tmp_path / "work" / "src" / "build" / "resources" / "test"
    resources.mkdir(parents=True)
    (resources / "junit-platform.properties").write_text("jazzer.disabled_hooks=a.B\n", encoding="utf-8")
    module = dataclasses.replace(build.modules[0], classpath=(resources, *build.modules[0].classpath))
    name = "crash-" + "a" * 40
    runner = _Runner(replays={name: _CRASH_LOG}, new={name: b"FUZZ"})
    result = _run(tmp_path, runner, dataclasses.replace(build, modules=(module,)))
    assert result.status is base.RunnerStatus.RAN, result.message
    assert "--disabled_hooks=" in runner.calls[0][-1]
    assert "parameter(s) disabled_hooks of the junit-platform.properties of the root module" in result.message


def test_a_target_with_its_own_build_command_gets_a_jazzer_run(tmp_path: Path) -> None:
    # The target's own command wrote the tests and the test-scope classpath (#468).
    name = "crash-" + "a" * 40
    runner = _Runner(replays={name: _CRASH_LOG}, new={name: b"FUZZ"})
    result = _run(tmp_path, runner, _build(tmp_path, "command"))
    assert result.status is base.RunnerStatus.RAN, result.message
    assert len(result.sarif["runs"][0]["results"]) == 1


def test_a_state_folder_that_links_out_of_the_output_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    state = tmp_path / _STATE / "inputs"
    state.parent.mkdir(parents=True)
    state.symlink_to(outside, target_is_directory=True)
    result = _run(tmp_path, _Runner(), _build(tmp_path))
    assert "resolves outside the fuzz state folder" in result.message
    assert not list(outside.iterdir())


def test_a_fuzz_run_writes_under_its_slice_and_records_its_track(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "README.md").write_text("no java\n", encoding="utf-8")
    clock = lambda: dt.datetime(2026, 12, 22, 12, 0, tzinfo=dt.timezone.utc)  # noqa: E731

    class _NoCommands:
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            return process.CommandResult(exit_code=1, stdout="", stderr="")

    outcome = fuzz.run_fuzz_track(target=str(target), output_root=str(tmp_path / "out"), modules=["core"],
                                  command_runner=_NoCommands(), lock=tool_lock.ToolLock(tools={}),
                                  config=Configuration(raw={}), clock=clock)
    run_dir = outcome.layout.run_dir
    assert run_dir.parent.parent == tmp_path / "out" / "fuzz"
    assert run_dir.parent.name == pit.Slice(modules=("core",)).key
    record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert record["track"] == "fuzz" and record["slice"] == {"modules": ["core"], "classes": []}


_START_ERROR = "Exception in thread \"main\" java.lang.IllegalArgumentException: no fuzz test\n"


def test_a_replay_that_did_not_run_keeps_the_stored_input_and_stops_the_fuzz_test(tmp_path: Path) -> None:
    name = "crash-" + "a" * 40
    stored = tmp_path / _STATE / "inputs/demo.ParserFuzzTest/parse"
    stored.mkdir(parents=True)
    (stored / name).write_bytes(b"x")
    runner = _Runner(replays={name: _START_ERROR})
    result = _run(tmp_path, runner, _build(tmp_path))
    assert (stored / name).is_file()
    assert len(runner.calls) == 1 and "fixed" not in result.message and "pass now" not in result.message
    assert "could not replay 1 stored failing input(s)" in result.message
    # The class of Jazzer's exception is named, and not its text (#513).
    assert "it stopped with java.lang.IllegalArgumentException" in result.message
    assert "no fuzz test" not in result.message
    # The fuzz test did not look for its earlier failures, so the comparison does not count them as fixed.
    assert result.unchecked_units == frozenset({"demo.ParserFuzzTest::parse"})


def test_a_new_input_whose_replay_did_not_run_is_stored_for_the_next_run(tmp_path: Path) -> None:
    name = "crash-" + "a" * 40
    runner = _Runner(replays={name: _START_ERROR}, new={name: b"x"})
    result = _run(tmp_path, runner, _build(tmp_path))
    assert (tmp_path / _STATE / "inputs/demo.ParserFuzzTest/parse" / name).is_file()
    assert result.sarif["runs"][0]["results"] == []
    assert "1 new failing input(s) could not be replayed" in result.message


def test_the_targets_ignored_tokens_are_replaced_in_each_step(tmp_path: Path) -> None:
    name = "crash-" + "a" * 40
    stored = tmp_path / _STATE / "inputs/demo.ParserFuzzTest/parse"
    stored.mkdir(parents=True)
    (stored / name).write_bytes(b"x")
    runner = _Runner(replays={name: _CRASH_LOG})
    _run(tmp_path, runner, _build(tmp_path, properties="jazzer.ignore=d86aef84aac98617\n"))
    replay_script, fuzz_script = runner.calls[0][-1], runner.calls[1][-1]
    assert "--ignore= " in replay_script
    assert fuzz_script.count("--ignore=") == 1 and "--ignore=d86aef84aac98617" in fuzz_script
    fresh = _Runner()
    _run(tmp_path / "second", fresh, _build(tmp_path / "second", properties="jazzer.ignore=abc\n"))
    assert fresh.calls[0][-1].count("--ignore=") == 1 and "--ignore= " in fresh.calls[0][-1]


def test_a_committed_corpus_seeds_the_corpus_and_stays_in_place(tmp_path: Path) -> None:
    build = _build(tmp_path)
    committed = tmp_path / "work/src/.cifuzz-corpus/demo.ParserFuzzTest/parse"
    committed.mkdir(parents=True)
    (committed / "seed-1").write_bytes(b"FUZ")
    (committed / "link").symlink_to(tmp_path / "t" / "src/main/java/demo/Parser.java")
    _run(tmp_path, _Runner(), build)
    corpus = tmp_path / _STATE / "corpus/.cifuzz-corpus/demo.ParserFuzzTest/parse"
    assert sorted(path.name for path in corpus.iterdir()) == ["seed-1"]
    # The committed corpus stays in place, and the mount covers it. A later fuzz test mounts on the same folder.
    point = tmp_path / "work/src/.cifuzz-corpus"
    inode = point.stat().st_ino
    assert jazzer._mountpoint(build, build.modules[0]).stat().st_ino == inode
    assert (point / "demo.ParserFuzzTest/parse/seed-1").is_file()


def test_a_linked_corpus_folder_seeds_nothing(tmp_path: Path) -> None:
    outside = tmp_path / "outside" / "parse"
    outside.mkdir(parents=True)
    (outside / "secret").write_bytes(b"x")
    build = _build(tmp_path)
    committed = tmp_path / "work/src/.cifuzz-corpus"
    committed.mkdir(parents=True)
    # A link at the class folder level points the seed read out of the build's copy.
    (committed / "demo.ParserFuzzTest").symlink_to(tmp_path / "outside", target_is_directory=True)
    _run(tmp_path, _Runner(), build)
    corpus = tmp_path / _STATE / "corpus/.cifuzz-corpus/demo.ParserFuzzTest/parse"
    assert list(corpus.iterdir()) == []


def test_a_class_name_that_is_not_a_java_name_names_no_fuzz_test(tmp_path: Path) -> None:
    folder = tmp_path / "classes"
    _write(folder, "demo/Evil", _class_file("demo/../../Evil", (("parse", "([B)V", 0, (_FUZZ_TEST,)),)))
    _write(folder, "demo/Odd", _class_file("demo/Odd", (("lambda/x", "([B)V", 0, (_FUZZ_TEST,)),)))
    assert jazzer.discover([folder], "") == []


def test_a_fuzz_test_that_did_not_start_keeps_its_earlier_failure_across_runs(tmp_path: Path) -> None:
    from forepass.tracks import java_tests

    target = tmp_path / "t"
    (target / "src").mkdir(parents=True)
    (target / "src/P.java").write_text("class P {}\n", encoding="utf-8")
    unit = "demo.ParserFuzzTest::parse"
    crash = sarif.Finding(rule_id=jazzer.RULE_CRASH, message="A crash.", uri="src/P.java", start_line=1,
                          level="warning", fingerprint_key="crash:P#parse",
                          properties={"forepass/row": jazzer.ROW, "forepass/unit": unit})
    # Run 1 finds the crash. Run 2 cannot start the fuzz test. Run 3 starts it again, and the crash is still there.
    scripted = [([crash], frozenset()), ([], frozenset({unit})), ([crash], frozenset())]

    class _Scripted:
        name = "fuzz"
        tool_id = jazzer.TOOL_ID

        def __init__(self, findings: list[sarif.Finding], unchecked: frozenset[str]) -> None:
            self.findings, self.unchecked = findings, unchecked

        def run(self, context: base.RunnerContext) -> base.RunnerResult:
            return base.RunnerResult(tool_id=jazzer.TOOL_ID, status=base.RunnerStatus.RAN,
                                     sarif=sarif.build_log(jazzer.TOOL_ID, self.findings),
                                     unchecked_units=self.unchecked)

    class _NoCommands:
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            return process.CommandResult(exit_code=1, stdout="", stderr="")

    summaries = []
    for minute, (findings, unchecked) in enumerate(scripted):
        outcome = java_tests.run_java_test_track(
            track="fuzz", target=str(target), output_root=str(tmp_path / "out"),
            make_runner=lambda *_args, f=findings, u=unchecked: _Scripted(f, u),
            resolve_slice=lambda _config: pit.Slice(), command_runner=_NoCommands(),
            lock=tool_lock.ToolLock(tools={}), config=Configuration(raw={}),
            clock=lambda m=minute: dt.datetime(2026, 12, 23, 12, m, tzinfo=dt.timezone.utc))
        summaries.append((outcome.layout.run_dir / "summary.md").read_text(encoding="utf-8"))
    assert "- new: 1" in summaries[0]
    assert "- fixed: 0" in summaries[1] and "- not checked: 1" in summaries[1]
    # The crash was carried forward, so run 3 sees it as an existing finding, and not as a new one.
    assert "- existing: 1" in summaries[2] and "- new: 0" in summaries[2]
    assert "not checked" not in summaries[2]


def test_a_target_with_no_fuzz_test_left_fixes_the_earlier_failures(tmp_path: Path) -> None:
    from forepass.tracks import java_tests

    target = tmp_path / "t"
    (target / "src").mkdir(parents=True)
    (target / "src/P.java").write_text("class P {}\n", encoding="utf-8")
    crash = sarif.Finding(rule_id=jazzer.RULE_CRASH, message="A crash.", uri="src/P.java", start_line=1,
                          level="warning", fingerprint_key="crash:P#parse")

    class _Runner:
        name = "fuzz"
        tool_id = jazzer.TOOL_ID

        def __init__(self, found: bool) -> None:
            self.found = found

        def run(self, context: base.RunnerContext) -> base.RunnerResult:
            if self.found:
                return base.RunnerResult(tool_id=jazzer.TOOL_ID, status=base.RunnerStatus.RAN,
                                         sarif=sarif.build_log(jazzer.TOOL_ID, [crash]))
            skipped = base.RunnerResult(tool_id=jazzer.TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None,
                                        message="no compiled module has a fuzz test")
            return base.no_input(skipped)

    class _NoCommands:
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            return process.CommandResult(exit_code=1, stdout="", stderr="")

    summaries = []
    for minute, found in enumerate((True, False)):
        outcome = java_tests.run_java_test_track(
            track="fuzz", target=str(target), output_root=str(tmp_path / "out"),
            make_runner=lambda *_args, f=found: _Runner(f), resolve_slice=lambda _config: pit.Slice(),
            command_runner=_NoCommands(), lock=tool_lock.ToolLock(tools={}), config=Configuration(raw={}),
            clock=lambda m=minute: dt.datetime(2026, 12, 23, 13, m, tzinfo=dt.timezone.utc))
        summaries.append((outcome.layout.run_dir / "summary.md").read_text(encoding="utf-8"))
    assert "- fixed: 1" in summaries[1] and "not checked" not in summaries[1]


@pytest.mark.parametrize(("release", "home"), [(None, "/opt/java/openjdk"), ("21", "/opt/java/openjdk"),
                                               ("25", "/opt/java/jdk25")])
def test_a_fuzz_test_runs_on_the_jdk_of_its_module_s_release(tmp_path: Path, release: str | None, home: str) -> None:
    # Jazzer loads the module's classes, so a module of Java 22 to 25 needs JDK 25 (#476).
    build = _build(tmp_path)
    build = dataclasses.replace(build, modules=tuple(dataclasses.replace(m, release=release) for m in build.modules))
    runner = _Runner()
    _run(tmp_path, runner, build)
    assert runner.calls and all(f"JAVA_HOME={home}" in call for call in runner.calls)
    assert all('"$JAVA_HOME/bin/java" @' in call[-1] for call in runner.calls)


class _VmSession:
    """Stands in for the test VM's session: records each step, and answers as the VM's container would."""

    def __init__(self, **kwargs: object) -> None:
        self.steps: list[tuple[int, list[str], dict[str, bytes], list[str] | None, list[str]]] = []
        self.opened = self.closed = False
        self.cpus = 4
        self.probe = test_vm.Probe(checks=5)
        self.left_out = 0
        self.pull = False

    def open(self, image: str, workdir: Path) -> None:
        # The corpus mountpoint must exist in the copy before the VM gets it.
        assert (workdir / "src" / ".cifuzz-corpus").is_dir()
        self.opened = True

    def close(self) -> None:
        self.closed = True

    def run_step(self, index, argv, files, timeout, *, results=None, folders=()) -> test_vm.StepResult:
        self.steps.append((index, list(argv), dict(files), results, list(folders)))
        script = argv[-1]
        found: dict[str, bytes] = {}
        if "fuzz.log" in script:
            found = {"fuzz.log": b"Done 100 runs in 1 second(s)\n", "fuzz.exit": b"1",
                     "new/crash-" + "a" * 40: b"FUZZ", "corpus/demo.ParserFuzzTest/parse/seed-1": b"s",
                     "corpus/../../escape": b"x"}
        else:
            for name in re.findall(r"/inputs/([\w\-]+)", script):
                found[f"{name}.log"] = _CRASH_LOG.encode("utf-8")
        return test_vm.StepResult(exit_code=0, timed_out=False, stdout="", stderr="", files=found,
                                  images=(("docker.io/library/postgres:16-alpine", "sha256:" + "b" * 64),))


def test_with_test_vm_each_step_runs_in_the_vm_and_the_state_comes_back(tmp_path: Path, monkeypatch) -> None:
    sessions: list[_VmSession] = []
    monkeypatch.setattr(test_vm, "Session", lambda **kwargs: sessions.append(_VmSession(**kwargs)) or sessions[-1])
    layout = output_layout.OutputLayout(output_root=tmp_path / "out" / "fuzz" / "all", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path / "t", layout=layout, scope=scan_scope.ScanScope())
    lock = tool_lock.ToolLock(tools={"jazzer": tool_lock.LockedTool(
        tool_id="jazzer", version="0.30.0", digest="self-built", license_class="A",
        source="forepass/jazzer:0.30.0-jdk25")})
    config = Configuration(raw={"fuzz_minutes": 1, "fuzz_input_seconds": 5, "test_vm": True})
    host = _Runner()
    result = jazzer.JazzerRunner(lock, config, host, _Stage(_build(tmp_path)), tmp_path / _STATE).run(context)
    assert result.status is base.RunnerStatus.RAN, result.message
    (session,) = sessions
    assert session.opened and session.closed and host.calls == []
    fuzz, confirm = session.steps
    assert [fuzz[0], confirm[0]] == [0, 1]
    argv = fuzz[1]
    assert argv[:2] == ["podman", "run"] and "2000:2000" in argv and "--network" in argv
    assert f"{test_vm.SOCKET}:{test_vm.CONTAINER_SOCKET}:rw" in argv
    assert "/pit/corpus:/work/src/.cifuzz-corpus:rw" in argv
    assert fuzz[3] == ["fuzz.log", "fuzz.exit", "new", "corpus"]
    assert "corpus/demo.ParserFuzzTest/parse" in fuzz[4] and "new" in fuzz[4]
    assert "/pit/inputs:/inputs:ro" in confirm[1] and "inputs/crash-" + "a" * 40 in confirm[2]
    # The crash comes back, is confirmed, and is stored. The corpus grows on the host, and nothing escapes it.
    assert len(result.sarif["runs"][0]["results"]) == 1
    state = tmp_path / _STATE
    assert (state / "inputs" / "demo.ParserFuzzTest" / "parse" / ("crash-" + "a" * 40)).is_file()
    assert (state / "corpus" / ".cifuzz-corpus" / "demo.ParserFuzzTest" / "parse" / "seed-1").read_bytes() == b"s"
    assert not (state / "escape").exists() and not (state.parent / "escape").exists()
    assert "Jazzer ran the tests in ForePass's test VM" in result.message
    assert "postgres:16-alpine" in result.message


def test_a_test_vm_that_does_not_exist_skips_jazzer(tmp_path: Path, monkeypatch) -> None:
    class _Missing(_VmSession):
        def open(self, image: str, workdir: Path) -> None:
            raise test_vm.TestVmError("The test VM forepass-tests does not exist. forepass init creates it.")

    made: list[_Missing] = []
    monkeypatch.setattr(test_vm, "Session", lambda **kwargs: made.append(_Missing(**kwargs)) or made[-1])
    layout = output_layout.OutputLayout(output_root=tmp_path / "out" / "fuzz" / "all", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path / "t", layout=layout, scope=scan_scope.ScanScope())
    lock = tool_lock.ToolLock(tools={"jazzer": tool_lock.LockedTool(
        tool_id="jazzer", version="0.30.0", digest="self-built", license_class="A",
        source="forepass/jazzer:0.30.0-jdk25")})
    config = Configuration(raw={"test_vm": True})
    host = _Runner()
    result = jazzer.JazzerRunner(lock, config, host, _Stage(_build(tmp_path)), tmp_path / _STATE).run(context)
    assert result.status is base.RunnerStatus.SKIPPED and "forepass init creates it" in result.message
    assert host.calls == []
    # A failed open may have started the VM, so Jazzer closes the session, as PIT does.
    assert made[0].closed


def test_the_member_reader_reads_the_source_file_of_a_class() -> None:
    assert java_classes.read_members(_class_file("demo/G", source="Greeter.groovy")).source_file == "Greeter.groovy"
    tagged = java_classes.read_members(_class_file("demo/T", annotations=("LTag;",), source="T.java"))
    assert tagged.source_file == "T.java" and tagged.annotations == ("LTag;",)
    assert java_classes.read_members(_class_file("demo/N")).source_file is None


def test_jazzer_finds_a_fuzz_test_in_a_class_folder_of_another_language(tmp_path: Path) -> None:
    # A Kotlin fuzz test compiles into build/classes/kotlin/test, which Gradle's export names (#483).
    kotlin = tmp_path / "kotlin-test"
    _write(kotlin, "demo/KtFuzzTest", _class_file("demo/KtFuzzTest", (("fuzz", "([B)V", 0x0001, (_FUZZ_TEST,)),),
                                                 source="KtFuzzTest.kt"))
    found = jazzer.discover([tmp_path / "java-test", kotlin], "")
    assert [(test.class_name, test.method) for test in found] == [("demo.KtFuzzTest", "fuzz")]
