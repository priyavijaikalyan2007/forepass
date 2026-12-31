# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 774075cd-f94e-4ad8-9727-f1326bd92932
# Created: 2026

# COMPONENT: ForePassPitRunnerTests
# PURPOSE: Tests the PIT runner, the mutate track's slices, and the build's test classpath, with no container.
# RELATES: [[ForePassPitRunner]] [[ForePassMutateTrack]] [[ForePassJavaBuildStage]]

import dataclasses
import datetime as dt
import json
from pathlib import Path

import pytest

from forepass.core import output_layout, process, test_vm, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, suppression_comments
from forepass.runners.code_security import java_build, pit
from forepass.tracks import mutate

# The form of PIT 1.31.0's mutations.xml, from a run on a planted project.
_MUTATION = (
    "<mutation detected='{detected}' status='{status}' numberOfTestsRun='1'><sourceFile>Calc.java</sourceFile>"
    "<mutatedClass>demo.Calc</mutatedClass><mutatedMethod>{method}</mutatedMethod><methodDescription>(I)Z"
    "</methodDescription><lineNumber>{line}</lineNumber><mutator>org.pitest.X</mutator><indexes><index>5</index>"
    "</indexes><blocks><block>0</block></blocks><killingTest/><description>{description}</description></mutation>"
)


def _mutation(status: str, line: int, method: str = "isAdult", description: str = "negated conditional") -> str:
    detected = "true" if status in ("KILLED", "TIMED_OUT") else "false"
    return _MUTATION.format(detected=detected, status=status, method=method, line=line, description=description)


def _report(*mutations: str, partial: bool = False) -> str:
    head = '<?xml version="1.0" encoding="UTF-8"?>\n<mutations partial="true">\n' if partial else "<mutations>"
    return head + "\n".join(mutations) + ("" if partial else "</mutations>")


def test_a_report_that_a_run_left_unfinished_keeps_each_complete_mutant() -> None:
    text = _report(_mutation("SURVIVED", 9), _mutation("KILLED", 5), partial=True) + "\n<mutation detected='fa"
    mutants = pit.read_mutations(text)
    assert [(m.status, m.line, m.method, m.source_file) for m in mutants] == [
        ("SURVIVED", 9, "isAdult", "Calc.java"),
        ("KILLED", 5, "isAdult", "Calc.java"),
    ]
    assert pit.read_mutations('<!DOCTYPE m [<!ENTITY a "b">]><mutations/>') == []


def test_the_verbose_log_names_each_failing_test() -> None:
    log = "\n".join([
        "3:24:40 PM PIT >> INFO : MINION : 3:24:40 PM PIT >> FINE : Gathering coverage for test Description",
        "3:24:40 PM PIT >> INFO : MINION : 3:24:40 PM PIT >> SEVERE : Description [testClass=demo.NeedsEngineTest,"
        " name=[engine:junit-jupiter]/[class:demo.NeedsEngineTest]/[method:failsWithoutAContainerEngine()]]",
        "PIT >> SEVERE : Description [testClass=demo.OldTest, name=works(demo.OldTest)]",
        "PIT >> SEVERE : Description [testClass=demo.OldTest, name=works(demo.OldTest)]",
    ])
    assert pit.failed_tests(log) == ["demo.NeedsEngineTest.failsWithoutAContainerEngine()", "demo.OldTest"]


def test_the_target_classes_are_each_top_package_of_the_class_folder(tmp_path: Path) -> None:
    for name in ("org/a/A.class", "org/a/b/B.class", "org/c/C.class", "org/a/notes.txt"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x", encoding="utf-8")
    assert pit.target_classes(tmp_path) == ["org.a.*", "org.c.*"]
    (tmp_path / "Root.class").write_text("x", encoding="utf-8")
    assert pit.target_classes(tmp_path) == ["*"]


def test_d36_keeps_what_describes_the_tests_and_drops_what_leaves_code_out() -> None:
    options, mutators, dropped = pit.pitest_options((
        ("targetTests", ("demo.*Test",)),
        ("timeoutConstant", ("8000",)),
        ("argLine", ("-Xmx1g", "@{argLine}")),
        ("jvmArgs", ("-Dx=1", "-Dy=2")),
        ("mutators", ("STRONGER",)),
        ("excludedClasses", ("demo.Gen*",)),
        ("avoidCallsTo", ("org.slf4j",)),
        ("threads", ("8",)),
    ))
    assert options == ["--targetTests=demo.*Test", "--timeoutConst=8000", "--argLine=-Xmx1g", "--jvmArgs=-Dx=1,-Dy=2"]
    assert mutators == ["STRONGER"]
    assert dropped == ["excludedClasses", "avoidCallsTo"]


def _module(tmp_path: Path) -> java_build.JavaModule:
    source = tmp_path / "t" / "src" / "main" / "java" / "demo" / "Calc.java"
    source.parent.mkdir(parents=True)
    source.write_text("class Calc {}\n", encoding="utf-8")
    return java_build.JavaModule(folder="", classes=tmp_path / "c", sources=("src/main/java",))


def test_findings_give_one_warning_per_line_and_honor_the_no_coverage_setting(tmp_path: Path) -> None:
    module = _module(tmp_path)
    run = pit.ModuleRun(folder="", mutants=pit.read_mutations(_report(
        _mutation("SURVIVED", 9),
        _mutation("SURVIVED", 9, description="replaced boolean return with true for demo/Calc::isAdult"),
        _mutation("NO_COVERAGE", 9, description="changed conditional boundary"),
        _mutation("KILLED", 5),
        _mutation("NO_COVERAGE", 14, method="clamp", description="replaced int return with 0 for demo/Calc::clamp"),
        _mutation("TIMED_OUT", 20),
    )))
    run.mutants.append(pit.Mutant("SURVIVED", "Gone.java", "demo.Gone", "m", "negated conditional", 3))
    found, unplaced = pit.findings([run], {"": module}, tmp_path / "t", no_coverage=True)
    assert [(item.rule_id, item.uri, item.start_line, item.message) for item in found] == [
        ("pit.survived", "src/main/java/demo/Calc.java", 9,
         "The tests run this line, but none fails when PIT makes 2 change(s). The changes are negated conditional"
         " in isAdult and replaced boolean return with true in isAdult."),
        ("pit.no-coverage", "src/main/java/demo/Calc.java", 14,
         "No test runs this line, so no test fails when PIT makes 1 change(s). The change is replaced int return with 0"
         " in clamp."),
    ]
    assert unplaced == 1
    assert {item.level for item in found} == {"warning"}
    found, _ = pit.findings([run], {"": module}, tmp_path / "t", no_coverage=False)
    assert [item.rule_id for item in found] == ["pit.survived"]
    assert categories.CategoryMap().category_of("pit", "pit.survived") == "10"


def test_a_slice_has_a_stable_folder_and_the_options_replace_the_settings() -> None:
    assert pit.Slice().key == "all"
    first = pit.Slice(modules=("core",), classes=("org.a.*",))
    assert first.key.startswith("slice-") and first.key == pit.Slice(("core",), ("org.a.*",)).key
    assert first.key != pit.Slice(modules=("core",)).key
    config = Configuration(raw={"mutate_modules": ["web"], "mutate_classes": ["org.b.*"]})
    assert mutate.resolve_slice(config, (), ()) == pit.Slice(("web",), ("org.b.*",))
    assert mutate.resolve_slice(config, ["core/", "."], []) == pit.Slice((".", "core"), ("org.b.*",))
    with pytest.raises(ForePassError, match="class name globs"):
        mutate.resolve_slice(config, [], ["org/a"])
    with pytest.raises(ForePassError, match="relative to the target root"):
        mutate.resolve_slice(config, ["../up"], [])


def test_the_settings_reject_values_of_the_wrong_kind() -> None:
    for raw, message in (
        ({"pit_no_coverage": "yes"}, "true or false"),
        ({"pit_threads": 0}, "from 1 to 256"),
        ({"pit_threads": True}, "from 1 to 256"),
        ({"pit_timeout_minutes": 0}, "above 0"),
    ):
        config = Configuration(raw=raw)
        with pytest.raises(ForePassError, match=message):
            config.pit_no_coverage()
            config.pit_threads()
            config.pit_timeout_minutes()
    assert Configuration(raw={}).pit_threads() >= 1


def test_the_build_adds_the_junit_jars_that_surefire_adds() -> None:
    engine = Path("/w/m2/junit-platform-engine-1.11.4.jar")
    jupiter = Path("/w/m2/junit-jupiter-engine-5.11.4.jar")
    assert java_build.junit_needed([engine, jupiter, Path("/w/a.jar")]) == [
        "org.junit.platform:junit-platform-launcher:1.11.4"
    ]
    assert java_build.junit_needed([engine, jupiter, Path("/w/junit-platform-launcher-1.11.4.jar")]) == []
    assert java_build.junit_needed([Path("/w/junit-4.13.2.jar")]) == []
    # A module that names only the Jupiter API gets the engine of the API's version, as Surefire gives it.
    assert java_build.junit_needed([Path("/w/junit-jupiter-api-5.9.3.jar")]) == [
        "org.junit.jupiter:junit-jupiter-engine:5.9.3",
        "org.junit.platform:junit-platform-engine:1.9.3",
        "org.junit.platform:junit-platform-launcher:1.9.3",
    ]
    assert java_build.junit_needed([Path("/w/junit-jupiter-api-6.0.1.jar")])[1:] == [
        "org.junit.platform:junit-platform-engine:6.0.1",
        "org.junit.platform:junit-platform-launcher:6.0.1",
    ]


def test_the_suppression_finder_counts_pit_annotations() -> None:
    hits = suppression_comments.scan_lines(
        ["@DoNotMutate", "@com.example.CoverageIgnore // generated", "@Generated", "@DoNotMutateMe"], java=True
    )
    assert [(hit.tool, hit.marker, hit.line) for hit in hits] == [
        ("pit", "@DoNotMutate", 1),
        ("pit", "@CoverageIgnore", 2),
    ]
    assert suppression_comments.scan_lines(["@DoNotMutate"], java=False) == []


class _Stage:
    def __init__(self, build: java_build.JavaBuild) -> None:
        self.build = build

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


class _Runner:
    """Records each command and writes a PIT report where the container would."""

    def __init__(self, report: str, log: str = "", exit_code: int = 0, timeout: bool = False) -> None:
        self.report, self.log, self.exit_code, self.timeout = report, log, exit_code, timeout
        self.calls: list[list[str]] = []

    def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(argv))
        mount = next(item for item in argv if item.endswith(":/pit:rw"))
        out = Path(mount.rsplit(":", 2)[0])
        (out / "report").mkdir(parents=True, exist_ok=True)
        (out / "report" / "mutations.xml").write_text(self.report, encoding="utf-8")
        (out / "log.txt").write_text(self.log, encoding="utf-8")
        if self.timeout:
            raise process.CommandTimeoutError("did not finish")
        return process.CommandResult(exit_code=self.exit_code, stdout="", stderr="")


def _build(tmp_path: Path, path: str = "forepass", tests: bool = True) -> java_build.JavaBuild:
    work = tmp_path / "work"
    for folder in ("src/target/classes/demo", "src/target/test-classes/demo"):
        (work / folder).mkdir(parents=True)
    (work / "src/target/classes/demo/Calc.class").write_text("x", encoding="utf-8")
    source = tmp_path / "t" / "src/main/java/demo/Calc.java"
    source.parent.mkdir(parents=True)
    source.write_text("class Calc {}\n", encoding="utf-8")
    module = java_build.JavaModule(
        folder="",
        classes=work / "src/target/classes",
        classpath=(work / "m2/junit-4.13.2.jar",),
        sources=("src/main/java",),
        test_classes=(work / "src/target/test-classes") if tests else None,
        pitest=(("excludedMethods", ("toString",)),),
    )
    return java_build.JavaBuild(path=path, status=base.RunnerStatus.RAN, message="built", modules=(module,),
                                workdir=work)


def _run(tmp_path: Path, runner: _Runner, build: java_build.JavaBuild, mode: str = "always",
         run_slice: pit.Slice = pit.Slice()) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path / "t", layout=layout, scope=scan_scope.ScanScope(),
                                 inline_suppressions=mode)
    lock = tool_lock.ToolLock(tools={"pit": tool_lock.LockedTool(
        tool_id="pit", version="1.31.0", digest="self-built", license_class="A", source="forepass/pit:1.31.0-jdk25")})
    config = Configuration(raw={"pit_threads": 2})
    return pit.PitRunner(lock, config, runner, _Stage(build), run_slice).run(context)


def test_the_runner_runs_one_hardened_container_per_module_and_reports_its_lines(tmp_path: Path) -> None:
    log = "PIT >> SEVERE : Description [testClass=demo.NetTest, name=[class:demo.NetTest]/[method:fetch()]]"
    runner = _Runner(_report(_mutation("SURVIVED", 9), _mutation("KILLED", 5)), log)
    result = _run(tmp_path, runner, _build(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    argv = runner.calls[0]
    assert argv[:2] == ["docker", "run"] and "--network" in argv and argv[argv.index("--network") + 1] == "none"
    assert f"{tmp_path / 'work'}:/work:ro" in argv and "--entrypoint" in argv
    script = argv[-1]
    for option in ("--targetClasses=demo.*", "--mutableCodePaths=/work/src/target/classes", "--threads=2",
                   "--skipFailingTests=true", "--sourceDirs=/work/src/src/main/java", "--verbose"):
        assert option in script
    assert "--features" not in script and "toString" not in script
    # The module's tests use JUnit 4 alone, so the JUnit 5 plugin stays off PIT's classpath.
    assert "/opt/pit/junit5" not in script
    results = result.sarif["runs"][0]["results"]
    assert [(item["ruleId"], item["locations"][0]["physicalLocation"]["region"]["startLine"]) for item in results] \
        == [("pit.survived", 9)]
    assert "1 KILLED, 1 SURVIVED" in result.message
    assert "skipped 1 failing test(s) of the root module" in result.message and "demo.NetTest.fetch()" in result.message
    assert "PIT setting(s) excludedMethods" in result.message
    assert not (tmp_path / "out" / "run-1" / "scratch" / "pit").exists()


def test_a_strict_mode_drops_pit_annotations_and_a_slice_names_its_classes(tmp_path: Path) -> None:
    runner = _Runner(_report(_mutation("KILLED", 5)))
    result = _run(tmp_path, runner, _build(tmp_path), mode="never", run_slice=pit.Slice(classes=("demo.Calc",)))
    script = runner.calls[0][-1]
    assert "'--features=+FANN(annotation[Generated])'" in script and "--targetClasses=demo.Calc" in script
    assert "slice of classes demo.Calc" in result.message


def test_a_timeout_keeps_the_finished_mutants(tmp_path: Path) -> None:
    runner = _Runner(_report(_mutation("SURVIVED", 9), partial=True), timeout=True)
    result = _run(tmp_path, runner, _build(tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 1
    assert "ran out of time on the root module" in result.message
    # A module that ran out of time did not look at each earlier line, so those lines are not fixed.
    assert result.unchecked_units == frozenset({"."})
    assert result.sarif["runs"][0]["results"][0]["properties"]["forepass/unit"] == "."


@pytest.mark.parametrize("build_path, tests, expected", [
    ("none", True, "no Java build ran"),
    ("forepass", False, "no compiled module has compiled tests"),
])
def test_the_runner_skips_when_it_has_nothing_to_mutate(tmp_path: Path, build_path: str, tests: bool,
                                                         expected: str) -> None:
    result = _run(tmp_path, _Runner(""), _build(tmp_path, build_path, tests))
    assert result.status is base.RunnerStatus.SKIPPED
    assert expected in result.message


def test_a_target_with_its_own_build_command_gets_a_pit_run(tmp_path: Path) -> None:
    # The target's own command wrote the tests and the test-scope classpath (#468).
    result = _run(tmp_path, _Runner(_report(_mutation("SURVIVED", 9))), _build(tmp_path, "command"))
    assert result.status is base.RunnerStatus.RAN, result.message
    assert len(result.sarif["runs"][0]["results"]) == 1


def test_a_slice_of_an_unknown_module_skips_and_names_it(tmp_path: Path) -> None:
    result = _run(tmp_path, _Runner(""), _build(tmp_path), run_slice=pit.Slice(modules=("web",)))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "names no module of the build: web" in result.message


def test_a_mutate_run_writes_under_its_slice_and_records_its_track(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "README.md").write_text("no java\n", encoding="utf-8")
    lock = tool_lock.ToolLock(tools={})
    clock = lambda: dt.datetime(2026, 12, 22, 12, 0, tzinfo=dt.timezone.utc)  # noqa: E731

    class _NoCommands:
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            return process.CommandResult(exit_code=1, stdout="", stderr="")

    outcome = mutate.run_mutate_track(target=str(target), output_root=str(tmp_path / "out"), classes=["org.a.*"],
                                      command_runner=_NoCommands(), lock=lock, config=Configuration(raw={}),
                                      clock=clock)
    run_dir = outcome.layout.run_dir
    assert run_dir.parent.parent == tmp_path / "out" / "mutate"
    assert run_dir.parent.name == pit.Slice(classes=("org.a.*",)).key
    record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert record["track"] == "mutate" and record["slice"] == {"modules": [], "classes": ["org.a.*"]}
    assert not list((tmp_path / "out").glob("run-*"))


def test_a_line_that_only_a_skipped_test_may_run_says_so(tmp_path: Path) -> None:
    run = pit.ModuleRun(folder="", mutants=pit.read_mutations(_report(
        _mutation("KILLED", 5), _mutation("NO_COVERAGE", 14, method="clamp"),
    )), failed_tests=["demo.NeedsEngineTest.start()"])
    found, _ = pit.findings([run], {"": _module(tmp_path)}, tmp_path / "t", no_coverage=True)
    assert [item.message for item in found] == [
        "No passing test runs this line, so no test fails when PIT makes 1 change(s). The change is negated"
        " conditional in clamp."
        " PIT skipped 1 failing test(s) of this module, which may run it."
    ]


def test_a_module_where_no_test_passed_is_a_problem_and_not_a_finding_per_line(tmp_path: Path) -> None:
    log = "PIT >> SEVERE : Description [testClass=demo.ItTest, name=[class:demo.ItTest]/[method:db()]]"
    runner = _Runner(_report(_mutation("NO_COVERAGE", 9), _mutation("NO_COVERAGE", 5)), log)
    result = _run(tmp_path, runner, _build(tmp_path))
    assert result.sarif["runs"][0]["results"] == []
    assert result.status is base.RunnerStatus.FAILED
    assert "PIT did not finish the root module: no test passed in PIT's container" in result.message
    assert runner.calls[0][runner.calls[0].index("--workdir") + 1] == "/work/src"
    assert result.unchecked_units == frozenset({"."})


def test_a_failed_module_names_pits_error_and_not_a_stack_frame(tmp_path: Path) -> None:
    log = "\n".join([
        "Exception in thread \"main\" org.pitest.util.PitError: Coverage generation minion exited abnormally!",
        "\tat org.pitest.util.Unchecked.translateCheckedException(Unchecked.java:20)",
    ])
    result = _run(tmp_path, _Runner("", log, exit_code=1), _build(tmp_path))
    # The kind of PIT's error names the failure. Its text can quote the target, so no report repeats it (#513).
    assert "PIT did not finish the root module: PIT stopped with PitError" in result.message
    assert "Unchecked.java" not in result.message and "minion exited abnormally" not in result.message


def test_each_java_suppression_becomes_a_finding_with_its_tool_label() -> None:
    lines = [
        "// @infer-ignore NULLPTR_DEREFERENCE",
        '@SuppressLint("Null Dereference")',
        "@DoNotMutate",
        "@CoverageIgnore",
        '@SuppressFBWarnings("NP")',
        "int x = 1; // NOPMD",
        '@SuppressWarnings("PMD.UnusedLocalVariable")',
    ]
    found = suppression_comments._findings_for("src/A.java", lines)
    labels = [item.message.split(" suppression comment")[0] for item in found]
    assert labels == ["A Infer", "A Infer", "A PIT", "A PIT", "A SpotBugs", "A PMD", "A Java"]


@pytest.mark.parametrize(("release", "home"), [(None, "/opt/java/openjdk"), ("17", "/opt/java/openjdk"),
                                               ("25", "/opt/java/jdk25")])
def test_pit_runs_a_module_on_the_jdk_of_its_release(tmp_path: Path, release: str | None, home: str) -> None:
    # PIT and its minions load the module's classes, so a module of Java 22 to 25 needs JDK 25 (#476).
    build = _build(tmp_path)
    build = dataclasses.replace(build, modules=tuple(dataclasses.replace(m, release=release) for m in build.modules))
    runner = _Runner(_report(_mutation("KILLED", 5)))
    _run(tmp_path, runner, build)
    call = runner.calls[0]
    assert f"JAVA_HOME={home}" in call
    assert call[-1].startswith('"$JAVA_HOME/bin/java" -cp')


class _Session:
    """Stands in for the test VM's session, records each step, and returns a PIT report."""

    instances: list["_Session"] = []

    def __init__(self, *, runner: object, runtime: str, pull: bool, scratch: Path) -> None:
        self.pull, self.runtime, self.cpus, self.left_out = pull, runtime, 6, 0
        self.probe = test_vm.Probe(checks=19, control="open")
        self.steps: list[tuple[int, list[str], dict[str, bytes], float]] = []
        self.opened: tuple[str, Path] | None = None
        self.closed = False
        self.report = _report(_mutation("KILLED", 5))
        self.fail_open = ""
        _Session.instances.append(self)

    def open(self, image: str, workdir: Path) -> None:
        if self.fail_open:
            raise test_vm.TestVmError(self.fail_open)
        self.opened = (image, workdir)

    def run_step(self, index: int, argv: list[str], files: dict[str, bytes], timeout: float) -> test_vm.StepResult:
        self.steps.append((index, list(argv), dict(files), timeout))
        return test_vm.StepResult(exit_code=0, timed_out=False, stdout="", stderr="",
                                  files={"report/mutations.xml": self.report.encode(), "log.txt": b""},
                                  images=(("docker.io/library/postgres:16-alpine", "sha256:" + "b" * 64),)
                                  if self.pull else (), other_images=2 if self.pull else 0)

    def close(self) -> None:
        self.closed = True


def _run_vm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: dict[str, object],
            build: java_build.JavaBuild | None = None, fail_open: str = "") -> tuple[base.RunnerResult, _Session]:
    _Session.instances = []
    original = _Session.__init__

    def init(self: _Session, **kwargs: object) -> None:
        original(self, **kwargs)  # type: ignore[arg-type]
        self.fail_open = fail_open

    monkeypatch.setattr(_Session, "__init__", init)
    monkeypatch.setattr(pit.test_vm, "Session", _Session)
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path / "t", layout=layout, scope=scan_scope.ScanScope())
    lock = tool_lock.ToolLock(tools={"pit": tool_lock.LockedTool(
        tool_id="pit", version="1.31.0", digest="self-built", license_class="A", source="forepass/pit:1.31.0-jdk25")})
    result = pit.PitRunner(lock, Configuration(raw=raw), _Runner(""), _Stage(build or _build(tmp_path))).run(context)
    return result, _Session.instances[0]


def test_with_test_vm_pit_runs_each_module_in_the_vm_with_its_podman_socket(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = {"test_vm": True, "network": {"testcontainers": "pull"}}
    result, session = _run_vm(tmp_path, monkeypatch, raw)
    assert result.status is base.RunnerStatus.RAN and session.pull and session.closed
    assert session.opened == ("forepass/pit:1.31.0-jdk25", tmp_path / "work")
    index, argv, files, _ = session.steps[0]
    assert index == 0 and argv[:2] == ["podman", "run"]
    assert argv[argv.index("--network") + 1] == "host" and argv[argv.index("--userns") + 1] == "keep-id"
    assert argv[argv.index("--user") + 1] == "2000:2000"
    assert "/work:/work:ro" in argv and "/pit:/pit:rw" in argv
    assert "/run/forepass-tests/podman/podman.sock:/run/podman.sock:rw" in argv
    for env in ("DOCKER_HOST=unix:///run/podman.sock", "TESTCONTAINERS_RYUK_DISABLED=true",
                "TESTCONTAINERS_HOST_OVERRIDE=localhost"):
        assert env in argv
    assert b"/work/src/target/classes" in files["classpath.txt"]
    # The VM's processors set the default threads: half of 6.
    assert "--threads=3" in argv[-1]
    assert "1 KILLED" in result.message and "ForePass's test VM, forepass-tests" in result.message
    assert "probe tried 19 routes" in result.message
    assert "mirrors served the tests 1 image(s)" in result.message
    assert "postgres:16-alpine (sha256:bbbb" in result.message
    assert "also held 2 image(s) that no mirror's cache confirms" in result.message


def test_a_hostile_module_folder_reaches_the_vm_as_one_argument(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    build = _build(tmp_path)
    folder = "a b;$(touch x)'\""
    build = dataclasses.replace(build, modules=tuple(dataclasses.replace(m, folder=folder) for m in build.modules))
    _, session = _run_vm(tmp_path, monkeypatch, {"test_vm": True, "pit_threads": 2}, build)
    argv = session.steps[0][1]
    assert argv[argv.index("--workdir") + 1] == f"/work/src/{folder}"
    assert sum(folder in item for item in argv) == 1 and "--threads=2" in argv[-1]


def test_without_the_grant_the_vm_note_says_no_image_could_come(tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    result, session = _run_vm(tmp_path, monkeypatch, {"test_vm": True})
    assert not session.pull
    assert 'Without the grant [network] testcontainers = "pull", the VM could download no image.' in result.message


@pytest.mark.parametrize(("error", "status"), [
    ("The test VM forepass-tests does not exist. forepass init creates it.", base.RunnerStatus.SKIPPED),
    ("The test VM's probe found it not safe, so no test ran there: default network reached internet.",
     base.RunnerStatus.FAILED),
])
def test_a_vm_that_is_missing_or_not_safe_runs_no_test(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       error: str, status: base.RunnerStatus) -> None:
    result, session = _run_vm(tmp_path, monkeypatch, {"test_vm": True}, fail_open=error)
    assert result.status is status and error in result.message and not session.steps and session.closed


def test_the_grant_without_the_setting_is_named(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path / "t", layout=layout, scope=scan_scope.ScanScope())
    lock = tool_lock.ToolLock(tools={"pit": tool_lock.LockedTool(
        tool_id="pit", version="1.31.0", digest="self-built", license_class="A", source="forepass/pit:1.31.0-jdk25")})
    config = Configuration(raw={"pit_threads": 2, "network": {"testcontainers": "pull"}})
    result = pit.PitRunner(lock, config, _Runner(_report(_mutation("KILLED", 5))), _Stage(_build(tmp_path))).run(
        context)
    assert "does nothing without the setting test_vm = true" in result.message


def test_a_module_with_no_passing_test_points_to_the_test_vm(tmp_path: Path) -> None:
    log = "PIT >> SEVERE : Description [testClass=demo.ItTest, name=[class:demo.ItTest]/[method:db()]]"
    result = _run(tmp_path, _Runner(_report(_mutation("NO_COVERAGE", 9)), log), _build(tmp_path))
    assert "The setting test_vm = true runs the tests in ForePass's test VM" in result.message


def test_pit_skips_the_kotlin_and_scala_classes_that_a_build_wrote_into_the_java_folder(tmp_path: Path) -> None:
    from test_jazzer import _class_file, _write

    build = _build(tmp_path)
    classes = build.modules[0].classes
    _write(classes, "demo/Calc", _class_file("demo/Calc", source="Calc.java"))
    # PIT's own FGROOVY drops the mutants of a class with a Groovy runtime interface, so it does not count.
    _write(classes, "demo/Greeter", _class_file("demo/Greeter", source="Greeter.groovy",
                                                interfaces=("groovy/lang/GroovyObject",)))
    _write(classes, "demo/Greeter$_hello_closure1", _class_file(
        "demo/Greeter$_hello_closure1", source="Greeter.groovy",
        interfaces=("org/codehaus/groovy/runtime/GeneratedClosure",)))
    _write(classes, "demo/UtilKt", _class_file("demo/UtilKt", source="Util.kt"))
    _write(classes, "demo/UtilKt$twice$1", _class_file("demo/UtilKt$twice$1", source="Util.kt"))
    _write(classes, "demo/Hello$", _class_file("demo/Hello$", source="Hello.scala"))
    _write(classes, "demo/Plain", _class_file("demo/Plain"))
    assert pit.foreign_classes(classes) == ["demo.Hello", "demo.UtilKt"]
    runner = _Runner(_report(_mutation("KILLED", 5)), "")
    result = _run(tmp_path, runner, build)
    script = runner.calls[0][-1]
    assert "'--excludedClasses=demo.Hello,demo.Hello$*,demo.UtilKt,demo.UtilKt$*'" in script
    assert "PIT did not mutate 2 class(es) of the root module whose source file is Kotlin, Scala" in result.message
    assert "pit_other_languages = true" in result.message


def test_with_pit_other_languages_pit_mutates_each_language_s_classes(tmp_path: Path) -> None:
    from test_jazzer import _class_file, _write

    build = _build(tmp_path)
    work = build.workdir
    _write(build.modules[0].classes, "demo/UtilKt", _class_file("demo/UtilKt", source="Util.kt"))
    kotlin = work / "src/build/classes/kotlin/main"
    _write(kotlin, "other/Thing", _class_file("other/Thing", source="Thing.kt"))
    module = dataclasses.replace(build.modules[0], other_main_classes=(kotlin,), other_sources=("src/main/kotlin",))
    runner = _Runner(_report(_mutation("KILLED", 5)), "")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path / "t", layout=layout, scope=scan_scope.ScanScope())
    lock = tool_lock.ToolLock(tools={"pit": tool_lock.LockedTool(
        tool_id="pit", version="1.31.0", digest="self-built", license_class="A", source="forepass/pit:1.31.0-jdk25")})
    config = Configuration(raw={"pit_threads": 2, "pit_other_languages": True})
    result = pit.PitRunner(lock, config, runner, _Stage(dataclasses.replace(build, modules=(module,)))).run(context)
    words = runner.calls[0][-1].split()
    assert "--mutableCodePaths=/work/src/target/classes,/work/src/build/classes/kotlin/main" in words
    assert "--sourceDirs=/work/src/src/main/java,/work/src/src/main/kotlin" in words
    assert "'--targetClasses=demo.*,other.*'" in words
    assert "--excludedClasses" not in runner.calls[0][-1] and "did not mutate" not in result.message


def test_a_module_of_java_classes_only_excludes_nothing(tmp_path: Path) -> None:
    runner = _Runner(_report(_mutation("KILLED", 5)), "")
    result = _run(tmp_path, runner, _build(tmp_path))
    assert "--excludedClasses" not in runner.calls[0][-1] and "did not mutate" not in result.message


def test_the_other_class_folders_go_on_pit_s_classpath_and_are_never_mutated(tmp_path: Path) -> None:
    build = _build(tmp_path)
    work = build.workdir
    groovy_test, groovy_main = work / "src/build/classes/groovy/test", work / "src/build/classes/groovy/main"
    module = dataclasses.replace(build.modules[0], classpath=(groovy_test, groovy_main, *build.modules[0].classpath),
                                 other_test_classes=(groovy_test,), other_main_classes=(groovy_main,))

    class _Reading(_Runner):
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            out = Path(next(item for item in argv if item.endswith(":/pit:rw")).rsplit(":", 2)[0])
            self.classpath = (out / "classpath.txt").read_text(encoding="utf-8").split()
            return super().run(argv, timeout=timeout)

    runner = _Reading(_report(_mutation("KILLED", 5)), "")
    _run(tmp_path, runner, dataclasses.replace(build, modules=(module,)))
    # PIT finds tests in each class folder of its classpath, so the Spock specs run. It mutates only the Java folder.
    assert runner.classpath[:4] == ["/work/src/target/classes", "/work/src/target/test-classes",
                                    "/work/src/build/classes/groovy/test", "/work/src/build/classes/groovy/main"]
    mutable = [item for item in runner.calls[0][-1].split() if item.startswith("--mutableCodePaths=")]
    assert mutable == ["--mutableCodePaths=/work/src/target/classes"]


def test_mutate_exits_3_when_its_build_waits_for_a_grant_and_0_with_no_java(tmp_path: Path) -> None:
    from tool_outputs import full_lock

    class _NoCommands:
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            return process.CommandResult(exit_code=1, stdout="", stderr="")

    def mutate_run(target: Path, raw: dict | None = None) -> int:
        return mutate.run_mutate_track(
            target=str(target), output_root=str(tmp_path / "out" / target.name), command_runner=_NoCommands(),
            lock=full_lock(), config=Configuration(raw=raw or {}),
            clock=lambda: dt.datetime(2026, 12, 29, 12, 0, tzinfo=dt.UTC),
        ).exit_code

    # The command asks for PIT's check, so a build that waits for the grant leaves it not done (#503).
    java = tmp_path / "java"
    (java / "src" / "main" / "java" / "p").mkdir(parents=True)
    (java / "pom.xml").write_text("<project><artifactId>a</artifactId></project>\n", encoding="utf-8")
    (java / "src" / "main" / "java" / "p" / "A.java").write_text("package p;\nclass A {}\n", encoding="utf-8")
    assert mutate_run(java) == 3
    # The setting unconfigured_checks does not relax the command's own check (#518).
    assert mutate_run(java, {"unconfigured_checks": "exit-0"}) == 3
    # A target with no Java code has nothing for PIT to check.
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "README.md").write_text("no java\n", encoding="utf-8")
    assert mutate_run(plain) == 0


def test_a_mutate_run_as_root_stops_before_it_starts_a_command_or_makes_a_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from forepass.core import container

    monkeypatch.setattr(container.os, "getuid", lambda: 0)
    monkeypatch.setattr(container.os, "getgid", lambda: 0)
    target, out = tmp_path / "t", tmp_path / "out"
    target.mkdir()
    calls: list[list[str]] = []

    class _Recording:
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            calls.append(list(argv))
            return process.CommandResult(exit_code=1, stdout="", stderr="")

    with pytest.raises(ForePassError, match="Run ForePass as a user that is not root"):
        mutate.run_mutate_track(target=str(target), output_root=str(out), classes=["org.a.*"],
                                command_runner=_Recording(), lock=tool_lock.ToolLock(tools={}))
    assert not out.exists() and calls == []
