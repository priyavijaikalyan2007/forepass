# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ee03aa8d-e23a-48fc-aeb6-b2d53496464b
# Created: 2026

# COMPONENT: ForePassJavaBuildTests
# PURPOSE: Tests the Java build stage on planted targets, with a fake container runtime.
# RELATES: [[ForePassJavaBuild]]
# FLOW: pytest -> planted poms -> JavaBuildStage with a fake runtime that acts on the work mount -> modules
# SECURITY: Writes only under pytest's temporary folder. No container runs.

import dataclasses
import re
import shutil
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions
from forepass.runners.code_security import dotnet
from forepass.runners.code_security import java_build as jb
from forepass.runners.scan_scope import ScanScope

_LOCK = tool_lock.loads(
    '[tools.java-build]\nversion = "3.10.3"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/java-build:3.10.3-jdk17-jdk25"\n'
)
_GRANT = {"network": {"maven": "resolve"}}

_PARENT = """<project><modelVersion>4.0.0</modelVersion><groupId>ex</groupId><artifactId>parent</artifactId>
<version>1</version><packaging>pom</packaging><modules><module>api</module><module>impl</module></modules>
<profiles><profile><id>extra</id><modules><module>extra</module></modules></profile></profiles></project>
"""
_CHILD = "<project><parent><groupId>ex</groupId><artifactId>parent</artifactId><version>1</version></parent>"


def _project(artifact: str, folder: str, packaging: str = "jar", processor: bool = False) -> str:
    base_folder = f"/work/src/{folder}" if folder else "/work/src"
    config = ""
    if processor:
        config = (
            "<plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration><release>17</release>"
            "<annotationProcessorPaths><path><groupId>com.google.auto.service</groupId>"
            "<artifactId>auto-service</artifactId></path></annotationProcessorPaths></configuration></plugin></plugins>"
        )
    return (
        f"<project><artifactId>{artifact}</artifactId><packaging>{packaging}</packaging>"
        "<dependencyManagement><dependencies><dependency><groupId>com.google.auto.service</groupId>"
        "<artifactId>auto-service</artifactId><version>1.1.1</version></dependency></dependencies>"
        "</dependencyManagement>"
        f"<build><directory>{base_folder}/target</directory><sourceDirectory>{base_folder}/src/main/java"
        f"</sourceDirectory><outputDirectory>{base_folder}/target/classes</outputDirectory>{config}</build>"
        "</project>"
    )


# A private value that a log can hold. No report repeats a log, so no message holds it (#513).
_MARKER = "PRIVATE-MARKER-4410"


class FakeRuntime:
    """Acts out each container call on the host folder that the call mounts at /work."""

    def __init__(
        self,
        *,
        fail: str = "",
        image_present: bool = True,
        command_exit: int = 0,
        gradle: bool = False,
        obeys_tests: bool = True,
        copies: bool = True,
        plugin_error: bool = False,
        skipped: str = "",
    ) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail
        self.image_present = image_present
        self.command_exit = command_exit
        self.gradle = gradle
        self.obeys_tests = obeys_tests
        self.copies = copies
        self.plugin_error = plugin_error
        self.skipped = skipped

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        argv = list(args)
        self.calls.append(argv)
        if argv[1:3] == ["image", "inspect"]:
            present = self.image_present
            return process.CommandResult(0 if present else 1, "sha256:abc\n" if present else "", "")
        mount = next(item for item in argv if item.endswith(":/work:rw"))
        host = Path(mount.rsplit(":/work:rw", 1)[0])
        script = argv[argv.index("-c") + 1]
        if "@@command" in script:
            return self._command(host, argv)
        if ":copy " in script and not self.copies:
            (host / "logs" / "launcher.log").write_text(f"[ERROR] Could not transfer artifact from central {_MARKER}\n")
            return process.CommandResult(1, "", "")
        for artifact in re.findall(r"-Dartifact='([^']+)'", script):
            if ":copy " in script:
                _group, name, version = artifact.split(":")
                (host / "deps" / "launcher").mkdir(parents=True, exist_ok=True)
                (host / "deps" / "launcher" / f"{name}-{version}.jar").write_text("jar")
        if "effective-pom" in script:
            index = re.search(r"effective-(\d+)\.xml", script).group(1)
            projects = (
                _project("parent", "", "pom")
                + _project("api", "api")
                + _project("impl", "impl", processor=True)
                + _project("resources", "resources")
            )
            (host / "meta" / f"effective-{index}.xml").write_text(f"<projects>{projects}</projects>")
        if " compile " in script:
            index = re.search(r"build-(\d+)\.log", script).group(1)
            jar = host / "m2" / "lib.jar"
            jar.write_text("jar")
            for module in ("api", "impl"):
                if module == self.skipped:
                    with (host / "logs" / f"build-{index}.log").open("a") as log:
                        log.write(f"[INFO] {module} ........................ SKIPPED\n")
                    continue
                if module == self.fail:
                    line = (
                        f"[ERROR] Plugin org.example:p:1 or one of its dependencies could not be resolved: {_MARKER}"
                        if self.plugin_error
                        else f"[ERROR] Failed to execute goal on project {module}: Could not resolve dependencies"
                        f" for {_MARKER}"
                    )
                    summary = f"[ERROR] {module} ........ FAILURE [  0.1 s]"
                    (host / "logs" / f"build-{index}.log").write_text(f"{summary}\n{line}\n[ERROR] BUILD FAILURE\n")
                    continue
                classes = host / "src" / module / "target" / "classes"
                classes.mkdir(parents=True)
                (classes / "A.class").write_text("class")
                entries = "/work/src/api/target/classes:/work/m2/lib.jar" if module == "impl" else ""
                (host / "src" / module / "forepass-classpath.txt").write_text(entries)
        return process.CommandResult(0, "", "")

    def _command(self, host: Path, argv: list[str]) -> process.CommandResult:
        classpath_file = argv[-1]
        folder = ("build", "classes", "java", "main") if self.gradle else ("target", "classes")
        classes = host / "src" / "impl" / Path(*folder)
        classes.mkdir(parents=True, exist_ok=True)
        (classes / "A.class").write_text("class")
        (host / "deps" / "opt").mkdir(parents=True, exist_ok=True)
        (host / "deps" / "opt" / "lib.jar").write_text("jar")
        entries = "/work/deps/opt/lib.jar\n"
        if f"{jb.TESTS_VARIABLE}=true" in argv and self.obeys_tests:
            # A command that sees the variable compiles the tests and writes the test-scope classpath.
            tests = ("build", "classes", "java", "test") if self.gradle else ("target", "test-classes")
            (host / "src" / "impl" / Path(*tests)).mkdir(parents=True, exist_ok=True)
            (host / "deps" / "opt" / "junit-platform-engine-1.11.4.jar").write_text("jar")
            entries += "/work/deps/opt/junit-platform-engine-1.11.4.jar\n"
        (host / "src" / "impl" / f"{classpath_file}.forepass").write_text(entries)
        return process.CommandResult(0, f"@@command\t{self.command_exit}\n", "")


def _target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    for path, text in {
        "pom.xml": _PARENT,
        "api/pom.xml": _CHILD + "<artifactId>api</artifactId></project>",
        "impl/pom.xml": _CHILD + "<artifactId>impl</artifactId><properties><maven.compiler.release>17"
        "</maven.compiler.release></properties></project>",
        "extra/pom.xml": _CHILD + "<artifactId>extra</artifactId></project>",
        "api/src/main/java/ex/Api.java": "package ex; public interface Api {}\n",
        "impl/src/main/java/ex/Impl.java": "package ex; public class Impl implements Api {}\n",
        "impl/src/test/resources/fixture/pom.xml": "<project><artifactId>fixture</artifactId></project>",
        "impl/forepass-classpath.txt": "/stale/entry.jar",
    }.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    return root


def _stage(tmp_path: Path, raw: dict, runtime: FakeRuntime) -> tuple[jb.JavaBuildStage, base.RunnerContext]:
    stage = jb.JavaBuildStage(lock=_LOCK, config=Configuration(raw=raw), command_runner=runtime)
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return stage, base.RunnerContext(target_path=_target(tmp_path), layout=layout)


def _scripts(runtime: FakeRuntime) -> list[str]:
    return [call[call.index("-c") + 1] for call in runtime.calls if "-c" in call]


def test_without_java_the_stage_skips(tmp_path: Path) -> None:
    root = tmp_path / "plain"
    root.mkdir()
    (root / "README.md").write_text("hello\n")
    stage = jb.JavaBuildStage(lock=_LOCK, config=Configuration(raw=_GRANT), command_runner=FakeRuntime())
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    build = stage.result(base.RunnerContext(target_path=root, layout=layout))
    assert build.status is base.RunnerStatus.SKIPPED and "no Java code" in build.message
    assert build.no_input


@pytest.mark.parametrize(
    ("raw", "words"),
    [
        ({}, ("java_build_command", "java_build_image", 'network = { maven = "resolve" }')),
        ({"java_build_command": "mvn -o compile"}, ("java_build_image is not set",)),
        ({"java_build_image": "my-build:21"}, ("java_build_command is not set",)),
    ],
)
def test_without_a_build_setting_the_stage_names_the_settings(tmp_path: Path, raw: dict, words: tuple) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, raw, runtime)
    build = stage.result(context)
    assert build.status is base.RunnerStatus.SKIPPED
    assert all(word in build.message for word in words), build.message
    assert runtime.calls == []


def test_forepass_builds_each_module_with_the_network_only_to_download(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    build = stage.result(context)
    assert build.status is base.RunnerStatus.RAN, build.message
    assert [module.folder for module in build.built_modules] == ["api", "impl"]
    impl = build.built_modules[1]
    assert impl.release == "17"
    assert [path.name for path in impl.classpath] == ["classes", "lib.jar"]
    assert build.container_path(impl.classpath[1]) == "/work/m2/lib.jar"
    assert impl.sources == ("impl/src/main/java",)
    runs = [call for call in runtime.calls if "-c" in call]
    # The download runs on the default network, and the compile runs with none.
    for call in runs:
        script = call[call.index("-c") + 1]
        assert ("--network" in call) == (" compile " in script), script
        assert call[call.index("--network") + 1] == "none" if "--network" in call else True
        assert "--read-only" in call and "--entrypoint" in call
    scripts = _scripts(runtime)
    assert any(":go-offline" in script for script in scripts) and any(":resolve" in script for script in scripts)
    assert any("-Dartifact='com.google.auto.service:auto-service:1.1.1'" in script for script in scripts)
    # The pom that a profile adds is no reactor root, and its profile is turned on. A fixture pom is no root.
    assert all("-f 'pom.xml' -P 'extra'" in script for script in scripts if "-f " in script)
    assert not any("fixture" in script for script in scripts)
    assert "extra" in build.message


def test_a_module_that_fails_keeps_maven_s_reason(tmp_path: Path) -> None:
    stage, context = _stage(tmp_path, _GRANT, FakeRuntime(fail="impl"))
    build = stage.result(context)
    failed = [module for module in build.modules if not module.built]
    assert [module.folder for module in failed] == ["impl"]
    assert failed[0].reason == "Maven could not resolve its dependencies."
    assert _MARKER not in build.message and _MARKER not in failed[0].reason
    assert "1 module(s) did not compile" in build.message and "private repository" in build.message


def test_the_profiles_setting_replaces_the_profiles_that_add_modules(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, {**_GRANT, "java_build_profiles": []}, runtime)
    stage.result(context)
    assert not any(" -P " in script for script in _scripts(runtime))


def test_the_stage_builds_once_and_its_copy_goes_at_cleanup(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    first = stage.result(context)
    calls = len(runtime.calls)
    assert stage.result(context) is first and len(runtime.calls) == calls
    assert first.workdir is not None and first.workdir.is_dir()
    # The stale classpath file of the target does not reach the copy's result.
    assert not (first.workdir / "src" / "impl" / "forepass-classpath.txt").read_text().startswith("/stale")
    stage.cleanup()
    assert not first.workdir.exists() and not first.workdir.parent.exists()


def test_the_target_build_runs_offline_and_copies_its_jars(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    raw = {"java_build_command": "mvn -o compile", "java_build_image": "my-build:21"}
    stage, context = _stage(tmp_path, raw, runtime)
    build = stage.result(context)
    assert build.path == "command" and build.status is base.RunnerStatus.RAN, build.message
    run = next(call for call in runtime.calls if "-c" in call)
    assert run[run.index("--network") + 1] == "none" and "my-build:21" in run
    assert run[-2:] == ["mvn -o compile", "forepass-classpath.txt"]
    impl = next(module for module in build.modules if module.folder == "impl")
    assert impl.built and [path.name for path in impl.classpath] == ["lib.jar"] and impl.release == "17"
    # The stale classpath file of the target was removed before the command ran.
    assert not (build.workdir / "src" / "impl" / "forepass-classpath.txt").exists()


def test_a_target_build_for_the_tests_gives_their_classes_and_the_junit_launcher(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    raw = {"java_build_command": "mvn -o test-compile", "java_build_image": "my-build:21", **_GRANT}
    stage, context = _stage(tmp_path, raw, runtime)
    (context.target_path / "impl" / "src" / "test" / "java").mkdir(parents=True)
    stage = dataclasses.replace(stage, tests=True)
    build = stage.result(context)
    assert build.path == "command" and build.status is base.RunnerStatus.RAN, build.message
    run = next(call for call in runtime.calls if "@@command" in " ".join(call))
    assert f"{jb.TESTS_VARIABLE}=true" in run
    impl = next(module for module in build.modules if module.folder == "impl")
    assert impl.test_classes == build.workdir / "src" / "impl" / "target" / "test-classes"
    assert impl.test_sources == ("impl/src/test/java",)
    assert [path.name for path in impl.classpath][-1] == "junit-platform-launcher-1.11.4.jar"
    copy = next(call for call in runtime.calls if ":copy " in " ".join(call))
    assert "--network" not in copy and _LOCK.get(jb.TOOL_ID).source in copy


def test_a_target_build_for_the_tests_without_the_grant_names_the_missing_launcher(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    raw = {"java_build_command": "mvn -o test-compile", "java_build_image": "my-build:21"}
    stage, context = _stage(tmp_path, raw, runtime)
    build = dataclasses.replace(stage, tests=True).result(context)
    assert "org.junit.platform:junit-platform-launcher:1.11.4" in build.message
    assert 'maven = "resolve"' in build.message
    assert not any(":copy " in " ".join(call) for call in runtime.calls)


def test_a_target_build_for_the_tests_reads_pitest_maven_from_the_pom_chain(tmp_path: Path) -> None:
    raw = {"java_build_command": "mvn -o test-compile", "java_build_image": "my-build:21", **_GRANT}
    stage, context = _stage(tmp_path, raw, FakeRuntime())
    pitest = "<groupId>org.pitest</groupId><artifactId>pitest-maven</artifactId>"
    # The parent's pluginManagement gives a timeout and groups. The module's plugin replaces the groups, with a
    # property of the parent, and a value whose property no pom defines is left out.
    (context.target_path / "pom.xml").write_text(_PARENT.replace(
        "<profiles>",
        "<properties><slow>org.example.Slow</slow></properties><build><pluginManagement><plugins><plugin>"
        f"{pitest}<configuration><timeoutConstant>9000</timeoutConstant><excludedGroups>a.B</excludedGroups>"
        "</configuration></plugin></plugins></pluginManagement></build><profiles>",
    ))
    (context.target_path / "impl" / "pom.xml").write_text(
        _CHILD + "<artifactId>impl</artifactId><build><plugins><plugin>"
        f"{pitest}<configuration><excludedGroups><param>${{slow}}</param><param>${{missing}}</param></excludedGroups>"
        "<excludedMethods>clamp</excludedMethods></configuration></plugin></plugins></build></project>"
    )
    build = dataclasses.replace(stage, tests=True).result(context)
    impl = next(module for module in build.modules if module.folder == "impl")
    assert dict(impl.pitest) == {
        "excludedGroups": ("org.example.Slow",),
        "excludedMethods": ("clamp",),
        "timeoutConstant": ("9000",),
    }
    code = jb.JavaBuildStage(lock=_LOCK, config=Configuration(raw=raw), command_runner=FakeRuntime())
    assert all(module.pitest == () for module in code.result(base.RunnerContext(
        target_path=context.target_path, layout=output_layout.OutputLayout(output_root=tmp_path / "o2", run_id="r"),
    )).modules)


def test_a_gradle_command_gives_the_test_classes_of_gradle_s_layout(tmp_path: Path) -> None:
    raw = {"java_build_command": "gradle testClasses", "java_build_image": "my-build:21", **_GRANT}
    stage, context = _stage(tmp_path, raw, FakeRuntime(gradle=True))
    build = dataclasses.replace(stage, tests=True).result(context)
    impl = next(module for module in build.modules if module.folder == "impl")
    assert impl.classes == build.workdir / "src" / "impl" / "build" / "classes" / "java" / "main"
    assert impl.test_classes == build.workdir / "src" / "impl" / "build" / "classes" / "java" / "test"


def test_a_target_command_that_writes_no_tests_is_told_how(tmp_path: Path) -> None:
    raw = {"java_build_command": "mvn -o compile", "java_build_image": "my-build:21", **_GRANT}
    stage, context = _stage(tmp_path, raw, FakeRuntime(obeys_tests=False))
    build = dataclasses.replace(stage, tests=True).result(context)
    assert build.status is base.RunnerStatus.RAN
    assert "left no test classes" in build.message and f"When {jb.TESTS_VARIABLE} is true" in build.message


def test_a_target_build_for_the_tests_copies_the_launcher_with_the_gradle_grant_too(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    raw = {"java_build_command": "gradle testClasses", "java_build_image": "my-build:21",
           "network": {"gradle": "resolve"}}
    stage, context = _stage(tmp_path, raw, runtime)
    build = dataclasses.replace(stage, tests=True).result(context)
    impl = next(module for module in build.modules if module.folder == "impl")
    assert [path.name for path in impl.classpath][-1] == "junit-platform-launcher-1.11.4.jar", build.message


def test_a_launcher_that_does_not_copy_is_named_with_maven_s_error(tmp_path: Path) -> None:
    raw = {"java_build_command": "mvn -o test-compile", "java_build_image": "my-build:21", **_GRANT}
    stage, context = _stage(tmp_path, raw, FakeRuntime(copies=False))
    build = dataclasses.replace(stage, tests=True).result(context)
    assert "could not copy org.junit.platform:junit-platform-launcher:1.11.4" in build.message
    assert "Maven could not download an artifact." in build.message and _MARKER not in build.message


def test_the_code_track_tells_the_target_build_that_it_needs_no_tests(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    raw = {"java_build_command": "mvn -o compile", "java_build_image": "my-build:21"}
    stage, context = _stage(tmp_path, raw, runtime)
    build = stage.result(context)
    run = next(call for call in runtime.calls if "@@command" in " ".join(call))
    assert f"{jb.TESTS_VARIABLE}=false" in run
    assert all(module.test_classes is None for module in build.modules)


def test_a_slice_builds_the_whole_reactor_and_keeps_its_modules(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    sliced = dataclasses.replace(context, scope=ScanScope(slice_paths=("impl/src",)))
    build = stage.result(sliced)
    # impl needs api, so the build reads the whole reactor from the root pom (#469).
    assert all("-f 'pom.xml'" in script for script in _scripts(runtime) if "-f " in script)
    assert [module.folder for module in build.modules] == ["impl"]
    assert "The slice holds 1 of the 2 module(s)" in build.message


def test_a_slice_without_java_builds_nothing(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    (context.target_path / "docs").mkdir()
    (context.target_path / "docs" / "a.md").write_text("text\n")
    build = stage.result(dataclasses.replace(context, scope=ScanScope(slice_paths=("docs",))))
    assert build.status is base.RunnerStatus.SKIPPED and build.no_input and "slice has no Java" in build.message
    assert runtime.calls == []


def test_the_target_build_never_pulls_its_image(tmp_path: Path) -> None:
    runtime = FakeRuntime(image_present=False)
    raw = {"java_build_command": "mvn -o compile", "java_build_image": "my-build:21"}
    stage, context = _stage(tmp_path, raw, runtime)
    build = stage.result(context)
    assert build.status is base.RunnerStatus.SKIPPED and "never pulls" in build.message
    assert all(call[1:3] == ["image", "inspect"] for call in runtime.calls)


def test_the_runner_reports_the_build(tmp_path: Path) -> None:
    stage, context = _stage(tmp_path, _GRANT, FakeRuntime())
    result = jb.JavaBuildRunner(stage).run(context)
    assert result.status is base.RunnerStatus.RAN and result.sarif["runs"][0]["results"] == []
    assert "compiled 2 of 2 module(s)" in result.message


@pytest.mark.parametrize(
    ("raw", "getter"),
    [
        ({"java_build_command": ""}, "java_build_command"),
        ({"java_build_image": "Not An Image"}, "java_build_image"),
        ({"java_build_classpath": "target/cp.txt"}, "java_build_classpath"),
        ({"java_build_profiles": "extra"}, "java_build_profiles"),
        ({"java_build_profiles": ["bad id"]}, "java_build_profiles"),
    ],
)
def test_a_bad_build_setting_is_refused(raw: dict, getter: str) -> None:
    with pytest.raises(ForePassError):
        getattr(Configuration(raw=raw), getter)()


def test_the_dotnet_runner_leaves_another_scratch_folder(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    other = layout.run_dir / "scratch" / jb.TOOL_ID
    other.mkdir(parents=True)
    target = tmp_path / "net"
    (target / "App").mkdir(parents=True)
    (target / "App" / "App.csproj").write_text("<Project />")
    config = Configuration(raw={"network": {"dotnet": "restore"}})
    lock = tool_lock.loads(
        '[tools.dotnet]\nversion = "10.0"\ndigest = "self-built"\n'
        'license_class = "A"\nsource = "forepass/dotnet:10.0"\n'
    )
    runner = dotnet.DotnetRunner(lock=lock, config=config, command_runner=FakeRuntimeForDotnet())
    runner.run(base.RunnerContext(target_path=target, layout=layout))
    assert other.is_dir()


class FakeRuntimeForDotnet:
    """Answers each .NET container call with success and no output."""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        return process.CommandResult(0, "", "")


def test_forepass_s_goals_come_from_its_image_and_the_user_image_keeps_its_maven_opts(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    build = stage.result(context)
    assert all("-Dmaven.repo.local.tail=/opt/forepass/m2" in script for script in _scripts(runtime))
    assert all("MAVEN_OPTS=-Duser.home=/work/home" in call for call in runtime.calls if "-c" in call)
    # A module with no Java source and no classes has nothing to read, so it is no module.
    assert "resources" not in [module.folder for module in build.modules]
    user = FakeRuntime()
    raw = {"java_build_command": "mvn -o compile", "java_build_image": "my-build:21"}
    stage, context = _stage(tmp_path / "user", raw, user)
    stage.result(context)
    run = next(call for call in user.calls if "-c" in call)
    assert "HOME=/work/home" in run and not any(item.startswith("MAVEN_OPTS=") for item in run)


def test_a_plugin_that_does_not_resolve_gives_the_first_error(tmp_path: Path) -> None:
    stage, context = _stage(tmp_path, _GRANT, FakeRuntime(fail="impl", plugin_error=True))
    build = stage.result(context)
    failed = next(module for module in build.modules if not module.built)
    assert failed.reason == "Maven could not resolve the plugin org.example:p:1 or one of its dependencies."
    assert _MARKER not in failed.reason


def test_the_maven_config_setting_drops_the_mvn_files_of_the_copy(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, {**_GRANT, "java_build_maven_config": "drop"}, runtime)
    mvn = context.target_path / ".mvn"
    mvn.mkdir()
    for name in ("maven.config", "jvm.config", "extensions.xml", "wrapper.properties"):
        (mvn / name).write_text("x")
    build = stage.result(context)
    assert sorted(path.name for path in (build.workdir / "src" / ".mvn").iterdir()) == ["wrapper.properties"]
    assert "removed 3 file(s)" in build.message
    assert sorted(path.name for path in mvn.iterdir()) == ["extensions.xml", "jvm.config", "maven.config",
                                                           "wrapper.properties"]
    with pytest.raises(ForePassError):
        Configuration(raw={"java_build_maven_config": "strip"}).java_build_maven_config()


def test_the_target_build_finds_gradle_s_class_folder(tmp_path: Path) -> None:
    raw = {"java_build_command": "gradle classes", "java_build_image": "my-build:21"}
    stage, context = _stage(tmp_path, raw, FakeRuntime(gradle=True))
    build = stage.result(context)
    impl = next(module for module in build.modules if module.folder == "impl")
    assert impl.built and impl.classes.parts[-4:] == ("build", "classes", "java", "main")


def test_the_build_copy_keeps_source_folders_with_output_names(tmp_path: Path) -> None:
    root = tmp_path / "copy-source"
    for path in (
        "pom.xml",
        "target/classes/Old.class",
        "src/main/java/ex/build/Util.java",
        "src/main/java/ex/target/Tgt.java",
        "tools/out/Gen.java",
        "app/App.csproj",
        "app/bin/App.dll",
        "scripts/bin/run.sh",
        "web/node_modules/x/index.js",
        "lib/build.gradle",
        "lib/build/classes/Old.class",
    ):
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text("x")
    copy = tmp_path / "copy"
    shutil.copytree(root, copy, ignore=exclusions.build_copy_ignore(tmp_path / "out"))
    kept = sorted(path.relative_to(copy).as_posix() for path in copy.rglob("*") if path.is_file())
    assert kept == [
        "app/App.csproj",
        "lib/build.gradle",
        "pom.xml",
        "scripts/bin/run.sh",
        "src/main/java/ex/build/Util.java",
        "src/main/java/ex/target/Tgt.java",
        "tools/out/Gen.java",
    ]


def test_the_compile_runs_each_plugin_unless_the_setting_skips_them(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, {**_GRANT, "java_build_skip_plugins": True}, runtime)
    stage.result(context)
    compile_script = next(script for script in _scripts(runtime) if " compile " in script)
    assert all(f"-D{name}=true" in compile_script for name in jb.PLUGIN_SKIPS)
    assert not any("-Dspotless.skip" in script for script in _scripts(runtime) if " compile " not in script)
    kept = FakeRuntime()
    stage, context = _stage(tmp_path / "kept", _GRANT, kept)
    stage.result(context)
    assert not any(f"-D{name}=true" in script for script in _scripts(kept) for name in jb.PLUGIN_SKIPS)
    kept_compile = next(script for script in _scripts(kept) if " compile " in script)
    # The copy has no .git folder, so the git plugins get their fallback in every build.
    assert all(f"-D{item}" in kept_compile for item in jb.NO_GIT_PROPERTIES)
    assert f"-Dmaven.buildNumber.revisionOnScmFailure={'0' * 40}" in kept_compile
    with pytest.raises(ForePassError):
        Configuration(raw={"java_build_skip_plugins": "yes"}).java_build_skip_plugins()


def test_the_compile_copies_the_jars_of_the_image_s_repository_into_the_work_folder(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    stage.result(context)
    compile_script = next(script for script in _scripts(runtime) if " compile " in script)
    # The copy runs in the compile's container, after Maven writes each classpath file.
    assert compile_script.index("build-classpath") < compile_script.index("/work/deps")
    assert "/opt/forepass/m2/*) copy=" in compile_script
    # A copied entry is under the work folder, so a module's classpath keeps it.
    workdir = tmp_path / "copy" / "scratch" / "java-build"
    (workdir / "src").mkdir(parents=True)
    (workdir / "deps" / "opt" / "forepass" / "m2").mkdir(parents=True)
    (workdir / "deps" / "opt" / "forepass" / "m2" / "a.jar").write_text("jar")
    listing = workdir / "src" / "forepass-classpath.txt"
    listing.write_text("/work/m2/b.jar\n/work/deps/opt/forepass/m2/a.jar\n")
    (workdir / "m2").mkdir()
    (workdir / "m2" / "b.jar").write_text("jar")
    assert [path.name for path in jb._classpath(workdir, listing)] == ["b.jar", "a.jar"]


def test_a_module_that_maven_skipped_says_so(tmp_path: Path) -> None:
    stage, context = _stage(tmp_path, _GRANT, FakeRuntime(skipped="impl"))
    build = stage.result(context)
    impl = next(module for module in build.modules if module.folder == "impl")
    assert not impl.built and impl.reason == jb._SKIPPED_REASON


def test_files_that_target_code_links_outside_the_work_folder_are_not_read(tmp_path: Path) -> None:
    secret = tmp_path / "host-secret.txt"
    secret.write_text("host secret")
    workdir = tmp_path / "out" / "run-1" / "scratch" / jb.TOOL_ID
    (workdir / "logs").mkdir(parents=True)
    (workdir / "src" / "impl" / "target").mkdir(parents=True)
    (workdir / "logs" / "command.log").symlink_to(secret)
    (workdir / "logs" / "plain.log").write_text("plain")
    (workdir / "src" / "impl" / "target" / "classes").symlink_to(tmp_path)
    (workdir / "src" / "impl" / "forepass-classpath.txt.forepass").write_text("/work/deps/x.jar\n")
    (workdir / "deps").mkdir()
    (workdir / "deps" / "x.jar").symlink_to(secret)
    assert jb.read_inside(workdir / "logs" / "command.log") == ""
    assert jb.read_inside(workdir / "logs" / "plain.log") == "plain"
    modules = jb._command_modules(tmp_path / "target", workdir, "forepass-classpath.txt")
    assert [(module.folder, module.built, module.classpath) for module in modules] == []


def test_profiles_that_add_modules_keep_the_default_profiles_on(tmp_path: Path) -> None:
    root = tmp_path / "prof"
    root.mkdir()
    (root / "pom.xml").write_text(
        "<project><artifactId>p</artifactId><profiles>"
        "<profile><id>defaults</id><activation><activeByDefault>true</activeByDefault></activation></profile>"
        "<profile><id>more</id><modules><module>extra</module></modules></profile>"
        "<profile><id>other</id></profile></profiles></project>"
    )
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=root, layout=layout)
    assert jb._module_profiles(root, context) == ["defaults", "more"]
    (root / "pom.xml").write_text(
        "<project><artifactId>p</artifactId><profiles><profile><id>defaults</id><activation>"
        "<activeByDefault>true</activeByDefault></activation></profile></profiles></project>"
    )
    assert jb._module_profiles(root, context) == []


def test_a_failed_parent_pom_and_the_skip_setting_are_named(tmp_path: Path) -> None:
    runtime = FakeRuntime(fail="impl")
    original = runtime.run

    def run(args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        result = original(args, timeout=timeout)
        script = args[list(args).index("-c") + 1] if "-c" in args else ""
        if " compile " in script:
            log = next(Path(item.rsplit(":/work:rw", 1)[0]) for item in args if item.endswith(":/work:rw"))
            with (log / "logs" / "build-0.log").open("a") as handle:
                handle.write("[ERROR] Failed to execute goal x:y:1:apply (default) on project parent: boom\n")
        return result

    runtime.run = run
    stage, context = _stage(tmp_path, _GRANT, runtime)
    build = stage.result(context)
    assert ("The parent pom(s) failed first. The parent parent failed: Maven's goal x:y:1:apply failed. "
            in build.message)
    assert "boom" not in build.message
    assert "java_build_skip_plugins = true" in build.message


def test_the_compile_records_each_javac_call_and_each_module_keeps_its_own(tmp_path: Path) -> None:
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    stage.result(context)
    compile_script = next(script for script in _scripts(runtime) if " compile " in script)
    assert all(f"-D{item}" in compile_script for item in jb.RECORD_PROPERTIES)
    assert jb.parse_javac_record('"-d"\n"/work/src/a/target/classes"\n\n"-Xlint:all"\n') == [
        "-d", "/work/src/a/target/classes", "-Xlint:all",
    ]
    # plexus-compiler writes a backslash, a quote, and a line break with javac's escapes.
    escaped = '"-Xplugin:ErrorProne\\n  -Xep:A:OFF"\n"C:\\\\x"\n"say \\"hi\\""\n"a\\tb"\n'
    assert jb.parse_javac_record(escaped) == ["-Xplugin:ErrorProne\n  -Xep:A:OFF", "C:\\x", 'say "hi"', "a\tb"]
    workdir = tmp_path / "records" / "scratch" / "java-build"
    folder = workdir / "meta" / "javac"
    folder.mkdir(parents=True)
    (folder / "1.args").write_text(
        '"-d"\n"/work/src/a/target/classes/"\n"-classpath"\n"/opt/forepass/m2/x.jar"\n"/work/src/a/A.java"\n'
    )
    (folder / "2.args").write_text('"-d"\n"/work/src/a/target/test-classes"\n"/work/src/a/T.java"\n')
    (folder / "3.args").write_text('"-version"\n')
    records = jb._javac_records(workdir)
    assert set(records) == {"/work/src/a/target/classes", "/work/src/a/target/test-classes"}
    assert records["/work/src/a/target/classes"][0][3] == "/work/deps/opt/forepass/m2/x.jar"
    module = jb.JavaModule(folder="a", classes=workdir / "src" / "a" / "target" / "classes")
    recorded = jb._with_records(module, {"a": "/work/src/a/target/classes"}, records)
    assert len(recorded.javac) == 1 and recorded.javac[0][-1] == "/work/src/a/A.java"
    failed = jb.JavaModule(folder="a", classes=None, reason="no")
    assert jb._with_records(failed, {"a": "/work/src/a/target/classes"}, records).javac == ()
    assert jb._with_records(module, {}, records).javac == ()


def test_the_folders_of_a_module_that_did_not_compile_are_unchecked() -> None:
    from forepass.runners.code_security import java_build

    built = java_build.JavaModule(folder="api", classes=Path("/c"), sources=("api/src/main/java",))
    broken = java_build.JavaModule(folder="core", classes=None, sources=("core/src/main/java",),
                                   test_sources=("core/src/test/java",))
    bare = java_build.JavaModule(folder="tools", classes=None)
    root = java_build.JavaModule(folder="", classes=None)
    build = java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="",
                                 modules=(built, broken, bare))
    assert build.unbuilt_paths == frozenset({"core/src/main/java/", "core/src/test/java/", "tools/"})
    # A root module that names no source folder covers the whole target.
    assert root.paths == frozenset({"/"})


def test_listed_dependencies_read_the_output_of_dependency_list() -> None:
    # Real maven-dependency-plugin 3.11.0 output, with a classifier line added.
    text = (
        "The following files have been resolved:\n"
        "   commons-codec:commons-codec:jar:1.11:compile -- module org.apache.commons.codec [auto]\n"
        "   junit:junit:jar:4.12:test -- module junit (auto)\n"
        "   org.postgresql:postgresql:jar:42.2.0:runtime -- module postgresql (auto)\n"
        "   javax.servlet:javax.servlet-api:jar:3.1.0:provided -- module javax.servlet.api (auto)\n"
        "   io.netty:netty-transport-native-epoll:jar:linux-x86_64:4.1.100.Final:compile\n"
        "   none\n"
        "\n"
    )
    assert jb.listed_dependencies(text) == (
        ("commons-codec:commons-codec:1.11", "compile"),
        ("junit:junit:4.12", "test"),
        ("org.postgresql:postgresql:42.2.0", "runtime"),
        ("javax.servlet:javax.servlet-api:3.1.0", "provided"),
        ("io.netty:netty-transport-native-epoll:4.1.100.Final", "compile"),
    )


@pytest.mark.parametrize(
    ("release", "jdk"),
    [(None, 21), ("", 21), ("${java.version}", 21), ("1.8", 21), ("8", 21), ("17", 21), ("21", 21), ("22", 25),
     ("25", 25), ("26", None), ("27", None)],
)
def test_a_module_runs_on_the_oldest_jdk_that_covers_its_release(release: str | None, jdk: int | None) -> None:
    assert jb.jdk_for(release) == jdk


def test_a_run_over_all_modules_uses_the_newest_jdk_that_one_needs() -> None:
    def module(release: str | None) -> jb.JavaModule:
        return jb.JavaModule(folder="m", classes=None, release=release)

    assert jb.newest_jdk([]) == 21
    assert jb.newest_jdk([module("17"), module(None)]) == 21
    assert jb.newest_jdk([module("17"), module("25")]) == 25
    # A module newer than every JDK gives the newest one.
    assert jb.newest_jdk([module("27")]) == 25
    assert jb.jdk_env(25) == {"JAVA_HOME": "/opt/java/jdk25"} and jb.jdk_env(21) == {"JAVA_HOME": "/opt/java/openjdk"}


def test_a_maven_cause_names_only_a_coordinate_or_a_file_of_the_target(tmp_path: Path) -> None:
    (tmp_path / "api" / "src").mkdir(parents=True)
    (tmp_path / "api" / "src" / "A.java").write_text("class A {}\n")
    javac = f"[ERROR] /work/src/api/src/A.java:[3,9] cannot find symbol {_MARKER}"
    assert jb.maven_cause(javac, tmp_path) == "It did not compile: javac reports an error in api/src/A.java at line 3."
    # A file that the target lacks is not named.
    assert jb.maven_cause(javac.replace("A.java", f"{_MARKER}.java"), tmp_path) == "It did not compile."
    goal = f"[ERROR] Failed to execute goal org.ex:p:1.0:run (x) on project api: {_MARKER} went wrong"
    assert jb.maven_cause(goal) == "Maven's goal org.ex:p:1.0:run failed."
    assert jb.maven_cause(f"[ERROR] {_MARKER}") == ""


@pytest.mark.parametrize(
    ("raw", "optional"),
    [({}, True), ({"java_build_command": "mvn -o compile"}, False), ({"java_build_image": "my-build:21"}, False)],
)
def test_a_build_that_waits_for_the_user_is_optional_and_a_half_set_one_is_not(
    tmp_path: Path, raw: dict, optional: bool
) -> None:
    # A build with no grant waits for the user, so the run does not count it as incomplete. A build that names only
    # its command or only its image is set up wrongly, so it does (#503).
    stage, context = _stage(tmp_path, raw, FakeRuntime())
    result = jb.JavaBuildRunner(stage).run(context)
    assert result.status is base.RunnerStatus.SKIPPED and result.optional is optional
    assert base.incomplete(result) is not optional


def test_a_build_with_no_grant_waits_for_a_setting_and_a_grant_of_none_turns_it_off(tmp_path: Path) -> None:
    # With no grant, the build waits for a setting, which gives exit status 4. With a grant of "none", the user
    # disabled it, and each tool that reads class files is off by the same choice.
    stage, context = _stage(tmp_path, {}, FakeRuntime())
    waiting = jb.JavaBuildRunner(stage).run(context)
    assert waiting.optional and not waiting.declined and base.awaits_setting(waiting)
    stage, context = _stage(tmp_path / "none", {"network": {"maven": "none"}}, FakeRuntime())
    off = jb.JavaBuildRunner(stage).run(context)
    assert off.optional and off.declined and not base.awaits_setting(off)
    tool = base.RunnerResult(tool_id="spotbugs", status=base.RunnerStatus.SKIPPED, sarif=None)
    assert base.from_build(tool, stage.result(context)).declined


def test_the_setting_java_build_false_disables_the_build_and_its_tools(tmp_path: Path) -> None:
    # With the grant set, the written false still wins, and the skip gives no exit status 4 (#518).
    runtime = FakeRuntime()
    stage, context = _stage(tmp_path, {**_GRANT, "java_build": False}, runtime)
    result = jb.JavaBuildRunner(stage).run(context)
    assert result.declined and not base.awaits_setting(result) and "java_build = false" in result.message
    assert runtime.calls == []
