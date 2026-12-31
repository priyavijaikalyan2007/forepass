# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: be250688-7796-49f3-a067-a554c0332a72
# Created: 2026

# COMPONENT: ForePassGradleBuildTests
# PURPOSE: Tests ForePass's own Gradle build on planted targets, with a fake container runtime.
# RELATES: [[ForePassGradleBuild]] [[ForePassJavaBuild]]
# FLOW: pytest -> planted Gradle builds -> JavaBuildStage with a fake runtime that acts on the mounts -> modules
# SECURITY: Writes only under pytest's temporary folder. No container runs, and nothing downloads.

import hashlib
import io
import zipfile
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, scan_scope
from forepass.runners.code_security import gradle_build as gb
from forepass.runners.code_security import java_build as jb

_LOCK = tool_lock.loads(
    '[tools.java-build]\nversion = "3.10.3"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/java-build:3.10.3-jdk17-jdk25"\n'
)
_GRANT = {"network": {"gradle": "resolve"}}
_CURRENT = "EA96F38569C044AAEF7FCF732887F479B0B9771A"
_PREVIOUS = "1BD97A6A154E7810EE0BC832E2F38302C8075E3D"
_SUBKEY = "F3FF33E96F18AA62DD580F9651FBF517CE6D6B80"
# 10 December 2026, and fourteen days later, when the tests run.
_SIGNED = 1796910504
_NOW = _SIGNED + 14 * 86400


def _zip(version: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"gradle-{version}/bin/gradle", "#!/bin/sh\n")
        archive.writestr(f"gradle-{version}/lib/gradle-launcher.jar", "jar")
    return buffer.getvalue()


def _status(primary: str = _CURRENT, signed: int = _SIGNED, digest: str = "a" * 64, actual: str = "") -> str:
    revoked = "[GNUPG:] REVKEYSIG E2F38302C8075E3D Gradle Inc.\n" if primary == _PREVIOUS else ""
    good = "" if revoked else "[GNUPG:] GOODSIG 51FBF517CE6D6B80 Gradle Inc.\n"
    return (
        f"@@sha256 {digest} {actual or digest}\n[GNUPG:] NEWSIG\n{revoked}{good}"
        f"[GNUPG:] VALIDSIG {_SUBKEY} 2026-12-10 {signed} 0 4 0 1 10 00 {primary}\n"
    )


class FakeGradle:
    """Acts out each Gradle container call on the folders that the call mounts."""

    def __init__(self, *, status: str | None = None, export: bool = True, image_present: bool = True) -> None:
        self.calls: list[list[str]] = []
        self.status = status
        self.export = export
        self.image_present = image_present

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        argv = list(args)
        self.calls.append(argv)
        if not self.image_present:
            missing = "Unable to find image 'forepass/java-build:3.10.3-jdk17-jdk25' locally"
            return process.CommandResult(125, "", missing)
        script = argv[argv.index("-c") + 1]
        mounts = {item.split(":")[-2]: Path(item.split(":")[0]) for item in argv if item.count(":") >= 2
                  and item.endswith((":rw", ":ro"))}
        if "services.gradle.org" in script:
            version = argv[-1]
            folder = mounts["/dists"] / version
            folder.mkdir(parents=True)
            data = _zip(version)
            file = f"gradle-{version}-bin.zip"
            (folder / file).write_bytes(data)
            (folder / f"{file}.sha256").write_text(hashlib.sha256(data).hexdigest())
            (folder / f"{file}.asc").write_text("signature")
            return process.CommandResult(0, "", "")
        if "@@sha256" in script:
            version = argv[-1]
            data = (mounts["/dists"] / version / f"gradle-{version}-bin.zip").read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            return process.CommandResult(0, self.status if self.status is not None else _status(digest=digest), "")
        work = mounts["/work"]
        if "forepassResolve" in script:
            # Target code in the resolve step writes a stray export, which the build step must not count.
            stray = work / "meta" / "gradle-0" / "export"
            stray.mkdir(parents=True, exist_ok=True)
            (stray / "stray.txt").write_text("project\t:stray\t/work/src/stray\n")
            return process.CommandResult(0, "@@exit 0\n", "")
        if "forepassExport" in script and self.export:
            self._build(work)
        if "forepassExport" in script and not self.export:
            (work / "logs" / "gradle-build-0.log").write_text(
                "FAILURE: Build failed with an exception.\n\n* What went wrong:\nA problem occurred configuring"
                " root project 'demo'.\n> Plugin [id: 'org.example.missing'] was not found\n\n* Try:\n"
            )
        return process.CommandResult(0, "@@exit 1\n", "")

    def _build(self, work: Path) -> None:
        meta = work / "meta" / "gradle-0"
        (meta / "export").mkdir(parents=True)
        (meta / "compiled").mkdir(parents=True)
        (work / "meta" / "javac").mkdir(parents=True, exist_ok=True)
        jar = work / "gh" / "caches" / "modules-2" / "files-2.1" / "org.yaml" / "snakeyaml" / "1.28" / "ab"
        jar.mkdir(parents=True)
        (jar / "snakeyaml-1.28.jar").write_text("jar")
        jsr = work / "gh" / "caches" / "modules-2" / "files-2.1" / "com.google.code.findbugs" / "jsr305" / "3" / "cd"
        jsr.mkdir(parents=True)
        (jsr / "jsr305-3.jar").write_text("jar")
        cache = "/work/gh/caches/modules-2/files-2.1"
        yaml = f"{cache}/org.yaml/snakeyaml/1.28/ab/snakeyaml-1.28.jar"
        jsr305 = f"{cache}/com.google.code.findbugs/jsr305/3/cd/jsr305-3.jar"
        for folder in ("app/build/classes/java/main", "app/build/classes/java/test", "lib/build/classes/java/main",
                       "broken/build/classes/java/main", "app/build/resources/main"):
            (work / "src" / folder).mkdir(parents=True, exist_ok=True)
        (meta / "export" / "app.txt").write_text("\n".join([
            "project\t:app\t/work/src/app",
            "source\tmain\t/work/src/app/src/main/java",
            "source\ttest\t/work/src/app/src/test/java",
            "resources\tmain\t/work/src/app/build/resources/main",
            "compile\tmain\t/work/src/app/build/classes/java/main",
            "compile\ttest\t/work/src/app/build/classes/java/test",
            "release\t17\t17",
            "request\t17",
            f"dep\tmain\tcompile\tcom.google.code.findbugs:jsr305:3\t{jsr305}",
            f"dep\tmain\tcompile\torg.yaml:snakeyaml:1.28\t{yaml}",
            f"dep\tmain\truntime\torg.yaml:snakeyaml:1.28\t{yaml}",
            "cp\tmain\tcompile\t/work/src/lib/build/classes/java/main",
            f"cp\tmain\tcompile\t{jsr305}",
            f"cp\tmain\tcompile\t{yaml}",
            "cp\ttest\truntime\t/work/src/app/build/classes/java/main",
            "cp\ttest\truntime\t/work/src/app/build/resources/main",
            "cp\ttest\truntime\t/etc/passwd",
            "pitest\ttargetTests\tdemo.*Test",
            "pitest\ttimeoutConstInMillis\t5000",
        ]) + "\n")
        (meta / "export" / "lib.txt").write_text(
            "project\t:lib\t/work/src/lib\nsource\tmain\t/work/src/lib/src/main/java\n"
            "compile\tmain\t/work/src/lib/build/classes/java/main\nrelease\t11\t11\nrequest\t\n"
        )
        (meta / "export" / "broken.txt").write_text(
            "project\t:broken\t/work/src/broken\nsource\tmain\t/work/src/broken/src/main/java\n"
            "compile\tmain\t/work/src/broken/build/classes/java/main\nrelease\t\t21\nrequest\t\n"
        )
        (meta / "export" / "newer.txt").write_text(
            "project\t:newer\t/work/src/newer\nsource\tmain\t/work/src/newer/src/main/java\n"
            "compile\tmain\t/work/src/newer/build/classes/java/main\nrelease\t27\t27\nrequest\t27\n"
        )
        (meta / "export" / "outside.txt").write_text("project\t:outside\t/etc\nsource\tmain\t/etc\n")
        (meta / "compiled" / "a.txt").write_text("/work/src/app/build/classes/java/main\n")
        (meta / "compiled" / "b.txt").write_text("/work/src/app/build/classes/java/test\n")
        (meta / "compiled" / "c.txt").write_text("/work/src/lib/build/classes/java/main\n")
        (work / "meta" / "javac" / "gradle1.args").write_text(
            '"-d"\n"/work/src/app/build/classes/java/main"\n"-proc:none"\n"--release"\n"17"\n'
            '"/work/src/app/src/main/java/demo/App.java"\n'
        )
        (work / "logs" / "gradle-build-0.log").write_text(
            "> Task :broken:compileJava FAILED\n"
            "/work/src/broken/src/main/java/demo/Broken.java:4: error: incompatible types: String cannot be"
            " converted to int\n1 error\n\n"
            "* What went wrong:\nExecution failed for task ':broken:compileJava'.\n"
            "> Compilation failed; see the compiler output below.\n"
        )


def _target(tmp_path: Path, wrapper: str = "9.9.4", extra: dict[str, str] | None = None) -> Path:
    root = tmp_path / "target"
    files = {
        "settings.gradle": "include 'app', 'lib', 'broken', 'newer'\n",
        "app/build.gradle": "plugins { id 'java' }\n",
        "lib/build.gradle.kts": "plugins { `java-library` }\n",
        "app/src/main/java/demo/App.java": "package demo;\npublic class App {}\n",
        "app/src/test/java/demo/AppTest.java": "package demo;\npublic class AppTest {}\n",
        "lib/src/main/java/demo/Lib.java": "package demo;\npublic class Lib {}\n",
        "broken/src/main/java/demo/Broken.java": "package demo;\npublic class Broken {}\n",
        "newer/src/main/java/demo/Newer.java": "package demo;\npublic class Newer {}\n",
        "gradle/gradle-daemon-jvm.properties": "toolchainVersion=27\n",
    }
    if wrapper:
        files[gb.WRAPPER_PROPERTIES] = (
            "distributionBase=GRADLE_USER_HOME\n"
            f"distributionUrl=https\\://services.gradle.org/distributions/gradle-{wrapper}-bin.zip\n"
        )
    files.update(extra or {})
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    return root


def _stage(tmp_path: Path, raw: dict, runtime: FakeGradle, **kwargs: object) -> tuple[jb.JavaBuildStage,
                                                                                         base.RunnerContext]:
    stage = jb.JavaBuildStage(lock=_LOCK, config=Configuration(raw={"min_tool_age_days": 0, **raw}),
                              command_runner=runtime)
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return stage, base.RunnerContext(target_path=_target(tmp_path, **kwargs), layout=layout)


def _scripts(runtime: FakeGradle) -> list[str]:
    return [call[call.index("-c") + 1] for call in runtime.calls if "-c" in call]


# The wrapper and the release.


def test_the_release_comes_from_the_wrapper_and_its_pinned_sha256(tmp_path: Path) -> None:
    folder = tmp_path / "build"
    (folder / "gradle" / "wrapper").mkdir(parents=True)
    properties = folder / gb.WRAPPER_PROPERTIES
    properties.write_text(
        "# comment\ndistributionUrl=https\\://services.gradle.org/distributions/gradle-8.14.9-bin.zip\n"
        f"distributionSha256Sum={'A' * 64}\n"
    )
    assert gb.wanted(folder, None) == gb.Wanted("8.14.9", sha256="a" * 64)
    properties.write_text(
        "distributionUrl=https\\://example.org/mirror/gradle-9.9.4-all.zip\n" f"distributionSha256Sum={'b' * 64}\n"
    )
    # ForePass downloads the bin release from services.gradle.org, so the pin of an all release does not apply.
    assert gb.wanted(folder, None) == gb.Wanted("9.9.4")
    assert gb.wanted(folder, "8.14.9") == gb.Wanted("8.14.9")


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("https\\://services.gradle.org/distributions/gradle-9.0-rc-1-bin.zip", "not a final release"),
        ("https\\://services.gradle.org/distributions/gradle-8.4-bin.zip", "cannot run on Java 21"),
        ("https\\://example.org/custom-distribution.zip", "names no Gradle release"),
    ],
)
def test_a_release_that_forepass_cannot_use_gives_a_reason(tmp_path: Path, url: str, reason: str) -> None:
    (tmp_path / "gradle" / "wrapper").mkdir(parents=True)
    (tmp_path / gb.WRAPPER_PROPERTIES).write_text(f"distributionUrl={url}\n")
    wanted = gb.wanted(tmp_path, None)
    assert wanted.version is None and reason in wanted.reason
    assert "java_build_gradle_version" in wanted.reason


def test_a_build_with_no_wrapper_names_the_setting(tmp_path: Path) -> None:
    wanted = gb.wanted(tmp_path, None)
    assert wanted.version is None and "java_build_gradle_version" in wanted.reason
    assert gb.wanted(tmp_path, "9.9.4").version == "9.9.4"


def test_java_properties_read_escapes_and_separators() -> None:
    assert gb.java_properties("a\\:b=c\\:d\n! note\n# note\nkey: value\nplain value\n") == {
        "a:b": "c:d", "key": "value", "plain": "value"}


def test_the_setting_takes_final_releases_only() -> None:
    assert Configuration(raw={"java_build_gradle_version": "8.14.9"}).java_build_gradle_version() == "8.14.9"
    assert Configuration(raw={}).java_build_gradle_version() is None
    for value in ("9.0-rc-1", "latest", 9, "../9.9.4"):
        with pytest.raises(ForePassError):
            Configuration(raw={"java_build_gradle_version": value}).java_build_gradle_version()


# The checks of a downloaded release.


def test_a_release_signed_by_the_current_key_passes() -> None:
    assert gb.signature_problem(_status(), "9.9.4", None, now=_NOW, min_age_days=7) == ""


def test_the_previous_key_counts_only_before_its_revocation() -> None:
    before = _status(primary=_PREVIOUS, signed=1764856174)
    assert gb.signature_problem(before, "8.6", None, now=_NOW, min_age_days=7) == ""
    after = _status(primary=_PREVIOUS, signed=gb.SIGNING_KEYS[_PREVIOUS] + 1)
    assert "after Gradle revoked it" in gb.signature_problem(after, "8.6", None, now=_NOW, min_age_days=7)


@pytest.mark.parametrize(
    ("status", "pinned", "reason"),
    [
        (_status(primary="0" * 40), None, "not one of Gradle's release keys"),
        (_status(digest="a" * 64, actual="b" * 64), None, "services.gradle.org publishes"),
        (_status(), "c" * 64, "distributionSha256Sum"),
        ("@@sha256 " + "a" * 64 + " " + "a" * 64 + "\n[GNUPG:] BADSIG 51FBF517CE6D6B80 Gradle\n", None,
         "no valid PGP signature"),
        ("@@sha256 " + "a" * 64 + " " + "a" * 64 + "\n", None, "no valid PGP signature"),
        ("", None, "services.gradle.org publishes"),
    ],
)
def test_a_release_that_fails_a_check_gives_the_reason(status: str, pinned: str | None, reason: str) -> None:
    assert reason in gb.signature_problem(status, "9.9.4", pinned, now=_NOW, min_age_days=7)


def test_the_seven_day_rule_holds_for_the_wrapper_s_release() -> None:
    problem = gb.signature_problem(_status(), "9.9.4", None, now=_SIGNED + 3 * 86400, min_age_days=7)
    assert "signed 3 day(s) ago" in problem and "asks for 7" in problem


def test_extract_refuses_an_entry_outside_the_release_folder(tmp_path: Path) -> None:
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as opened:
        opened.writestr("gradle-9.9.4/bin/gradle", "x")
        opened.writestr("elsewhere/evil", "x")
    assert not gb.extract(archive, tmp_path / "out", "9.9.4")
    assert not (tmp_path / "out").exists()
    good = tmp_path / "good.zip"
    good.write_bytes(_zip("9.9.4"))
    assert gb.extract(good, tmp_path / "out", "9.9.4")
    assert (tmp_path / "out" / "gradle-9.9.4" / "bin" / "gradle").is_file()


# The Gradle builds of a target.


def test_roots_are_the_top_most_gradle_folders(tmp_path: Path) -> None:
    for path in ("settings.gradle.kts", "app/build.gradle.kts", "buildSrc/build.gradle.kts",
                 "tools/standalone/build.gradle", "tools/standalone/sub/build.gradle", "node_modules/x/build.gradle",
                 "skipped/settings.gradle"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text("")
    assert gb.roots(tmp_path, scan_scope.ScanScope()) == [""]
    (tmp_path / "settings.gradle.kts").unlink()
    (tmp_path / "app" / "build.gradle.kts").unlink()
    (tmp_path / "buildSrc" / "build.gradle.kts").unlink()
    assert gb.roots(tmp_path, scan_scope.ScanScope()) == ["skipped", "tools/standalone"]


def test_build_files_skip_gradle_s_output_folder_and_unread_builds_are_named(tmp_path: Path) -> None:
    for path in ("settings.gradle", "build.gradle", "app/build.gradle", "app/build/tmp/build.gradle",
                 "other/settings.gradle.kts", "other/x/build.gradle.kts"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text("")
    files = gb.build_files(tmp_path, scan_scope.ScanScope())
    assert files == ["app/build.gradle", "build.gradle", "other/settings.gradle.kts", "other/x/build.gradle.kts",
                     "settings.gradle"]
    assert gb.unread_files(tmp_path, scan_scope.ScanScope(), files, [""]) == ()
    assert gb.unread_files(tmp_path, scan_scope.ScanScope(), files, []) == tuple(files)


def test_dependencies_take_a_maven_scope_from_their_classpaths() -> None:
    export = gb.parse_export(
        "project\t:a\t/work/src/a\n"
        "dep\tmain\tcompile\tg:both:1\t/x\ndep\tmain\truntime\tg:both:1\t/x\n"
        "dep\tmain\tcompile\tg:only-compile:1\t/x\ndep\tmain\truntime\tg:only-runtime:1\t/x\n"
        "dep\ttest\truntime\tg:test:1\t/x\ndep\ttest\tcompile\tg:both:1\t/x\n"
        "dep\tintegrationTest\truntime\tg:integration:1\t/x\ndep\ttestFixtures\tcompile\tg:fixture:1\t/x\n"
    )
    assert gb.dependencies_of(export) == (
        ("g:both:1", "compile"), ("g:only-compile:1", "provided"), ("g:only-runtime:1", "runtime"),
        ("g:test:1", "test"), ("g:integration:1", "test"), ("g:fixture:1", "test"),
    )


def test_what_went_wrong_reads_gradle_s_first_reason() -> None:
    log = "x\n* What went wrong:\nA problem occurred.\n> Could not resolve project ':plugins'.\n\n* Try:\n"
    assert gb.what_went_wrong(log) == "Gradle could not resolve a dependency."
    # A reason that ForePass does not know is not repeated, since it can quote the target (#513).
    unknown = "* What went wrong:\nPRIVATE-MARKER-2290\n"
    assert "PRIVATE" not in gb.what_went_wrong(unknown) and "Run the build yourself" in gb.what_went_wrong(unknown)
    assert gb.what_went_wrong("BUILD SUCCESSFUL\n") == ""


# The stage.


def test_the_gradle_build_gives_modules_with_scopes_classpaths_and_reasons(tmp_path: Path) -> None:
    runtime = FakeGradle()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    build = stage.result(context)
    modules = {module.folder: module for module in build.modules}
    assert sorted(modules) == ["app", "broken", "lib", "newer"]
    app = modules["app"]
    assert app.built and app.release == "17" and app.test_classes is not None
    assert app.dependencies == (("com.google.code.findbugs:jsr305:3", "provided"), ("org.yaml:snakeyaml:1.28",
                                                                                     "compile"))
    names = [path.relative_to(build.workdir).as_posix() for path in app.classpath]
    # The module's own class folders are not on its classpath, and a path outside the work folder is dropped. Its
    # own resources come first, as in Gradle's test task.
    assert names[0] == "src/app/build/resources/main" and "src/lib/build/classes/java/main" in names
    assert "src/app/build/classes/java/main" not in names
    assert not any("app/build/classes" in name for name in names) and not any("passwd" in name for name in names)
    assert app.pitest == (("targetTests", ("demo.*Test",)), ("timeoutConstant", ("5000",)))
    assert len(app.javac) == 1 and app.javac[0][:2] == ("-d", "/work/src/app/build/classes/java/main")
    assert modules["lib"].built and modules["lib"].release == "11"
    assert not modules["broken"].built
    # javac's message can quote the target, so the reason names only the file and the line (#513).
    assert modules["broken"].reason == (
        "It did not compile: javac reports an error in broken/src/main/java/demo/Broken.java at line 4."
    )
    assert modules["newer"].reason == (
        "It asks for Java 27, and the newest JDK of ForePass's build is 25, so it did not compile."
    )
    assert build.status is base.RunnerStatus.RAN and build.gradle_read == ("",)
    assert "the download step of 1 Gradle build(s)" in build.message and "Gradle 9.9.4 ran" in build.message
    assert "Spotless" not in build.message and "compile.." not in build.message
    jar = next(path for path in app.classpath if path.name == "snakeyaml-1.28.jar")
    assert build.coordinates_of(jar) == "org.yaml:snakeyaml:1.28"
    assert build.jar_of("org.yaml:snakeyaml:1.28") == jar.resolve()
    assert ("app", app.dependencies) in build.listed


def test_each_step_runs_in_its_own_container_with_the_right_network(tmp_path: Path) -> None:
    runtime = FakeGradle()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    stage.result(context)
    by_step = {}
    for call in runtime.calls:
        script = call[call.index("-c") + 1]
        step = next(name for name, marker in (("download", "services.gradle.org"), ("verify", "@@sha256"),
                                              ("repository", "git init"), ("resolve", "forepassResolve"),
                                              ("build", "forepassExport"))
                    if marker in script)
        by_step[step] = call
    order = [next(iter(name for name, call in by_step.items() if call is item), None) for item in runtime.calls]
    assert order.index("repository") < order.index("resolve")
    assert by_step["repository"][by_step["repository"].index("--network") + 1] == "none"
    assert "GIT_CONFIG_GLOBAL=/dev/null" in by_step["repository"] and "git add -A" in " ".join(by_step["repository"])
    assert "--network" not in by_step["download"]
    assert not any(item.endswith(":/work:rw") for item in by_step["download"] + by_step["verify"])
    assert by_step["verify"][by_step["verify"].index("--network") + 1] == "none"
    assert any(item.endswith(":/dists:ro") for item in by_step["verify"])
    assert "--network" not in by_step["resolve"]
    assert by_step["build"][by_step["build"].index("--network") + 1] == "none"
    for step in ("resolve", "build"):
        script = by_step[step][by_step[step].index("-c") + 1]
        assert "gradlew" not in script and "/opt/forepass-gradle/gradle-9.9.4/bin/gradle" in script
        assert "--no-scan" in script and "auto-download=false" in script and "-g /work/gh" in script
        assert any(item.endswith(":/opt/forepass-gradle:ro") for item in by_step[step])
        # The daemon JVM file asks for JDK 27, and Gradle 9.9.4 can use JDK 25, so Gradle runs on JDK 25.
        assert "JAVA_HOME=/opt/java/jdk25" in by_step[step] and "FOREPASS_JDKS=17 21 25" in by_step[step]
        assert "installations.paths=/opt/java/jdk17,/opt/java/openjdk,/opt/java/jdk25" in script
        assert "auto-detect=false" in script
        assert "GIT_CONFIG_VALUE_0=*" in by_step[step]
    assert "--offline" in by_step["build"][by_step["build"].index("-c") + 1]
    assert "--offline" not in by_step["resolve"][by_step["resolve"].index("-c") + 1]


def test_the_copy_drops_the_daemon_jvm_file_and_the_target_keeps_it(tmp_path: Path) -> None:
    stage, context = _stage(tmp_path, _GRANT, FakeGradle())
    build = stage.result(context)
    assert not (build.workdir / "src" / gb.DAEMON_JVM_PROPERTIES).exists()
    assert (context.target_path / gb.DAEMON_JVM_PROPERTIES).is_file()
    assert "ran on JDK 25, and its gradle/gradle-daemon-jvm.properties, which names JDK 27" in build.message


def test_a_release_in_the_cache_is_checked_again_and_not_downloaded(tmp_path: Path) -> None:
    runtime = FakeGradle()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    stage.result(context)
    stage.cleanup()
    again = FakeGradle(status=_status(primary="0" * 40))
    stage = jb.JavaBuildStage(lock=_LOCK, config=Configuration(raw={"min_tool_age_days": 0, **_GRANT}),
                              command_runner=again)
    build = stage.result(context)
    scripts = _scripts(again)
    assert not any("services.gradle.org" in script for script in scripts)
    assert any("@@sha256" in script for script in scripts)
    assert not any("forepassResolve" in script for script in scripts)
    assert "not one of Gradle's release keys" in build.message and build.gradle_read == ()


def test_a_release_younger_than_the_floor_does_not_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = FakeGradle()
    stage = jb.JavaBuildStage(lock=_LOCK, config=Configuration(raw=_GRANT), command_runner=runtime)
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=_target(tmp_path), layout=layout)
    monkeypatch.setattr(gb.time, "time", lambda: _SIGNED + 86400)
    build = stage.result(context)
    assert "the seven-day rule asks for 7" in build.message
    assert not any("forepassResolve" in script for script in _scripts(runtime))


def test_a_build_that_writes_no_project_names_gradle_s_reason(tmp_path: Path) -> None:
    stage, context = _stage(tmp_path, _GRANT, FakeGradle(export=False))
    build = stage.result(context)
    assert build.status is base.RunnerStatus.FAILED and build.gradle_read == ()
    assert "wrote no project: Gradle did not find a plugin that the build names." in build.message
    assert "org.example.missing" not in build.message


def test_a_build_with_no_wrapper_does_not_run_and_names_the_setting(tmp_path: Path) -> None:
    runtime = FakeGradle()
    stage, context = _stage(tmp_path, _GRANT, runtime, wrapper="")
    build = stage.result(context)
    assert "java_build_gradle_version" in build.message and not runtime.calls
    named = FakeGradle()
    stage, context = _stage(tmp_path / "named", {**_GRANT, "java_build_gradle_version": "8.14.9"}, named, wrapper="")
    build = stage.result(context)
    assert "Gradle 8.14.9 ran" in build.message


def test_without_the_grant_the_gradle_build_does_not_run(tmp_path: Path) -> None:
    runtime = FakeGradle()
    stage, context = _stage(tmp_path, {}, runtime)
    build = stage.result(context)
    assert build.status is base.RunnerStatus.SKIPPED and not runtime.calls
    assert 'gradle = "resolve"' in build.message and "maven" not in build.message


def test_a_missing_image_stops_the_stage(tmp_path: Path) -> None:
    stage, context = _stage(tmp_path, _GRANT, FakeGradle(image_present=False))
    build = stage.result(context)
    assert build.status is base.RunnerStatus.SKIPPED and "containers/java-build/build.sh" in build.message


def test_a_finding_of_a_module_names_its_build_file(tmp_path: Path) -> None:
    for path in ("pom.xml", "a/build.gradle.kts", "settings.gradle", "b/c/Readme.md", "m/pom.xml"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text("")
    assert jb.module_build_file(tmp_path, "a") == "a/build.gradle.kts"
    assert jb.module_build_file(tmp_path, "m") == "m/pom.xml"
    # A Gradle project with no build file of its own names the nearest one above it.
    (tmp_path / "pom.xml").unlink()
    assert jb.module_build_file(tmp_path, "b/c") == "settings.gradle"
    assert jb.module_build_file(tmp_path / "a", "") == "build.gradle.kts"


def test_failed_tasks_give_the_deepest_cause_once_each() -> None:
    log = (
        "* What went wrong:\nExecution failed for task ':core:jar' (registered by plugin class 'JavaPlugin').\n"
        "> Could not copy MANIFEST.MF to '/work/src/core/build/tmp/jar/MANIFEST.MF'.\n"
        "   > A problem occurred starting process 'command 'git''\n\n* Try:\n"
        "* What went wrong:\nExecution failed for task ':tests:compileJava'.\n> Compiler initialization failed\n"
        "    error: release version 25 not supported\n\n"
        "Execution failed for task ':core:jar'.\n"
    )
    assert gb.failed_tasks(log) == [
        (":core:jar", "A process that the build starts did not start."),
        (":tests:compileJava", "The JDK does not support the Java release that the build asks for."),
    ]


def test_a_skipped_compile_task_is_named(tmp_path: Path) -> None:
    class _Skipping(FakeGradle):
        def _build(self, work: Path) -> None:
            super()._build(work)
            skipped = work / "meta" / "gradle-0" / "skipped"
            skipped.mkdir(parents=True)
            (skipped / "a.txt").write_text(":app:compileJdk25Java\t25\n")
            (skipped / "b.txt").write_text(":lib:compileOdd\t\n")

    stage, context = _stage(tmp_path, _GRANT, _Skipping())
    build = stage.result(context)
    assert "skipped 2 compile task(s) in / that need a JDK that the image does not hold" in build.message
    assert "The task :app:compileJdk25Java asks for Java 25." in build.message
    assert "ForePass could not tell the JDK of :lib:compileOdd." in build.message


def test_an_unresolved_classpath_is_named_and_its_dependencies_are_not_complete(tmp_path: Path) -> None:
    class _Partial(FakeGradle):
        def _build(self, work: Path) -> None:
            super()._build(work)
            with (work / "meta" / "gradle-0" / "export" / "lib.txt").open("a") as export:
                export.write("unresolved\tmain\truntime\nunresolved\tintegrationTest\tcompile\n")

    stage, context = _stage(tmp_path, _GRANT, _Partial())
    build = stage.result(context)
    assert build.unresolved == (("lib", ("main runtime", "integrationTest compile")),)
    lib = next(module for module in build.modules if module.folder == "lib")
    assert lib.built and not lib.classpath_known
    assert "could not resolve 2 classpath(s) of 1 project(s) in /" in build.message
    assert "The project /lib lacks main runtime, integrationTest compile." in build.message


def test_a_project_with_no_java_file_is_no_module(tmp_path: Path) -> None:
    class _Models(FakeGradle):
        def _build(self, work: Path) -> None:
            super()._build(work)
            (work / "src" / "models" / "model").mkdir(parents=True)
            (work / "src" / "models" / "model" / "main.smithy").write_text("namespace demo\n")
            (work / "meta" / "gradle-0" / "export" / "models.txt").write_text(
                "project\t:models\t/work/src/models\nsource\tmain\t/work/src/models/model\n"
                "compile\tmain\t/work/src/models/build/classes/java/main\n"
            )

    stage, context = _stage(tmp_path, _GRANT, _Models())
    build = stage.result(context)
    assert "models" not in {module.folder for module in build.modules}
    assert "models" in dict(build.listed)


def test_both_names_of_the_daemon_jvm_file_are_dropped(tmp_path: Path) -> None:
    stage, context = _stage(tmp_path, _GRANT, FakeGradle(),
                            extra={"gradle/daemon-jvm.properties": "toolchainVersion=27\n"})
    build = stage.result(context)
    assert not any((build.workdir / "src" / name).exists() for name in gb.DAEMON_JVM_FILES)
    assert "its gradle/daemon-jvm.properties" in build.message


def test_the_reason_of_an_unresolved_classpath_is_the_first_line_that_gradle_gave() -> None:
    log = (
        "> Task :a:forepassExport\n"
        "@@forepass unresolved :jupiter-tests templates compile: Cannot find a Java installation matching:"
        " {languageVersion=25}.\nThe value of this property is derived from:\n"
        "@@forepass unresolved :jupiter-tests templates runtime: other\n"
    )
    assert gb.unresolved_reason(log) == (
        ":jupiter-tests templates compile, The image holds no JDK that the build asks for"
    )
    assert gb.unresolved_reason("no such line\n") == ""


@pytest.mark.parametrize(
    ("version", "jdks"),
    [("8.6", (17, 21)), ("9.0.0", (17, 21)), ("9.1", (17, 21, 25)), ("9.1.0", (17, 21, 25)), ("9.9.4", (17, 21, 25))],
)
def test_gradle_uses_jdk_25_from_9_1_0_on(version: str, jdks: tuple[int, ...]) -> None:
    assert gb.usable_jdks(version) == jdks


@pytest.mark.parametrize(
    ("asked", "jdks", "runtime"),
    [(None, (21, 25), 21), (17, (21, 25), 21), (21, (21, 25), 21), (22, (21, 25), 25), (27, (21, 25), 25),
     (25, (21,), 21)],
)
def test_gradle_runs_on_jdk_25_only_when_the_daemon_file_asks_for_more_than_21(
    asked: int | None, jdks: tuple[int, ...], runtime: int
) -> None:
    assert gb.gradle_jdk(asked, jdks) == runtime


def test_the_daemon_file_s_toolchain_version_is_read_and_a_link_is_not(tmp_path: Path) -> None:
    file = tmp_path / "gradle-daemon-jvm.properties"
    file.write_text("#generated\ntoolchainUrl.LINUX.X86_64=https\\://example.org\ntoolchainVersion=27\n")
    assert gb.daemon_jdk(file) == 27
    link = tmp_path / "link.properties"
    link.symlink_to(file)
    assert gb.daemon_jdk(link) is None
    (tmp_path / "none.properties").write_text("toolchainVendor=ADOPTIUM\n")
    assert gb.daemon_jdk(tmp_path / "none.properties") is None


def test_a_java_25_project_on_an_older_gradle_names_the_gradle_release(tmp_path: Path) -> None:
    export = gb.parse_export(
        "project\t:newer\t/work/src/newer\nsource\tmain\t/work/src/newer/src/main/java\n"
        "compile\tmain\t/work/src/newer/build/classes/java/main\nrelease\t25\t25\nrequest\t25\n"
    )
    source = tmp_path / "src" / "newer" / "src" / "main" / "java"
    source.mkdir(parents=True)
    (source / "Newer.java").write_text("class Newer {}\n")
    module = gb.module_of(tmp_path, export, set(), {}, newest=21, version="8.6")
    assert module is not None and module.reason == (
        "It asks for Java 25. Gradle compiles for Java 25 from 9.1.0 on, and the build uses Gradle 8.6, so it did not"
        " compile."
    )


def test_a_task_that_asks_for_a_newer_jdk_and_keeps_its_release_is_named(tmp_path: Path) -> None:
    class _Newer(FakeGradle):
        def _build(self, work: Path) -> None:
            super()._build(work)
            newer = work / "meta" / "gradle-0" / "newer"
            newer.mkdir(parents=True)
            (newer / "task1.txt").write_text(":app:compileJava\t27\t25\n")
            (newer / "task2.txt").write_text(":app:generateNodes\t27\t25\n")

    stage, context = _stage(tmp_path, _GRANT, _Newer())
    build = stage.result(context)
    assert (
        "2 task(s) in / ask for a JDK newer than the image's JDK 25. They ran on JDK 25, and each compile kept its"
        " release. The task :app:compileJava asks for Java 27. The task :app:generateNodes asks for Java 27."
    ) in build.message


def test_the_daemon_jvm_file_leaves_the_copy_before_the_one_commit(tmp_path: Path) -> None:
    # A file that left the copy after the commit would show as a change, and a build that checks for a clean tree
    # would see one.
    class _Order(FakeGradle):
        seen: list[bool] = []

        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            argv = list(args)
            if "-c" in argv and "git init" in argv[argv.index("-c") + 1]:
                work = next(Path(item.split(":")[0]) for item in argv if item.endswith(":/work:rw"))
                self.seen.append((work / "src" / gb.DAEMON_JVM_PROPERTIES).exists())
            return super().run(args, timeout=timeout)

    runtime = _Order()
    stage, context = _stage(tmp_path, _GRANT, runtime)
    stage.result(context)
    assert runtime.seen == [False]


def test_a_module_puts_its_own_resources_first_on_its_classpath(tmp_path: Path) -> None:
    # Gradle keeps resources apart from classes, so a test that loads an SQL script of its resources needs them
    # on PIT's classpath, as Gradle's own test task has them.
    export = gb.parse_export(
        "project\t:db\t/work/src/db\nsource\tmain\t/work/src/db/src/main/java\n"
        "resources\tmain\t/work/src/db/build/resources/main\nresources\ttest\t/work/src/db/build/resources/test\n"
        "compile\tmain\t/work/src/db/build/classes/java/main\ncompile\ttest\t/work/src/db/build/classes/java/test\n"
        "cp\ttest\truntime\t/work/m2/a.jar\nrelease\t17\t17\nrequest\t\n"
    )
    (tmp_path / "src/db/src/main/java").mkdir(parents=True)
    (tmp_path / "src/db/src/main/java/Db.java").write_text("class Db {}\n")
    for folder in ("build/resources/main", "build/resources/test", "build/classes/java/main",
                   "build/classes/java/test"):
        (tmp_path / "src/db" / folder).mkdir(parents=True)
    (tmp_path / "m2").mkdir()
    (tmp_path / "m2/a.jar").write_bytes(b"x")
    compiled = {"/work/src/db/build/classes/java/main", "/work/src/db/build/classes/java/test"}
    module = gb.module_of(tmp_path, export, compiled, {})
    assert module is not None
    assert module.classpath[:2] == (tmp_path / "src/db/build/resources/test", tmp_path / "src/db/build/resources/main")
    assert tmp_path / "m2/a.jar" in module.classpath


def test_a_compile_of_groovy_scala_or_kotlin_code_is_known(tmp_path: Path) -> None:
    # A failed compile of other code leaves a project's Java classes, and the note says so (#480).
    tasks = (":grv:compileGroovy", ":a:b:compileTestScala", ":kot:compileKotlin", ":x:compileIntegrationTestGroovy")
    for task in tasks:
        assert gb._OTHER_COMPILE.search(task), task
    for task in (":app:compileJava", ":app:compileTestJava", ":app:groovydoc"):
        assert not gb._OTHER_COMPILE.search(task), task
    assert "groovyClasspath" in gb.RESOLVE_SCRIPT and "scalaClasspath" in gb.RESOLVE_SCRIPT


def _groovy_export() -> str:
    lines = [
        "project\t:g\t/work/src/g", "source\tmain\t/work/src/g/src/main/java",
        "other-source\ttest\t/work/src/g/src/test/groovy",
        "compile\tmain\t/work/src/g/build/classes/java/main", "compile\ttest\t/work/src/g/build/classes/java/test",
        "classes\tmain\t/work/src/g/build/classes/java/main", "classes\tmain\t/work/src/g/build/classes/groovy/main",
        "classes\ttest\t/work/src/g/build/classes/java/test", "classes\ttest\t/work/src/g/build/classes/groovy/test",
        "classes\ttest\t/work/src/g/build/classes/kotlin/test",
        "release\t17\t17", "request\t",
    ]
    return "\n".join(lines) + "\n"


def _groovy_tree(tmp_path: Path) -> None:
    (tmp_path / "src/g/src/main/java").mkdir(parents=True)
    (tmp_path / "src/g/src/main/java/C.java").write_text("class C {}\n")
    (tmp_path / "src/g/src/test/groovy").mkdir(parents=True)
    for language in ("java", "groovy", "kotlin"):
        for name in ("main", "test"):
            (tmp_path / f"src/g/build/classes/{language}/{name}").mkdir(parents=True)


def test_a_module_s_own_class_folders_of_other_languages_join_its_classpath(tmp_path: Path) -> None:
    _groovy_tree(tmp_path)
    export = gb.parse_export(_groovy_export())
    assert export.classes["test"][1] == "/work/src/g/build/classes/groovy/test"
    folder = "/work/src/g/build/classes"
    # The Kotlin test compile did not run, so its folder does not count, though it exists.
    compiled = {f"{folder}/java/main", f"{folder}/java/test", f"{folder}/groovy/main", f"{folder}/groovy/test"}
    module = gb.module_of(tmp_path, export, compiled, {})
    assert module is not None
    groovy = tmp_path / "src/g/build/classes/groovy"
    groovy_test, groovy_main = groovy / "test", groovy / "main"
    assert module.classes == tmp_path / "src/g/build/classes/java/main"
    assert module.test_classes == tmp_path / "src/g/build/classes/java/test"
    assert module.other_test_classes == (groovy_test,) and module.other_main_classes == (groovy_main,)
    assert module.classpath[:2] == (groovy_test, groovy_main)
    assert tmp_path / "src/g/build/classes/kotlin/test" not in module.classpath
    assert "g/src/test/groovy" in module.test_sources


def test_a_module_whose_tests_are_all_spock_specs_has_test_classes(tmp_path: Path) -> None:
    _groovy_tree(tmp_path)
    export = gb.parse_export(_groovy_export())
    folder = "/work/src/g/build/classes"
    # No Java test file, so compileTestJava did no work, and only the Groovy test compile ran.
    module = gb.module_of(tmp_path, export, {f"{folder}/java/main", f"{folder}/groovy/test"}, {})
    assert module is not None
    assert module.test_classes == tmp_path / "src/g/build/classes/groovy/test"
    assert module.other_test_classes == ()


def test_the_export_records_each_other_compile_and_each_class_folder() -> None:
    script = gb.EXPORT_SCRIPT
    assert "s.output.classesDirs.files.each" in script and "other-source" in script
    assert "t instanceof AbstractCompile" in script and "org.jetbrains.kotlin.gradle.tasks.KotlinCompileTool" in script


def test_a_compile_error_names_its_file_only_when_the_copy_holds_it(tmp_path: Path) -> None:
    export = gb.parse_export("project\t:a\t/work/src/a\n")
    log = ("/work/src/a/src/A.java:3: error: cannot find symbol PRIVATE-MARKER-3318\n"
           "Execution failed for task ':a:compileJava'.\n> Compilation failed; see the compiler output below.\n")
    # The copy lacks the file, so the reason gives Gradle's cause and names no file (#513).
    assert gb.failure_reasons(log, [export], tmp_path) == {":a": "It did not compile."}
    (tmp_path / "src" / "a" / "src").mkdir(parents=True)
    (tmp_path / "src" / "a" / "src" / "A.java").write_text("class A {}\n", encoding="utf-8")
    assert gb.failure_reasons(log, [export], tmp_path) == {
        ":a": "It did not compile: javac reports an error in a/src/A.java at line 3."
    }
