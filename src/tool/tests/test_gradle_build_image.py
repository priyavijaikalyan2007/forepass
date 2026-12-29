# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4d88b0cd-e6d0-4d19-9e1b-ae8421f8a7a2
# Created: 2026

# COMPONENT: ForePassGradleBuildImageTests
# PURPOSE: Runs ForePass's own Gradle build on a planted Gradle target, in the Java build image, with the network.
# RELATES: [[ForePassGradleBuild]] [[ForePassJavaBuild]] [[ForePassErrorProne]]
# FLOW: pytest -> planted Gradle build -> JavaBuildStage -> Gradle download and check -> resolve -> offline compile
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1, under pytest's temporary folder.
#           The resolve step downloads from services.gradle.org and Maven Central.

"""Image tests of ForePass's own Gradle build (#467), with JDK 25 (#476) and a repository of one commit (#475).

They need the image forepass/java-build:3.10.3-jdk17-jdk25 and the network. The Gradle release
is 9.9.4, which Gradle signed on 10 December 2026 with its current key.
"""

import os
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.runners import base
from forepass.runners.code_security import errorprone, java_build
from forepass.tracks import mutate

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1" or os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
    reason="Set FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1 to run the Gradle build image tests.",
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_FILES = {
    "settings.gradle": "rootProject.name = 'planted'\ninclude 'app', 'lib', 'newer', 'newest', 'broken'\n",
    "gradle/wrapper/gradle-wrapper.properties": (
        "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.9.4-bin.zip\n"
    ),
    "gradle/gradle-daemon-jvm.properties": "toolchainVersion=27\n",
    "app/build.gradle": (
        "plugins { id 'java' }\nrepositories { mavenCentral() }\n"
        "java { toolchain { languageVersion = JavaLanguageVersion.of(17) } }\n"
        "dependencies {\n  implementation project(':lib')\n  implementation 'org.yaml:snakeyaml:1.28'\n"
        "  compileOnly 'com.google.code.findbugs:jsr305:3.0.2'\n  runtimeOnly 'org.postgresql:postgresql:42.2.5'\n"
        "  testImplementation 'junit:junit:4.12'\n  testImplementation testFixtures(project(':lib'))\n}\n"
    ),
    "app/src/main/java/module-info.java": (
        "module demo.app {\n  requires demo.lib;\n  requires org.yaml.snakeyaml;\n}\n"
    ),
    "app/src/main/java/demo/app/App.java": (
        "package demo.app;\n\nimport demo.lib.Lib;\nimport org.yaml.snakeyaml.Yaml;\n\npublic class App {\n"
        "  public Object load(String text) {\n    return new Yaml().load(text + Lib.NAME);\n  }\n\n"
        "  public boolean same(String a, String b) {\n    return a == b;\n  }\n}\n"
    ),
    "app/src/test/java/demo/app/AppTest.java": (
        "package demo.app;\n\nimport org.junit.Test;\n\npublic class AppTest {\n  @Test\n  public void loads() {\n"
        "    new App();\n  }\n}\n"
    ),
    "lib/build.gradle.kts": (
        "plugins {\n  `java-library`\n  `java-test-fixtures`\n}\nrepositories { mavenCentral() }\n"
        "tasks.withType<JavaCompile>().configureEach { options.release.set(11) }\n"
    ),
    # A sibling's test fixtures, whose jar task the export realizes late. Its classpaths must still resolve.
    "lib/src/testFixtures/java/demo/lib/Fixture.java": (
        "package demo.lib;\n\npublic class Fixture {\n  public static final String NAME = Lib.NAME;\n}\n"
    ),
    "lib/src/main/java/module-info.java": "module demo.lib {\n  exports demo.lib;\n}\n",
    "lib/src/main/java/demo/lib/Lib.java": (
        "package demo.lib;\n\npublic class Lib {\n  public static final String NAME = \"lib\";\n}\n"
    ),
    # A project of Java 25, whose build calls git when Gradle configures it and writes the revision when it compiles.
    "newer/build.gradle": (
        "plugins { id 'java' }\njava { toolchain { languageVersion = JavaLanguageVersion.of(25) } }\n"
        "def revision = providers.exec { commandLine 'git', 'rev-parse', 'HEAD' }.standardOutput.asText.get().trim()\n"
        "tasks.named('compileJava') { doLast { file(\"${buildDir}/revision.txt\").text = revision } }\n"
    ),
    "newer/src/main/java/demo/Newer.java": (
        "package demo;\n\nimport module java.base;\n\npublic class Newer {\n"
        "  public List<String> names() {\n    return List.of(\"a\");\n  }\n}\n"
    ),
    "newest/build.gradle": (
        "plugins { id 'java' }\njava { toolchain { languageVersion = JavaLanguageVersion.of(27) } }\n"
    ),
    "newest/src/main/java/demo/Newest.java": "package demo;\n\npublic class Newest {\n}\n",
    "broken/build.gradle": "plugins { id 'java' }\n",
    "broken/src/main/java/demo/Broken.java": "package demo;\n\npublic class Broken {\n  int x = \"not an int\";\n}\n",
}


def _plant(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    for relative, text in _FILES.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return target


def test_the_gradle_build_compiles_the_planted_target_and_error_prone_reads_it(tmp_path: Path) -> None:
    target = _plant(tmp_path)
    config = Configuration(raw={"network": {"gradle": "resolve"}})
    runner = process.SubprocessRunner()
    stage = java_build.JavaBuildStage(lock=_LOCK, config=config, command_runner=runner)
    context = base.RunnerContext(target_path=target, layout=output_layout.OutputLayout(tmp_path / "out", "run-1"))
    try:
        build = stage.result(context)
        modules = {module.folder: module for module in build.modules}
        assert build.status is base.RunnerStatus.RAN, build.message
        # The daemon JVM file asks for JDK 27, so Gradle 9.9.4 runs on the image's newest JDK, 25.
        assert "Gradle 9.9.4 ran" in build.message and "ran on JDK 25" in build.message
        assert modules["app"].built and modules["lib"].built, build.message
        assert modules["app"].release == "17" and modules["lib"].release == "11"
        assert dict(modules["app"].dependencies) == {
            "org.yaml:snakeyaml:1.28": "compile", "com.google.code.findbugs:jsr305:3.0.2": "provided",
            "org.postgresql:postgresql:42.2.5": "runtime", "junit:junit:4.12": "test", "org.hamcrest:hamcrest-core:1.3":
            "test"}
        assert modules["newer"].built and modules["newer"].release == "25", modules["newer"].reason
        assert modules["newest"].reason == (
            "It asks for Java 27, and the newest JDK of ForePass's build is 25, so it did not compile."
        )
        revision = (build.workdir / "src" / "newer" / "build" / "revision.txt").read_text()
        assert len(revision) == 40 and all(char in "0123456789abcdef" for char in revision), revision
        assert "javac reports an error in broken/src/main/java/demo/Broken.java at line 4" in (
            modules["broken"].reason
        )
        # javac's message can quote the code, so the reason names only the file and the line (#513).
        assert "incompatible types" not in modules["broken"].reason
        jar = build.jar_of("org.yaml:snakeyaml:1.28")
        assert jar is not None and build.coordinates_of(jar) == "org.yaml:snakeyaml:1.28"
        assert modules["app"].javac, "the export script records each javac call"
        assert build.unresolved == (), build.message
        result = errorprone.ErrorProneRunner(_LOCK, config, runner, build=stage).run(context)
        assert result.status is base.RunnerStatus.RAN, result.message
        texts = [item["message"]["text"] for item in result.sarif["runs"][0]["results"]]
        assert any("ReferenceEquality" in text or "==" in text for text in texts), (result.message, texts)
        assert "1 module(s) compile for Java 22 to 25, so the pass compiled them on JDK 25" in result.message
    finally:
        stage.cleanup()
    assert (target / "gradle" / "gradle-daemon-jvm.properties").is_file()
    assert not (tmp_path / "out" / "run-1" / "scratch").exists()
    assert (tmp_path / "out" / "gradle-dists" / "9.9.4" / "gradle-9.9.4-bin.zip").is_file()


def test_a_sibling_s_test_fixtures_reach_the_test_classpath(tmp_path: Path) -> None:
    target = _plant(tmp_path)
    config = Configuration(raw={"network": {"gradle": "resolve"}})
    stage = java_build.JavaBuildStage(lock=_LOCK, config=config, command_runner=process.SubprocessRunner(), tests=True)
    context = base.RunnerContext(target_path=target, layout=output_layout.OutputLayout(tmp_path / "out", "run-1"))
    try:
        build = stage.result(context)
        app = next(module for module in build.modules if module.folder == "app")
        assert build.unresolved == (), build.message
        assert app.test_classes is not None, build.message
        names = [path.as_posix() for path in app.classpath]
        assert any(name.endswith("lib/build/classes/java/testFixtures") for name in names), names
        assert any(name.endswith("lib/build/classes/java/main") for name in names), names
    finally:
        stage.cleanup()


# A Gradle 8 build with Groovy, Scala, and Kotlin source next to Java (#480). The Groovy and Scala plugins work out
# each compiler's classpath from the Groovy or Scala jar of the classpath, outside each project configuration.
_LANGUAGES = {
    "settings.gradle": "rootProject.name = 'languages'\ninclude 'grv', 'sca', 'kot', 'badgrv', 'oldgrv'\n",
    "gradle/wrapper/gradle-wrapper.properties": (
        "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.14.3-bin.zip\n"
    ),
    # As in Testcontainers' Spock module, Groovy comes from Spock, and the compile also needs groovy-astbuilder.
    "grv/build.gradle": (
        "plugins { id 'groovy' }\nrepositories { mavenCentral() }\n"
        "dependencies { implementation 'org.spockframework:spock-core:2.3-groovy-4.0' }\n"
        # A task that throws when Gradle configures it. The download step must not configure it.
        "tasks.register('boom') { throw new GradleException('boom was configured') }\n"
    ),
    "grv/src/main/java/demo/G.java": "package demo;\n\npublic class G {\n}\n",
    "grv/src/main/groovy/demo/Greeter.groovy": "package demo\n\nclass Greeter {\n  String hello() { 'hi' }\n}\n",
    "sca/build.gradle": (
        "plugins { id 'scala' }\nrepositories { mavenCentral() }\n"
        "dependencies { implementation 'org.scala-lang:scala-library:2.13.14' }\n"
    ),
    "sca/src/main/java/demo/S.java": "package demo;\n\npublic class S {\n}\n",
    "sca/src/main/scala/demo/Hello.scala": "package demo\n\nobject Hello {\n  def hello: String = \"hi\"\n}\n",
    "kot/build.gradle": (
        "plugins { id 'java'\n  id 'org.jetbrains.kotlin.jvm' version '2.2.0' }\nrepositories { mavenCentral() }\n"
    ),
    "kot/src/main/java/demo/K.java": "package demo;\n\npublic class K {\n}\n",
    "kot/src/main/kotlin/demo/Kt.kt": "package demo\n\nfun hello(): String = \"hi\"\n",
    # The Java code compiles, and the Groovy code does not.
    "badgrv/build.gradle": (
        "plugins { id 'groovy' }\nrepositories { mavenCentral() }\n"
        "dependencies { implementation 'org.apache.groovy:groovy:4.0.24' }\n"
    ),
    "badgrv/src/main/java/demo/B.java": "package demo;\n\npublic class B {\n}\n",
    "badgrv/src/main/groovy/demo/Bad.groovy": "package demo\n\nclass Bad {\n  int x( {\n}\n",
    # As in Testcontainers' Spock module: a Java 17 toolchain, Groovy 4.0.4, and a JDK annotation (#484). Groovy
    # 4.0.4 reads the classes of the JDK that it runs on, so it needs JDK 17, not JDK 21.
    "oldgrv/build.gradle": (
        "plugins { id 'groovy' }\nrepositories { mavenCentral() }\n"
        "java { toolchain { languageVersion = JavaLanguageVersion.of(17) } }\n"
        "dependencies { implementation 'org.spockframework:spock-core:2.3-groovy-4.0' }\n"
    ),
    "oldgrv/src/main/java/demo/O.java": "package demo;\n\npublic class O {\n}\n",
    "oldgrv/src/main/groovy/demo/Marker.groovy": (
        "package demo\n\nimport java.lang.annotation.ElementType\nimport java.lang.annotation.Retention\n"
        "import java.lang.annotation.RetentionPolicy\nimport java.lang.annotation.Target\n\n"
        "@Retention(RetentionPolicy.RUNTIME)\n@Target([ElementType.TYPE])\n@interface Marker {\n}\n"
    ),
}


def test_groovy_scala_and_kotlin_code_compiles_with_no_network(tmp_path: Path) -> None:
    target = tmp_path / "target"
    for relative, text in _LANGUAGES.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    config = Configuration(raw={"network": {"gradle": "resolve"}})
    stage = java_build.JavaBuildStage(lock=_LOCK, config=config, command_runner=process.SubprocessRunner())
    context = base.RunnerContext(target_path=target, layout=output_layout.OutputLayout(tmp_path / "out", "run-1"))
    try:
        build = stage.result(context)
        assert build.status is base.RunnerStatus.RAN, build.message
        assert "Gradle 8.14.3 ran" in build.message, build.message
        for task in (":grv:compileGroovy", ":sca:compileScala", ":kot:compileKotlin", ":oldgrv:compileGroovy"):
            assert task not in build.message, build.message
        src = build.workdir / "src"
        assert (src / "grv/build/classes/groovy/main/demo/Greeter.class").is_file(), build.message
        assert (src / "sca/build/classes/scala/main/demo/Hello.class").is_file(), build.message
        assert (src / "kot/build/classes/kotlin/main/demo/KtKt.class").is_file(), build.message
        assert (src / "oldgrv/build/classes/groovy/main/demo/Marker.class").is_file(), build.message
        # The module's Java classes compiled, so the Java tools read them, and the note says that its Groovy
        # classes are missing.
        modules = {module.folder: module for module in build.modules}
        # Each compile of another language recorded its folder, so the module's own class folders join it (#483).
        for folder, language in (("grv", "groovy"), ("sca", "scala"), ("kot", "kotlin")):
            assert modules[folder].other_main_classes == (src / folder / f"build/classes/{language}/main",), folder
        # The Groovy compile failed, so its folder does not count.
        assert modules["badgrv"].other_main_classes == ()
        assert modules["badgrv"].built, build.message
        assert ":badgrv:compileGroovy" in build.message, build.message
        assert "and the Java tools read only their Java classes" in build.message, build.message
    finally:
        stage.cleanup()


# A module of Java and Groovy code, with a Java test that calls a Groovy class of its own module and a Spock spec, and
# a module whose only tests are Spock specs (#483). Only the spec tests positive() and isNegative().
_SPOCK_BUILD = (
    "plugins { id 'groovy' }\nrepositories { mavenCentral() }\n"
    "dependencies {\n  implementation 'org.apache.groovy:groovy:4.0.24'\n"
    "  testImplementation platform('org.junit:junit-bom:5.11.4')\n"
    "  testImplementation 'org.junit.jupiter:junit-jupiter'\n"
    "  testImplementation 'org.spockframework:spock-core:2.3-groovy-4.0'\n"
    "  testRuntimeOnly 'org.junit.platform:junit-platform-launcher'\n}\n"
    "tasks.named('test') { useJUnitPlatform() }\n"
)
_SPOCK = {
    "settings.gradle": "rootProject.name = 'spock'\ninclude 'mixed', 'spockonly'\n",
    "gradle/wrapper/gradle-wrapper.properties": (
        "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.9.4-bin.zip\n"
    ),
    "mixed/build.gradle": _SPOCK_BUILD,
    "mixed/src/main/java/demo/Calc.java": (
        "package demo;\n\npublic class Calc {\n  public int add(int a, int b) {\n    return a + b;\n  }\n\n"
        "  public boolean positive(int x) {\n    return x > 0;\n  }\n}\n"
    ),
    "mixed/src/main/groovy/demo/Greeter.groovy": (
        "package demo\n\nclass Greeter {\n  String hello(String name) {\n    name ? \"hi $name\" : 'hi'\n  }\n}\n"
    ),
    "mixed/src/test/java/demo/CalcTest.java": (
        "package demo;\n\nimport static org.junit.jupiter.api.Assertions.assertEquals;\n\n"
        "import org.junit.jupiter.api.Test;\n\nclass CalcTest {\n  @Test\n  void adds() {\n"
        "    assertEquals(\"hi x\", new Greeter().hello(\"x\"));\n    assertEquals(3, new Calc().add(1, 2));\n  }\n}\n"
    ),
    "mixed/src/test/groovy/demo/CalcSpec.groovy": (
        "package demo\n\nimport spock.lang.Specification\n\nclass CalcSpec extends Specification {\n"
        "  def 'positive'() {\n    expect:\n    new Calc().positive(1)\n    !new Calc().positive(0)\n  }\n}\n"
    ),
    "spockonly/build.gradle": _SPOCK_BUILD,
    "spockonly/src/main/java/demo/Sign.java": (
        "package demo;\n\npublic class Sign {\n  public boolean isNegative(int x) {\n    return x < 0;\n  }\n}\n"
    ),
    "spockonly/src/test/groovy/demo/SignSpec.groovy": (
        "package demo\n\nimport spock.lang.Specification\n\nclass SignSpec extends Specification {\n"
        "  def 'negative'() {\n    expect:\n    new Sign().isNegative(-1)\n    !new Sign().isNegative(0)\n  }\n}\n"
    ),
}


def test_pit_runs_the_java_and_spock_tests_and_mutates_only_the_java_classes(tmp_path: Path) -> None:
    target = tmp_path / "target"
    for relative, text in _SPOCK.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    config = Configuration(raw={"network": {"gradle": "resolve"}})
    outcome = mutate.run_mutate_track(target=str(target), output_root=str(tmp_path / "out"), lock=_LOCK,
                                      config=config)
    result = next(item for item in outcome.results if item.tool_id == "pit")
    assert result.status is base.RunnerStatus.RAN, result.message
    assert "ran on 2 module(s)" in result.message, result.message
    # Each mutant of Calc and Sign was killed: add() by the Java test, which loads the Groovy class, and positive()
    # and isNegative() by the specs alone.
    assert "SURVIVED" not in result.message and "NO_COVERAGE" not in result.message, result.message
    assert "failing test" not in result.message, result.message
    assert result.sarif["runs"][0]["results"] == [], result.message
    # Gradle keeps the Groovy classes in a folder of their own, which PIT reads for tests and on the classpath, and
    # never mutates. So no Groovy class is left out of the Java class folder.
    assert "did not mutate" not in result.message, result.message
