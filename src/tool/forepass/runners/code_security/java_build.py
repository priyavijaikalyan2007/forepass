# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: edd3edec-3f64-4a1d-9b2d-1ab9ac4fd6a1
# Created: 2026

# COMPONENT: ForePassJavaBuild
# PURPOSE: Compiles a copy of a Java target once per run, for the tools that read class files.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassMavenPom]] [[ForePassConfiguration]]
# FLOW: consumer -> JavaBuildStage.result -> copy -> target command, or Maven resolve then offline compile -> modules
# SECURITY: The target stays unchanged. Each build runs on a copy, in a hardened container, as a user that is
#           not root. The target's command, plugins, and annotation processors run only with no network.
#           ForePass's own build opens the default network only with the grant, for Maven goals that ForePass
#           pins and bakes into its image. Maven still loads the target's build extensions and `.mvn` files
#           for those goals, unless the setting java_build_maven_config drops the files. No container gets the
#           user's Maven settings, the user's repository, or the Docker engine's socket.

"""The Java build stage, task #447, decision D42.

SpotBugs reads class files. Error Prone and NullAway run inside javac with the
target's classpath. The interface check of the services runner reads class
files too. So these tools need the target compiled. This stage compiles a copy
of the target once per run, and each consumer asks it for the result. The
runners run in name order, so the stage builds when the first consumer asks.

The stage takes the first path that applies:

1. The target's own build. The per-target settings `java_build_command` and
   `java_build_image` name a shell command and an image on this machine. The
   command runs in that image, on a copy, with no network. It writes each
   module's classpath to the file that `java_build_classpath` names. ForePass
   then copies each jar of each classpath out of the image.
2. ForePass's own build, with the grant `network = { maven = "resolve" }`. In
   its pinned image, Maven first downloads what each reactor needs, with the
   network: the dependencies and plugins, through `dependency:go-offline`, and
   each annotation processor of the compiler plugin, which `go-offline` leaves
   out. Then Maven compiles the copy with no network, and writes each module's
   classpath.
3. No build. The tools that read class files skip, and the message names the
   settings that turn the build on.

ForePass's own build compiles through a javac wrapper in its image. The wrapper
records the arguments of each javac call, so the Error Prone pass compiles each
module with the build's own options, annotation processors, and sources.

The download goals of ForePass's own build come from its image, which holds
them at the versions below, checked against Maven Central when the image was
built. Maven reads them through its chained local repository, behind the
writable repository of the run.

Decision D38 mounts the target read only. A build writes, so each path builds a
copy in the run's scratch folder instead, and the target itself stays unchanged.
"""

import dataclasses
import functools
import os
import re
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from forepass.core import container, process, prose, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions
from forepass.runners.code_security import maven_pom

if TYPE_CHECKING:
    from forepass.runners.code_security import gradle_build

TOOL_ID = "java-build"
NETWORK_GRANT = "maven"

# The Maven plugins that ForePass invokes itself, each pinned to a release at least seven days old.
DEPENDENCY_PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.11.0"
HELP_PLUGIN = "org.apache.maven.plugins:maven-help-plugin:3.6.0"

# The classpath file of ForePass's own build, in each module folder of the copy.
_OWN_CLASSPATH = "forepass-classpath.txt"
# The dependencies of each module, with the scope of each, that `dependency:list` writes in ForePass's own build.
_OWN_DEPENDENCIES = "forepass-dependencies.txt"
# A line of `dependency:list`: group:artifact:type[:classifier]:version:scope, which may end in a module name.
_LISTED = re.compile(
    r"^\s*(?P<group>[\w.\-]+):(?P<artifact>[\w.\-]+):[\w.\-]+(?::[\w.\-]+)?:(?P<version>[\w.\-+]+)"
    r":(?P<scope>compile|provided|runtime|test|system)\b"
)

# The read-only repository in ForePass's image that holds the pinned plugins, and the options of each Maven call of
# ForePass's own build.
_IMAGE_REPOSITORY = "/opt/forepass/m2"
_MAVEN = f"mvn -B -ntp -Dmaven.repo.local=/work/m2 -Dmaven.repo.local.tail={_IMAGE_REPOSITORY}"

# The files of a `.mvn` folder that the setting java_build_maven_config = "drop" removes from the copy.
_MAVEN_CONFIG_FILES = ("maven.config", "jvm.config", "extensions.xml")

# The skip properties of plugins that change no class file, each read from the plugin's own descriptor. They check
# or format source, or add license files to the output. Some download a tool or a bundle while they run, such as
# Spotless and the remote resources plugin, so they fail with no network.
PLUGIN_SKIPS = (
    "spotless.skip",
    "checkstyle.skip",
    "enforcer.skip",
    "rat.skip",
    "pmd.skip",
    "cpd.skip",
    "japicmp.skip",
    "maven.javadoc.skip",
    "remoteresources.skip",
    # animal-sniffer-maven-plugin 1.28 and 1.30.0: its check downloads an API signature, and changes no class file.
    "animal.sniffer.skip",
)

# The copy has no .git folder, so a plugin that reads the git revision fails in it. The build gives the buildnumber
# plugin a revision to use when git fails: forty zeros, the form of a git commit ID that git itself uses for "no
# object". A plugin or a filtered resource that parses the value as a commit ID still works. The build skips the
# git-commit-id plugin, which has no user property for a fallback value. Neither changes a class file. The
# names are the user properties in each plugin's descriptor: buildnumber-maven-plugin 3.4.1, and
# git-commit-id-maven-plugin 10.1.1 and git-commit-id-plugin 4.9.10.
NO_GIT_REVISION = "0" * 40
NO_GIT_PROPERTIES = (f"maven.buildNumber.revisionOnScmFailure={NO_GIT_REVISION}", "maven.gitcommitid.skip=true")

# ForePass's build runs javac through a wrapper in its image, which records the arguments of each compile in
# /work/meta/javac and then runs the JDK's javac. The Error Prone pass reads the records, so it compiles each module
# with the build's own options, annotation processors, and sources. The names are the user properties `fork` and
# `executable` in the descriptor of the compiler plugin, which plexus-compiler then calls with one "@file" argument.
JAVAC_RECORD = "/opt/forepass/bin/javac"
# The JDKs of the Java images, by feature release (#476): the base image's Temurin 21, and Temurin 25 beside it. A
# module that compiles for Java 22 to 25 runs on JDK 25, and every other module on JDK 21.
JDK_HOMES: Mapping[int, str] = {21: "/opt/java/openjdk", 25: "/opt/java/jdk25"}
RECORD_PROPERTIES = ("maven.compiler.fork=true", f"maven.compiler.executable={JAVAC_RECORD}")
_RECORDS = "meta/javac"

# The class folders that a build writes: Maven's, then Gradle's for Java.
_CLASS_FOLDERS = ("target/classes", "build/classes/java/main")
# The test class folders that a build writes, Maven's then Gradle's, and the test source folder, for a run that
# needs the tests, such as `forepass mutate` and `forepass fuzz` (#468).
_TEST_CLASS_FOLDERS = ("target/test-classes", "build/classes/java/test")
_TEST_SOURCES = "src/test/java"
# The variable that tells the target's own build command whether the run needs the compiled tests.
TESTS_VARIABLE = "FOREPASS_TESTS"

_WORK = "/work"
_SRC = "/work/src"
_INFO_URI = "https://maven.apache.org/"
_RESOLVE_TIMEOUT = 3600.0
_BUILD_TIMEOUT = 3600.0
_FIXTURE = re.compile(r"(^|/)src/(?:test|it)/")
_SKIP_DIRS = frozenset(exclusions.DEFAULT_EXCLUDE_DIRS) | {".forepass"}
_FAILED_GOAL = re.compile(r"\[ERROR\] Failed to execute goal(?: .*?)? on project (?P<project>[^:\s]+): (?P<reason>.*)")
_MAX_REASON = 400
# Maven's own words for why a build stopped, each with the fixed text that a report gives (#513). A log line can
# quote the target, so no report repeats one.
_MAVEN_CAUSES = (
    ("Could not resolve dependencies", "Maven could not resolve its dependencies."),
    ("Could not transfer artifact", "Maven could not download an artifact."),
    ("Could not find artifact", "Maven could not find an artifact."),
    ("Compilation failure", "It did not compile."),
    ("There are test failures", "Its tests failed."),
    ("Non-resolvable parent POM", "Maven could not resolve its parent POM."),
    ("Non-resolvable import POM", "Maven could not resolve an imported POM."),
    ("Unknown lifecycle phase", "Maven did not know a lifecycle phase that the build names."),
    ("No plugin found for prefix", "Maven found no plugin for a prefix that the build names."),
)
# A Maven coordinate, such as org.apache.maven.plugins:maven-compiler-plugin:3.13.0:compile.
_COORDINATE = r"[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+){1,4}"
_GOAL = re.compile(rf"Failed to execute goal (?P<goal>{_COORDINATE}) ")
_PLUGIN = re.compile(rf"Plugin (?P<plugin>{_COORDINATE}) or one of its dependencies could not be resolved")
_JAVAC_ERROR = re.compile(r"/work/src/(?P<path>[A-Za-z0-9_./$-]+\.java):\[(?P<line>\d+),\d+\]")
_SKIPPED_REASON = "Maven skipped it, because a module that it depends on did not compile."
_SUMMARY_LINE = re.compile(r"\.{3,} (?:SUCCESS|FAILURE|SKIPPED)\b")
_SUMMARY_ENTRY = re.compile(r"^\[\w+\] (?P<name>.*?) \.{2,} (?P<status>SUCCESS|FAILURE|SKIPPED)\b")

# The environment of each build container. The user is not in the image's passwd file, and the root is read-only,
# so the home folder points at the writable work mount. Java reads its user.home from the passwd file, not from
# HOME, so ForePass's own image gets it through MAVEN_OPTS. The user's own image keeps its own MAVEN_OPTS.
_ENV = {"HOME": f"{_WORK}/home"}
_OWN_ENV = {**_ENV, "MAVEN_OPTS": f"-Duser.home={_WORK}/home"}

# The script of the target's own build. It runs the command in the copy, then copies each classpath entry that
# lives outside the work mount, such as a jar in the image's own repository, into /work/deps, and writes the
# rewritten classpath beside each classpath file. Its arguments are the command and the classpath file name.
_COMMAND_SCRIPT = r"""
set -u
mkdir -p /work/home /work/deps /work/logs
(cd /work/src && sh -c "$1") </dev/null >/work/logs/command.log 2>&1
printf '@@command\t%s\n' "$?"
find /work/src -name "$2" -type f | while IFS= read -r file; do
  folder=$(dirname "$file")
  tr ':' '\n' <"$file" | while IFS= read -r entry || [ -n "$entry" ]; do
    case "$entry" in
      "") ;;
      /work/*) printf '%s\n' "$entry" ;;
      /*) if [ -e "$entry" ]; then
            copy="/work/deps$entry"
            mkdir -p "$(dirname "$copy")" && cp -R "$entry" "$copy" 2>/dev/null && printf '%s\n' "$copy"
          fi ;;
      *) printf '%s\n' "$folder/$entry" ;;
    esac
  done >"$file.forepass"
done
exit 0
"""

# The step after ForePass's own compile. Maven reads an artifact that the image already holds from the image's own
# repository, so the classpath names a path outside the work mount, which no other container sees. The step copies
# each such jar into /work/deps and writes the classpath again, one entry per line.
_COPY_IMAGE_JARS = (
    "mkdir -p /work/deps; "
    f"find /work/src -name {_OWN_CLASSPATH} -type f | while IFS= read -r file; do "
    "tr ':' '\\n' <\"$file\" | while IFS= read -r entry || [ -n \"$entry\" ]; do "
    f"case \"$entry\" in {_IMAGE_REPOSITORY}/*) copy=\"/work/deps$entry\"; "
    "mkdir -p \"$(dirname \"$copy\")\" && cp \"$entry\" \"$copy\" && printf '%s\\n' \"$copy\" ;; "
    "\"\") ;; *) printf '%s\\n' \"$entry\" ;; esac; "
    "done >\"$file.forepass\" && mv \"$file.forepass\" \"$file\"; done; "
    # The records of the javac wrapper can name the same jars, on a classpath or a processor path.
    f"cat /work/{_RECORDS}/*.args 2>/dev/null | tr ':\"' '\\n\\n' | grep '^{_IMAGE_REPOSITORY}/' | sort -u | "
    "while IFS= read -r entry; do copy=\"/work/deps$entry\"; "
    "[ -f \"$entry\" ] && mkdir -p \"$(dirname \"$copy\")\" && cp \"$entry\" \"$copy\"; done; true"
)


@dataclass(frozen=True)
class JavaModule:
    """One compiled module of the target.

    Attributes:
        folder: The module folder, relative to the target root, "" for the root.
        classes: The host path of the compiled classes in the copy, or None when the module did not compile.
        classpath: The host paths of the jars and class folders that the module compiles against.
        sources: The source folders, relative to the target root.
        release: The Java release that the module compiles for, such as "17", or None when unknown.
        reason: Why the module did not compile, or "" when it did.
        classpath_known: Whether the build wrote the module's classpath. An empty classpath is known.
        javac: The arguments of each javac call that compiled the module, as the javac wrapper of ForePass's build
            recorded them, with container paths under /work. It is empty for the target's own build, and when the
            build did not call javac through the wrapper.
        test_classes: The host path of the compiled test classes, or None. Only a build with tests compiles them.
        test_sources: The test source folders, relative to the target root, for a build with tests.
        other_test_classes: The module's own test class folders of other languages, such as Groovy's Spock
            specs. They sit at the front of its classpath too, and the tools that analyze classes never read them
            (#483).
        other_main_classes: The module's own main class folders of other languages, such as Kotlin's. They sit on
            its classpath after those of its tests. PIT mutates them only with pit_other_languages = true.
        other_sources: The main source folders of other languages, relative to the target root, such as
            "src/main/kotlin", where PIT finds the source file of a mutant of such a class.
        pitest: The configuration of the module's pitest-maven plugin in the effective pom, as pairs of a parameter
            and its values, such as ("targetTests", ("org.example.*Test",)). It is empty when the module has none.
        dependencies: The module's resolved dependencies, as pairs of group:artifact:version and scope, such as
            ("org.yaml:snakeyaml:1.28", "runtime"). Only ForePass's own build lists them. It is empty otherwise.
    """

    folder: str
    classes: Path | None
    classpath: tuple[Path, ...] = ()
    sources: tuple[str, ...] = ()
    release: str | None = None
    reason: str = ""
    classpath_known: bool = True
    javac: tuple[tuple[str, ...], ...] = ()
    test_classes: Path | None = None
    test_sources: tuple[str, ...] = ()
    other_test_classes: tuple[Path, ...] = ()
    other_main_classes: tuple[Path, ...] = ()
    other_sources: tuple[str, ...] = ()
    pitest: tuple[tuple[str, tuple[str, ...]], ...] = ()
    dependencies: tuple[tuple[str, str], ...] = ()

    @property
    def built(self) -> bool:
        """Returns whether the module compiled."""
        return self.classes is not None

    @property
    def paths(self) -> frozenset[str]:
        """Returns the module's source folders, each ending in "/", or its folder when it names none.

        A root module that names no source folder covers the whole target, as "/".
        """
        folders = {f"{folder.strip('/')}/" for folder in (*self.sources, *self.test_sources) if folder.strip("/")}
        if folders:
            return frozenset(folders)
        return frozenset({f"{self.folder.strip('/')}/" if self.folder.strip("/") else "/"})


@dataclass(frozen=True)
class JavaBuild:
    """The outcome of the stage.

    Attributes:
        path: "command" for the target's own build, "forepass" for ForePass's own build, or "none".
        status: The status that the stage reports in the summary.
        message: The literate summary of the build.
        modules: The modules, compiled or not.
        workdir: The host folder that holds the copy, the classes, and the jars, or None when nothing was built.
            A consumer mounts it at `/work`, and `container_path` gives each path inside that mount.
        no_input: Whether the target has no Java code, so nothing was built and no Java tool has anything to check.
        optional: Whether the user's settings leave the build off, as when no network grant allows it, so each tool
            that reads class files is off by the same choice (#503).
        declined: Whether the user's own setting disables the build: each grant that it needs is "none".
        listed: For each Maven project of ForePass's own build whose dependencies Maven listed, and each Java
            project of its Gradle build, its folder and its dependencies, as `JavaModule.dependencies` holds them.
            It covers a project of `pom` packaging, and a module with no Java source, too.
        artifacts: Each jar that ForePass's Gradle build resolved, as its path under /work and its
            group:artifact:version. Gradle's cache folders do not name a jar's group in the Maven form, so the
            build lists them.
        gradle_read: The folder of each Gradle build whose projects ForePass's own build read, "" for the root.
        unresolved: For each project folder whose classpaths Gradle could not all resolve, those classpaths, such
            as "main runtime". The dependencies of such a project are not complete.
    """

    path: str
    status: base.RunnerStatus
    message: str
    modules: tuple[JavaModule, ...] = ()
    workdir: Path | None = None
    no_input: bool = False
    optional: bool = False
    declined: bool = False
    listed: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    artifacts: tuple[tuple[str, str], ...] = ()
    gradle_read: tuple[str, ...] = ()
    unresolved: tuple[tuple[str, tuple[str, ...]], ...] = ()

    @property
    def built_modules(self) -> tuple[JavaModule, ...]:
        """Returns the modules that compiled."""
        return tuple(module for module in self.modules if module.built)

    @property
    def unbuilt_paths(self) -> frozenset[str]:
        """Returns the source folders of the modules that did not compile, where no class-based tool looked."""
        return frozenset(path for module in self.modules if not module.built for path in module.paths)

    def container_path(self, host: Path) -> str:
        """Returns where a host path under the work folder appears in a container that mounts it at /work."""
        if self.workdir is None:
            raise ForePassError("The Java build has no work folder, so it has no container path.")
        return f"{_WORK}/{host.relative_to(self.workdir).as_posix()}"

    def coordinates_of(self, jar: Path) -> str | None:
        """Returns the group:artifact:version of a jar of the build, or None for a class folder or an unknown jar.

        The Gradle build lists the coordinates of each jar that it resolved. A jar of the Maven build sits in the
        build's own repository, `m2/`, or in the copy of the image's repository, `deps/opt/forepass/m2/`, whose
        folders name its coordinates.
        """
        try:
            resolved = jar.resolve()
        except OSError:
            return None
        listed = self._listed_jars.get(resolved)
        if listed is not None:
            return listed
        for repository in self._repositories:
            if not resolved.is_relative_to(repository):
                continue
            parts = resolved.relative_to(repository).parts
            if len(parts) < 4 or not parts[-1].endswith(".jar"):
                return None
            artifact, version = parts[-3], parts[-2]
            if not parts[-1].startswith(f"{artifact}-{version}"):
                return None
            return f"{'.'.join(parts[:-3])}:{artifact}:{version}"
        return None

    def jar_of(self, coordinates: str) -> Path | None:
        """Returns the host path of the jar of a group:artifact:version that the build resolved, or None."""
        parts = coordinates.split(":")
        if len(parts) != 3:
            return None
        group, artifact, version = parts
        listed = sorted(path for path, item in self._listed_jars.items() if item == coordinates)
        # A jar with a classifier, such as a native one, shares the coordinates. The plain jar comes first.
        plain = [path for path in listed if path.name == f"{artifact}-{version}.jar"]
        for path in (*plain, *listed):
            if path.is_file() and not path.is_symlink():
                return path
        for repository in self._repositories:
            path = repository.joinpath(*group.split("."), artifact, version, f"{artifact}-{version}.jar")
            if path.is_file() and not path.is_symlink():
                return path
        return None

    @functools.cached_property
    def _listed_jars(self) -> dict[Path, str]:
        if self.workdir is None:
            return {}
        found: dict[Path, str] = {}
        for inside, coordinates in self.artifacts:
            host = host_path(self.workdir, inside)
            if host is not None and host.suffix == ".jar" and resolves_inside(host, self.workdir):
                found.setdefault(host.resolve(), coordinates)
        return found

    @functools.cached_property
    def _repositories(self) -> tuple[Path, ...]:
        if self.workdir is None:
            return ()
        return ((self.workdir / "m2").resolve(), (self.workdir / "deps" / "opt" / "forepass" / "m2").resolve())


@dataclass
class JavaBuildStage:
    """Builds the Java code of a target once per run, and hands the result to each consumer."""

    lock: tool_lock.ToolLock
    config: Configuration
    command_runner: process.CommandRunner
    # A build with tests compiles the test code too, and writes the test-scope classpath, for PIT (#460).
    tests: bool = False
    _result: JavaBuild | None = field(default=None, init=False)
    _workdir: Path | None = field(default=None, init=False)

    def result(self, context: base.RunnerContext) -> JavaBuild:
        """Returns the build of the target, building it on the first call."""
        if self._result is None:
            try:
                self._result = self._sliced(context)
            except process.CommandNotFoundError as error:
                self._result = _none(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
            except process.CommandTimeoutError as error:
                self._result = _none(base.RunnerStatus.FAILED, f"The Java build did not finish in time: {error}")
            except container.ImageMissingError as error:
                # Each runner that reads the build then says that the build did not run, and why (#512).
                self._result = _none(base.RunnerStatus.SKIPPED, str(error))
        return self._result

    def cleanup(self) -> None:
        """Removes the copy, the classes, and the jars, which can hold the target's source."""
        if self._workdir is not None:
            shutil.rmtree(self._workdir, ignore_errors=True)
            # The Gradle build keeps Gradle and its init scripts beside the work folder.
            shutil.rmtree(self._workdir.parent / f"{self._workdir.name}-gradle", ignore_errors=True)
            _remove_if_empty(self._workdir.parent)

    def _sliced(self, context: base.RunnerContext) -> JavaBuild:
        """Builds the whole target, and keeps the modules that overlap the slice of a run on a slice (#469).

        A module of the slice can need a sibling outside it, so the build reads the whole reactor. The tools then
        read each kept module whole, and the track drops their findings outside the slice.
        """
        scope = context.scope
        if not scope.slice_paths:
            return self._build(context)
        target = context.target_path.resolve()
        # gradle_build imports this module, so the stage imports it when it runs.
        from forepass.runners.code_security import gradle_build  # noqa: PLC0415

        # With the slice's scope, each walk reads only the slice.
        in_slice = _has_java(target, context) or _reactor_roots(target, context)
        if not in_slice and not gradle_build.roots(target, scope):
            message = "The slice has no Java code, so ForePass did not build it."
            return JavaBuild("none", base.RunnerStatus.SKIPPED, message, no_input=True)
        built = self._build(dataclasses.replace(context, scope=scope.without_slice()))
        if not built.modules:
            return built
        kept = tuple(module for module in built.modules if _overlaps(module.folder, scope.slice_paths))
        note = (
            f" The slice holds {len(kept)} of the {len(built.modules)} module(s), and the Java tools read only"
            " those. Each module is read whole, and the run drops the findings outside the slice."
        )
        if not kept:
            return dataclasses.replace(built, modules=(), message=built.message + note, no_input=True)
        return dataclasses.replace(built, modules=kept, message=built.message + note)

    def _build(self, context: base.RunnerContext) -> JavaBuild:
        target = context.target_path.resolve()
        command = self.config.java_build_command()
        image = self.config.java_build_image()
        poms = _reactor_roots(target, context)
        # gradle_build imports this module, so the stage imports it when it runs.
        from forepass.runners.code_security import gradle_build  # noqa: PLC0415

        gradle_roots = gradle_build.roots(target, context.scope)
        if command is None and image is None and not poms and not gradle_roots and not _has_java(target, context):
            message = "The target has no Java code, so ForePass did not build it."
            return JavaBuild("none", base.RunnerStatus.SKIPPED, message, no_input=True)
        if not self.config.java_build():
            return JavaBuild(
                "none", base.RunnerStatus.SKIPPED,
                "ForePass did not build the Java code, because the setting java_build = false skips it. So the tools"
                " that read class files do not run.",
                optional=True,
                declined=True,
            )
        if (command is None) != (image is None):
            missing = "java_build_image" if image is None else "java_build_command"
            return _none(
                base.RunnerStatus.SKIPPED,
                f"The target's own Java build needs both java_build_command and java_build_image, and {missing}"
                " is not set, so ForePass did not build the Java code.",
            )
        if command is not None and image is not None:
            return self._target_build(context, target, command, image)
        maven = bool(poms) and self.config.network_granted(NETWORK_GRANT)
        gradle = bool(gradle_roots) and self.config.network_granted(gradle_build.NETWORK_GRANT)
        if not poms and not gradle_roots:
            # The build waits for the user to name the target's own build, so its skip is the user's choice (#503).
            return JavaBuild(
                "none", base.RunnerStatus.SKIPPED,
                "ForePass's own build reads a pom.xml or a Gradle build, and the target has neither. Set"
                " java_build_command and java_build_image to run the target's own build.",
                optional=True,
            )
        if not maven and not gradle:
            grants = " and ".join(
                grant for grant, present in (('maven = "resolve"', poms), ('gradle = "resolve"', gradle_roots))
                if present
            )
            return JavaBuild(
                "none", base.RunnerStatus.SKIPPED,
                "ForePass did not build the Java code, so the tools that read class files do not run. To build it,"
                " set java_build_command and java_build_image in the per-target forepass.toml, or grant ForePass's"
                f" own build with network = {{ {grants.replace(' and ', ', ')} }}.",
                optional=True,
                declined=all(
                    self.config.network_declined(grant)
                    for grant, present in ((NETWORK_GRANT, poms), (gradle_build.NETWORK_GRANT, gradle_roots))
                    if present
                ),
            )
        ungranted = ""
        if poms and not maven:
            ungranted = (
                f" The target also has {len(poms)} Maven project(s), which the build reads only with the grant"
                ' maven = "resolve".'
            )
        elif gradle_roots and not gradle:
            ungranted = (
                f" The target also has {len(gradle_roots)} Gradle build(s), which the build reads only with the grant"
                ' gradle = "resolve".'
            )
        result = self._own_build(context, target, poms if maven else [], gradle_roots if gradle else [])
        return dataclasses.replace(result, message=result.message + ungranted) if ungranted else result

    # The target's own build.

    def _target_build(self, context: base.RunnerContext, target: Path, command: str, image: str) -> JavaBuild:
        if not self._image_present(image):
            return _none(
                base.RunnerStatus.SKIPPED,
                f"The image {image}, which java_build_image names, is not on this machine, and ForePass never"
                " pulls it. Pull or build it yourself.",
            )
        workdir = self._prepare(context, target)
        if workdir is None:
            return _none(base.RunnerStatus.FAILED, "ForePass could not copy the target to its scratch folder.")
        classpath_file = self.config.java_build_classpath()
        # A classpath file that the target holds already would read as this build's output, so the copy drops it.
        _remove_named(workdir / "src", classpath_file)
        argv = self._argv(
            image,
            workdir,
            ["-c", _COMMAND_SCRIPT, "forepass", command, classpath_file],
            network=container.NETWORK_NONE,
            env={**_ENV, TESTS_VARIABLE: "true" if self.tests else "false"},
        )
        result = self.command_runner.run(argv, timeout=_BUILD_TIMEOUT)
        exit_code = _marker_value(result.stdout, "@@command")
        modules = _command_modules(target, workdir, classpath_file, tests=self.tests)
        built = [module for module in modules if module.built]
        code_text = "did not report an exit code" if exit_code is None else f"ended with exit code {exit_code}"
        if not built:
            # The build's output can quote the target, so no report repeats it (#513).
            detail = " Run the command yourself to see its output."
            return JavaBuild(
                "command",
                base.RunnerStatus.FAILED,
                f"The target's build command ran in {image} and {code_text}. It left no compiled module, so the"
                f" tools that read class files do not run.{detail}",
                tuple(modules),
                workdir,
            )
        without_classpath = sum(1 for module in built if not module.classpath_known)
        note = (
            f" {without_classpath} module(s) wrote no {classpath_file}, so the tools read them without their"
            " dependencies."
            if without_classpath
            else ""
        )
        if self.tests:
            modules, launcher_note = self._command_launchers(workdir, modules)
            note += launcher_note
        return JavaBuild(
            "command",
            base.RunnerStatus.RAN,
            f"The target's build command ran in {image}, with no network, and {code_text}. It compiled"
            f" {len(built)} module(s).{note}",
            tuple(modules),
            workdir,
        )

    def _command_launchers(self, workdir: Path, modules: list[JavaModule]) -> tuple[list[JavaModule], str]:
        """Adds the JUnit jars that a test run needs to the modules of the target's own build, with the grant.

        The jars come from ForePass's own build image, with the network grant `maven = "resolve"` or
        `gradle = "resolve"`, as for ForePass's own build. The target's command runs with no network, so it cannot
        fetch them.
        """
        # gradle_build imports this module, so the stage imports it when it runs.
        from forepass.runners.code_security import gradle_build  # noqa: PLC0415

        tested = [module for module in modules if module.test_classes is not None]
        needed = sorted({item for module in tested for item in junit_needed(module.classpath)})
        if not tested:
            return modules, (
                f" It left no test classes in target/test-classes or build/classes/java/test. When {TESTS_VARIABLE}"
                " is true, the command compiles the tests and writes each module's test-scope classpath."
            )
        if not needed:
            return modules, ""
        if not (self.config.network_granted(NETWORK_GRANT) or self.config.network_granted(gradle_build.NETWORK_GRANT)):
            return modules, (
                f" The tests need {', '.join(needed)}, which the test-scope classpath lacks. ForePass copies them with"
                ' the grant maven = "resolve" or gradle = "resolve".'
            )
        try:
            locked = self.lock.get(TOOL_ID)
        except ForePassError as error:
            return modules, f" ForePass could not copy the JUnit jars that the tests need: {error}"
        return self._with_launchers(locked.source or locked.digest, workdir, modules)

    # ForePass's own build.

    def _own_build(
        self, context: base.RunnerContext, target: Path, poms: list[str], gradle_roots: Sequence[str] = ()
    ) -> JavaBuild:
        try:
            locked = self.lock.get(TOOL_ID)
        except ForePassError as error:
            return _none(base.RunnerStatus.SKIPPED, f"The Java build image is not pinned in tools.lock: {error}")
        image = locked.source or locked.digest
        workdir = self._prepare(context, target)
        if workdir is None:
            return _none(base.RunnerStatus.FAILED, "ForePass could not copy the target to its scratch folder.")
        _remove_named(workdir / "src", _OWN_CLASSPATH)
        _remove_named(workdir / "src", _OWN_DEPENDENCIES)
        dropped = 0
        if self.config.java_build_maven_config() == "drop":
            dropped = _drop_maven_config(workdir / "src")
        modules: list[JavaModule] = []
        project_outputs: dict[str, str] = {}
        failures: list[str] = []
        parents: list[str] = []
        listed: dict[str, tuple[tuple[str, str], ...]] = {}
        configured = self.config.java_build_profiles()
        profiles = list(configured) if configured is not None else _module_profiles(target, context)
        activate = f" -P {quote(','.join(profiles))}" if profiles else ""
        skips = "".join(f" -D{name}=true" for name in PLUGIN_SKIPS) if self.config.java_build_skip_plugins() else ""
        skips += "".join(f" -D{item}" for item in NO_GIT_PROPERTIES)
        skips += "".join(f" -D{item}" for item in RECORD_PROPERTIES)
        phase = "test-compile" if self.tests else "compile"
        for index, pom in enumerate(poms):
            effective = workdir / "meta" / f"effective-{index}.xml"
            log = workdir / "logs" / f"resolve-{index}.log"
            resolve = self._maven(
                image,
                workdir,
                [
                    f"{_MAVEN} -f {quote(pom)}{activate}"
                    f" {HELP_PLUGIN}:effective-pom -Doutput={_WORK}/meta/effective-{index}.xml",
                    f"{_MAVEN} -f {quote(pom)}{activate} {DEPENDENCY_PLUGIN}:go-offline",
                    # go-offline resolves with its own rules, which can pick other versions than the build. Maven's
                    # own resolution, before the resolve goal runs, downloads the versions that the build uses. A
                    # module that needs a sibling fails here, since the sibling is not built yet, after the
                    # download of each other artifact. So the goal fails at the end, not at the first module.
                    f"{_MAVEN} -fae -f {quote(pom)}{activate} {DEPENDENCY_PLUGIN}:resolve",
                ],
                log,
                network=None,
            )
            if resolve is not None:
                return resolve
            projects = _effective_projects(effective)
            if not projects:
                failures.append(f"{pom}: {_failure_line(log, target) or 'Maven could not read the project'}")
                continue
            processors = sorted({coordinate for project in projects for coordinate in project.processors})
            if processors:
                get_log = workdir / "logs" / f"processors-{index}.log"
                gets = [
                    f"{_MAVEN} {DEPENDENCY_PLUGIN}:get -Dartifact={quote(item)}"
                    for item in processors
                ]
                fetched = self._maven(image, workdir, gets, get_log, network=None, cwd=_WORK)
                if fetched is not None:
                    return fetched
            build_log = workdir / "logs" / f"build-{index}.log"
            built = self._maven(
                image,
                workdir,
                [
                    # The plugin's scope filter, includeScope, would act on both goals, so neither sets it. The
                    # classpath holds every scope, test included, and the list names the scope of each dependency.
                    f"{_MAVEN} -o -fae -f {quote(pom)}{activate}{skips} {phase}"
                    f" {DEPENDENCY_PLUGIN}:build-classpath -Dmdep.outputFile={_OWN_CLASSPATH}"
                    f" {DEPENDENCY_PLUGIN}:list -DoutputFile={_OWN_DEPENDENCIES}",
                    _COPY_IMAGE_JARS,
                ],
                build_log,
                network=container.NETWORK_NONE,
            )
            if built is not None:
                return built
            reasons = _failure_reasons(build_log)
            skipped = _skipped_projects(build_log)
            first_error = _failure_line(build_log, target)
            for project in projects:
                folder = _module_folder(workdir, project)
                text = read_inside((workdir / "src" / folder if folder else workdir / "src") / _OWN_DEPENDENCIES)
                if text:
                    listed.setdefault(folder, listed_dependencies(text))
                if project.packaging == "pom" and project.artifact_id in reasons:
                    reason = reasons[project.artifact_id].rstrip(".")
                    parents.append(f"The parent {project.artifact_id} failed: {reason}")
                if project.name in skipped and project.artifact_id not in reasons:
                    reasons[project.artifact_id] = _SKIPPED_REASON
                module = _own_module(workdir, project, reasons, first_error) if project.packaging != "pom" else None
                if module is not None:
                    modules.append(module)
                    project_outputs[module.folder] = project.output_directory
        maven_folders = {module.folder for module in modules}
        gradle = None
        if gradle_roots:
            from forepass.runners.code_security import gradle_build  # noqa: PLC0415

            gradle = gradle_build.GradleBuild(
                self.config, self.command_runner, context.layout, image, workdir, tests=self.tests
            ).build(gradle_roots)
            if gradle.stop is not None:
                return gradle.stop
            known = {module.folder for module in modules}
            for module in gradle.modules:
                if module.folder in known:
                    continue
                modules.append(module)
                if module.folder in gradle.outputs:
                    project_outputs[module.folder] = gradle.outputs[module.folder]
            for folder, dependencies in gradle.listed.items():
                listed.setdefault(folder, dependencies)
        launcher_note = ""
        if self.tests:
            modules, launcher_note = self._with_launchers(image, workdir, modules)
        records = _javac_records(workdir)
        modules = [_with_records(module, project_outputs, records) for module in modules]
        result = dataclasses.replace(
            _own_result(image, poms, modules, failures, workdir, profiles, dropped, gradle, len(gradle_roots)),
            listed=tuple(listed.items()),
            artifacts=tuple(sorted(gradle.artifacts.items())) if gradle is not None else (),
            gradle_read=tuple(gradle.read) if gradle is not None else (),
            unresolved=tuple(sorted(gradle.unresolved.items())) if gradle is not None else (),
        )
        notes = launcher_note
        if parents:
            notes += f" The parent pom(s) failed first. {prose.sentences(parents[:2])}"
        maven_failed = any(not module.built and module.folder in maven_folders for module in modules)
        if maven_failed and not self.config.java_build_skip_plugins():
            notes += (
                " A plugin that downloads while it runs, such as Spotless, fails with no network. The setting"
                " java_build_skip_plugins = true skips the plugins that change no class file."
            )
        return dataclasses.replace(result, message=result.message + notes) if notes else result

    def _maven(
        self,
        image: str,
        workdir: Path,
        commands: list[str],
        log: Path,
        *,
        network: str | None,
        cwd: str = _SRC,
    ) -> JavaBuild | None:
        """Runs Maven commands in one container, with their output in a log. Returns a result only to stop."""
        script = "set -u; mkdir -p /work/home /work/meta /work/logs; cd " + cwd + "; " + "; ".join(
            f"{{ {command} ; }} >>{_WORK}/logs/{log.name} 2>&1" for command in commands
        )
        argv = self._argv(image, workdir, ["-c", script], network=network, env=_OWN_ENV)
        timeout = _RESOLVE_TIMEOUT if network is None else _BUILD_TIMEOUT
        result = self.command_runner.run(argv, timeout=timeout)
        if result.exit_code != 0 and image_missing(result.stderr):
            return _none(
                base.RunnerStatus.SKIPPED,
                f"The Java build image {image} is not built. Build it with containers/java-build/build.sh.",
            )
        return None

    def _with_launchers(
        self, image: str, workdir: Path, modules: list[JavaModule]
    ) -> tuple[list[JavaModule], str]:
        """Adds the JUnit jars that Surefire adds while the tests run to each test classpath that lacks them.

        A tool that runs JUnit 5 tests itself, such as PIT or Jazzer, needs the JUnit Platform launcher, at the
        version of the target's platform. When a module names the Jupiter API but no engine, it needs the Jupiter
        engine too, at the API's version, with the platform engine. Surefire resolves these while the tests run, so a
        project's test classpath often lacks them. The copy runs with the network grant of the build, and puts the
        jars under /work even when the image holds them. The note names each jar that the copy did not give, with
        Maven's first error, since the log goes with the scratch folder.
        """
        needed = {module.folder: coordinates for module in modules if (coordinates := junit_needed(module.classpath))}
        wanted = sorted({item for coordinates in needed.values() for item in coordinates})
        if not wanted:
            return modules, ""
        copies = [
            f"{_MAVEN} {DEPENDENCY_PLUGIN}:copy -Dartifact={quote(item)} -DoutputDirectory={_WORK}/deps/launcher"
            for item in wanted
        ]
        log = workdir / "logs" / "launcher.log"
        self._maven(image, workdir, copies, log, network=None, cwd=_WORK)
        result = []
        for module in modules:
            jars = [
                jar
                for item in needed.get(module.folder, ())
                if (jar := workdir / "deps" / "launcher" / _jar_name(item)).is_file()
            ]
            if jars:
                module = dataclasses.replace(module, classpath=(*module.classpath, *jars))
            result.append(module)
        missing = [item for item in wanted if not (workdir / "deps" / "launcher" / _jar_name(item)).is_file()]
        if not missing:
            return result, ""
        error = _failure_line(log)
        return result, (
            f" ForePass could not copy {', '.join(missing)}, which a tool that runs the tests needs."
            + (f" {error}" if error else "")
        )

    # Shared parts.

    def _prepare(self, context: base.RunnerContext, target: Path) -> Path | None:
        """Copies the target to a fresh scratch folder, with the folders that the build needs."""
        workdir = context.layout.run_dir / "scratch" / TOOL_ID
        self._workdir = workdir
        shutil.rmtree(workdir, ignore_errors=True)
        try:
            workdir.mkdir(parents=True)
            shutil.copytree(
                target, workdir / "src", ignore=exclusions.build_copy_ignore(context.layout.output_root), symlinks=True
            )
        except (shutil.Error, OSError):
            return None
        for name in ("home", "m2", "meta", "logs", "deps"):
            (workdir / name).mkdir(exist_ok=True)
        return workdir

    def _argv(
        self, image: str, workdir: Path, command: list[str], *, network: str | None, env: dict[str, str]
    ) -> list[str]:
        return container.build_run_command(
            runtime=self.config.container_runtime(),
            image=image,
            command=command,
            mounts=[container.Mount(source=workdir, target=_WORK, read_only=False)],
            network=network,
            workdir=_WORK,
            env=env,
            # The script runs under sh, so an entry point of the image cannot wrap it.
            entrypoint="sh",
        )

    def _image_present(self, image: str) -> bool:
        argv = [self.config.container_runtime(), "image", "inspect", "--format", "{{.Id}}", image]
        try:
            result = self.command_runner.run(argv, timeout=60.0)
        except (process.CommandNotFoundError, process.CommandTimeoutError):
            return False
        return result.exit_code == 0 and bool(result.stdout.strip())


class JavaBuildRunner:
    """Reports the Java build stage in the run summary. It has no findings of its own."""

    def __init__(self, stage: JavaBuildStage) -> None:
        self._stage = stage

    @property
    def name(self) -> str:
        """Returns the unique runner name."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Builds the target, or reads the build that a consumer started, and reports it."""
        build = self._stage.result(context)
        ran = build.status is base.RunnerStatus.RAN
        log = sarif.build_log(TOOL_ID, [], information_uri=_INFO_URI) if ran else None
        result = base.RunnerResult(tool_id=TOOL_ID, status=build.status, sarif=log, message=build.message)
        return base.from_build(result, build)


# The modules of ForePass's own build.


@dataclass(frozen=True)
class _Project:
    """One project of an effective pom."""

    artifact_id: str
    name: str
    packaging: str
    directory: str
    source_directory: str
    output_directory: str
    release: str | None
    processors: tuple[str, ...]
    test_source_directory: str = ""
    test_output_directory: str = ""
    plugins: tuple[maven_pom.Element, ...] = ()


def _effective_projects(path: Path) -> list[_Project]:
    """Returns the projects of an effective pom that Maven's help plugin wrote, or [] when it is missing."""
    try:
        root = maven_pom.parse(read_inside(path))
    except maven_pom.PomError:
        return []
    projects = list(root.children_named("project")) if root.tag == "projects" else [root]
    return [_project(project) for project in projects if project.tag == "project"]


def _project(project: maven_pom.Element) -> _Project:
    build = project.child("build")
    properties = project.child("properties")
    compiler = _compiler_plugin(build)
    configurations = []
    if compiler is not None:
        configurations.append(compiler.child("configuration"))
        executions = compiler.child("executions")
        for execution in executions.children_named("execution") if executions is not None else []:
            configurations.append(execution.child("configuration"))
    release = None
    for configuration in configurations:
        if configuration is not None and (configuration.text_of("release") or configuration.text_of("source")):
            release = configuration.text_of("release") or configuration.text_of("source")
            break
    if release is None and properties is not None:
        release = properties.text_of("maven.compiler.release") or properties.text_of("maven.compiler.source") or None
    managed = _managed_versions(project)
    processors: list[str] = []
    for configuration in configurations:
        paths = configuration.child("annotationProcessorPaths") if configuration is not None else None
        for item in paths.children_named("path") if paths is not None else []:
            coordinate = _processor(item, managed)
            if coordinate:
                processors.append(coordinate)
    return _Project(
        artifact_id=project.text_of("artifactId"),
        name=project.text_of("name") or project.text_of("artifactId"),
        packaging=project.text_of("packaging") or "jar",
        directory=build.text_of("directory") if build is not None else "",
        source_directory=build.text_of("sourceDirectory") if build is not None else "",
        output_directory=build.text_of("outputDirectory") if build is not None else "",
        release=release or None,
        processors=tuple(processors),
        test_source_directory=build.text_of("testSourceDirectory") if build is not None else "",
        test_output_directory=build.text_of("testOutputDirectory") if build is not None else "",
        plugins=tuple(_plugins(build)),
    )


def _plugins(build: maven_pom.Element | None) -> list[maven_pom.Element]:
    plugins = build.child("plugins") if build is not None else None
    return list(plugins.children_named("plugin")) if plugins is not None else []


def _compiler_plugin(build: maven_pom.Element | None) -> maven_pom.Element | None:
    plugins = build.child("plugins") if build is not None else None
    for plugin in plugins.children_named("plugin") if plugins is not None else []:
        if plugin.text_of("artifactId") == "maven-compiler-plugin":
            return plugin
    return None


def _managed_versions(project: maven_pom.Element) -> dict[str, str]:
    managed = project.path("dependencyManagement", "dependencies")
    versions: dict[str, str] = {}
    for dependency in managed.children_named("dependency") if managed is not None else []:
        key = f"{dependency.text_of('groupId')}:{dependency.text_of('artifactId')}"
        versions.setdefault(key, dependency.text_of("version"))
    return versions


def _processor(item: maven_pom.Element, managed: dict[str, str]) -> str | None:
    """Returns a processor path as "group:artifact:version[:type[:classifier]]", or None when it is incomplete."""
    group, artifact = item.text_of("groupId"), item.text_of("artifactId")
    version = item.text_of("version") or managed.get(f"{group}:{artifact}", "")
    if not (group and artifact and version) or "${" in version:
        return None
    kind, classifier = item.text_of("type") or "jar", item.text_of("classifier")
    if classifier:
        return f"{group}:{artifact}:{version}:{kind}:{classifier}"
    return f"{group}:{artifact}:{version}" if kind == "jar" else f"{group}:{artifact}:{version}:{kind}"


LAUNCHER = "org.junit.platform:junit-platform-launcher"
_ENGINE_JAR = re.compile(r"junit-platform-engine-(?P<version>\d[\w.-]*)\.jar")


JUPITER_ENGINE = "org.junit.jupiter:junit-jupiter-engine"
PLATFORM_ENGINE = "org.junit.platform:junit-platform-engine"
_JUPITER_API_JAR = re.compile(r"junit-jupiter-api-(?P<version>\d[\w.-]*)\.jar")


def platform_version(jupiter: str) -> str:
    """Returns the JUnit Platform version of a Jupiter version: 1.x.y for Jupiter 5.x.y, the same from JUnit 6 on."""
    return "1." + jupiter[2:] if jupiter.startswith("5.") else jupiter


def junit_needed(classpath: Sequence[Path]) -> list[str]:
    """Returns the coordinates of the JUnit jars that Surefire would add to a test classpath that lacks them.

    Per Surefire's documentation of the JUnit Platform, a project that names only the Jupiter API gets the Jupiter
    engine of the API's version. A tool that runs the tests also needs the platform launcher.
    """
    names = [path.name for path in classpath]
    needed: list[str] = []
    platform = next((match.group("version") for name in names if (match := _ENGINE_JAR.fullmatch(name))), None)
    api = next((match.group("version") for name in names if (match := _JUPITER_API_JAR.fullmatch(name))), None)
    if api is not None and not any(name.startswith("junit-jupiter-engine-") for name in names):
        needed.append(f"{JUPITER_ENGINE}:{api}")
        if platform is None:
            platform = platform_version(api)
            needed.append(f"{PLATFORM_ENGINE}:{platform}")
    if platform is not None and not any(name.startswith("junit-platform-launcher-") for name in names):
        needed.append(f"{LAUNCHER}:{platform}")
    return needed


def _jar_name(coordinates: str) -> str:
    """Returns the file name that dependency:copy gives an artifact, such as junit-platform-launcher-1.11.4.jar."""
    _group, artifact, version = coordinates.split(":")
    return f"{artifact}-{version}.jar"


def _own_module(
    workdir: Path, project: _Project, reasons: dict[str, str], first_error: str = ""
) -> JavaModule | None:
    folder = _module_folder(workdir, project)
    host = workdir / "src" / folder if folder else workdir / "src"
    output = host_path(workdir, project.output_directory)
    classpath_file = host / _OWN_CLASSPATH
    candidates = (_relative_source(workdir, project.source_directory), _generated(host, workdir))
    sources = tuple(relative for relative in candidates if relative and (workdir / "src" / relative).is_dir())
    if output is None or not resolves_inside(output, workdir) or not output.is_dir() or not classpath_file.is_file():
        reason = reasons.get(project.artifact_id)
        if reason is None and not sources:
            # A module with no Java source, such as one of resources only, has nothing for the tools to read.
            return None
        # Maven names the project for most failures. A plugin that does not resolve names none, so the first
        # error of the log stands in.
        reason = reason or first_error or "Maven did not compile it. A module that it depends on may have failed."
        return JavaModule(folder=folder, classes=None, sources=sources, release=project.release, reason=reason)
    test_output = host_path(workdir, project.test_output_directory) if project.test_output_directory else None
    test_classes = test_output if test_output is not None and resolves_inside(test_output, workdir) else None
    test_source = _relative_source(workdir, project.test_source_directory) if project.test_source_directory else ""
    return JavaModule(
        folder=folder,
        classes=output,
        classpath=_classpath(workdir, classpath_file),
        dependencies=listed_dependencies(read_inside(host / _OWN_DEPENDENCIES)),
        sources=sources,
        release=project.release,
        test_classes=test_classes if test_classes is not None and test_classes.is_dir() else None,
        test_sources=((test_source,) if test_source and (workdir / "src" / test_source).is_dir() else ())
        + other_source_folders(workdir, folder, "test"),
        pitest=_pitest_config(project.plugins),
        other_sources=other_source_folders(workdir, folder, "main"),
    )


# The source folders of Maven's plugins for other languages, by default: GMavenPlus, kotlin-maven-plugin, and
# scala-maven-plugin. Each writes its classes into the Java class folder (#483).
_OTHER_LANGUAGES = ("groovy", "kotlin", "scala")


def other_source_folders(workdir: Path, folder: str, kind: str) -> tuple[str, ...]:
    """Returns each default source folder of another language that a Maven module holds, relative to the target root.

    The kind is "main" or "test", such as "src/main/kotlin" or "src/test/groovy".
    """
    found = []
    for language in _OTHER_LANGUAGES:
        relative = "/".join(part for part in (folder, "src", kind, language) if part)
        path = workdir / "src" / relative
        if path.is_dir() and not path.is_symlink() and resolves_inside(path, workdir):
            found.append(relative)
    return tuple(found)


def _pitest_config(plugins: Sequence[maven_pom.Element]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Returns each parameter of the pitest-maven plugin's configuration, with its values."""
    for plugin in plugins:
        if plugin.text_of("artifactId") != "pitest-maven":
            continue
        configuration = plugin.child("configuration")
        return _pitest_parameters(configuration) if configuration is not None else ()
    return ()


def _pitest_parameters(configuration: maven_pom.Element) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Returns each parameter of a pitest-maven configuration element, with its values."""
    pairs = []
    for parameter in configuration.children:
        if parameter.children:
            values = tuple(item.text for item in parameter.children if item.text)
        else:
            values = tuple(part.strip() for part in parameter.text.split(",") if part.strip())
        pairs.append((parameter.tag, values))
    return tuple(pairs)


def _pom_pitest(pom: Path, root: Path) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Returns the pitest-maven configuration of a module's pom and its parents, for the target's own build.

    ForePass runs no Maven of its own then, so it has no effective pom. It reads the pom files instead. The
    nearest pom wins for each parameter, and in a pom the plugins come before the pluginManagement. A direct call
    such as `mvn pitest:mutationCoverage` takes the configuration of the pluginManagement too. Profiles are not
    read, and a value with a property that the chain does not define is left out.
    """
    if not pom.is_file():
        return ()
    try:
        chain, _complete = maven_pom.parent_chain(root, pom, maven_pom.read(pom))
    except maven_pom.PomError:
        return ()
    defined = maven_pom.properties(chain)
    found: dict[str, tuple[str, ...]] = {}
    for _path, project in chain:
        for section in (("build", "plugins"), ("build", "pluginManagement", "plugins")):
            plugins = project.path(*section)
            for plugin in plugins.children_named("plugin") if plugins is not None else ():
                configuration = plugin.child("configuration")
                if plugin.text_of("artifactId") != "pitest-maven" or configuration is None:
                    continue
                for name, values in _pitest_parameters(configuration):
                    resolved = [maven_pom.resolve(value, defined) for value in values]
                    found.setdefault(name, tuple(item[0] for item in resolved if item is not None))
    return tuple(found.items())


def _javac_records(workdir: Path) -> dict[str, list[tuple[str, ...]]]:
    """Returns the recorded javac calls of ForePass's build, by the class folder that each call writes."""
    folder = workdir / _RECORDS
    records: dict[str, list[tuple[str, ...]]] = {}
    if not folder.is_dir():
        return records
    for path in sorted(folder.glob("*.args")):
        args = parse_javac_record(read_inside(path))
        output = next((args[index + 1] for index, arg in enumerate(args[:-1]) if arg == "-d"), None)
        if output is not None:
            records.setdefault(output.rstrip("/"), []).append(tuple(_from_image(arg) for arg in args))
    return records


# The escapes of a quoted argument in a javac argument file, per the Tokenizer of javac's CommandLine in JDK 21.
# plexus-compiler's quoteArgument writes a backslash, a quote, and each of these characters with them.
_ARGFILE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "f": "\f"}


def parse_javac_record(text: str) -> list[str]:
    """Returns the arguments of a plexus-compiler argument file, which writes each one quoted, on its own line.

    A quoted argument keeps javac's escapes: a backslash before n, r, t, or f is that character, and a backslash
    before any other character is that character.
    """
    args: list[str] = []
    for line in text.splitlines():
        if len(line) >= 2 and line.startswith('"') and line.endswith('"'):
            args.append(re.sub(r"\\(.)", lambda match: _ARGFILE_ESCAPES.get(match.group(1), match.group(1)),
                               line[1:-1]))
        elif line.strip():
            args.append(line.strip())
    return args


def _from_image(arg: str) -> str:
    """Returns an argument with each jar of the image's repository at its copy under /work/deps."""
    return arg.replace(f"{_IMAGE_REPOSITORY}/", f"{_WORK}/deps{_IMAGE_REPOSITORY}/")


def _with_records(
    module: JavaModule, outputs: dict[str, str], records: dict[str, list[tuple[str, ...]]]
) -> JavaModule:
    output = outputs.get(module.folder, "").rstrip("/")
    calls = records.get(output) if output else None
    return dataclasses.replace(module, javac=tuple(calls)) if calls and module.built else module


def _module_folder(workdir: Path, project: _Project) -> str:
    """Returns the module folder, relative to the copy, from the project's build folder."""
    directory = host_path(workdir, project.directory)
    base_folder = directory.parent if directory is not None else None
    if base_folder is None:
        return ""
    try:
        relative = base_folder.relative_to(workdir / "src").as_posix()
    except ValueError:
        return ""
    return "" if relative == "." else relative


def host_path(workdir: Path, container_path: str) -> Path | None:
    """Returns the host path of a path under /work, or None for any other path."""
    if not container_path.startswith(_WORK + "/"):
        return None
    return workdir / container_path[len(_WORK) + 1:]


def _relative_source(workdir: Path, source_directory: str) -> str:
    host = host_path(workdir, source_directory)
    if host is None:
        return ""
    try:
        return host.relative_to(workdir / "src").as_posix()
    except ValueError:
        return ""


def _generated(module: Path, workdir: Path) -> str:
    generated = module / "target" / "generated-sources" / "annotations"
    if not generated.is_dir():
        return ""
    return generated.relative_to(workdir / "src").as_posix()


def listed_dependencies(text: str) -> tuple[tuple[str, str], ...]:
    """Returns each group:artifact:version and its scope from the output of `dependency:list`, in order."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        match = _LISTED.match(line)
        if match:
            found.setdefault(f"{match['group']}:{match['artifact']}:{match['version']}", match["scope"])
    return tuple(found.items())


def _classpath(workdir: Path, classpath_file: Path) -> tuple[Path, ...]:
    """Returns the host paths of a classpath file's entries that sit under /work."""
    text = read_inside(classpath_file)
    entries = [entry.strip() for entry in re.split(r"[:\n]", text) if entry.strip()]
    paths = [host_path(workdir, entry) for entry in entries]
    return tuple(path for path in paths if path is not None and resolves_inside(path, workdir))


def maven_cause(line: str, target: Path | None = None) -> str:
    """Returns fixed text for the cause in a line of Maven's log, or "" when ForePass does not know it (#513).

    The text names only what a strict pattern matches: a Maven coordinate, or a Java file of the target and its line.

    Args:
        line: One line of Maven's log.
        target: The target root, so that a Java file is named only when it is the target's own.
    """
    compiled = _JAVAC_ERROR.search(line)
    if compiled is not None:
        path = compiled["path"]
        if target is not None and resolves_inside(target / path, target) and (target / path).is_file():
            return f"It did not compile: javac reports an error in {path} at line {compiled['line']}."
        return "It did not compile."
    plugin = _PLUGIN.search(line)
    if plugin is not None:
        return f"Maven could not resolve the plugin {plugin['plugin']} or one of its dependencies."
    for words, text in _MAVEN_CAUSES:
        if words in line:
            return text
    goal = _GOAL.search(line)
    return f"Maven's goal {goal['goal']} failed." if goal is not None else ""


def _failure_reasons(log: Path) -> dict[str, str]:
    """Returns, for each project that failed, fixed text for the reason in Maven's log."""
    reasons: dict[str, str] = {}
    for line in read_inside(log).splitlines():
        match = _FAILED_GOAL.search(line)
        if match:
            reasons.setdefault(match.group("project"), maven_cause(line) or "A Maven goal failed.")
    return reasons


def _skipped_projects(log: Path) -> set[str]:
    """Returns the name of each project that Maven's reactor summary marks as skipped."""
    entries = (_SUMMARY_ENTRY.match(line) for line in read_inside(log).splitlines())
    return {entry.group("name").strip() for entry in entries if entry and entry.group("status") == "SKIPPED"}


def _failure_line(log: Path, target: Path | None = None) -> str:
    """Returns fixed text for the first error in Maven's log, or "" when it has none."""
    lines = read_inside(log).splitlines()
    # The reactor summary and the closing lines of a failed build are not the cause, so they are left out.
    errors = [
        line
        for line in lines
        if line.startswith("[ERROR]")
        and len(line.strip()) > 8
        and not _SUMMARY_LINE.search(line)
        and "BUILD FAILURE" not in line
    ]
    if not errors:
        return ""
    return next((cause for cause in (maven_cause(line, target) for line in errors) if cause),
                "Maven reported an error. Run the build yourself to see it.")


def _own_result(
    image: str,
    poms: list[str],
    modules: list[JavaModule],
    failures: list[str],
    workdir: Path,
    profiles: list[str],
    dropped: int = 0,
    gradle: "gradle_build.Outcome | None" = None,
    gradle_builds: int = 0,
) -> JavaBuild:
    built = [module for module in modules if module.built]
    failed = [module for module in modules if not module.built]
    steps = []
    if poms:
        steps.append(f"its download goals for {len(poms)} Maven project(s)")
    if gradle_builds:
        steps.append(f"the download step of {gradle_builds} Gradle build(s)")
    compiled = f"compiled {len(built)} of {len(modules)} module(s) with no network" if modules else "compiled no module"
    parts = [f"ForePass's own build ran in {image}, with the network. It ran {' and '.join(steps)}. It {compiled}."]
    if gradle is not None and gradle.versions:
        versions = sorted(set(gradle.versions.values()), key=_version_key)
        parts.append(
            f" Gradle {', '.join(versions)} ran, as the wrapper or java_build_gradle_version names it, after"
            " ForePass checked Gradle's SHA-256 and PGP signature."
        )
    if gradle is not None:
        parts.extend(f" {note}" for note in gradle.notes)
    if dropped:
        parts.append(f" It removed {dropped} file(s) of .mvn folders from the copy, as java_build_maven_config says.")
    if profiles:
        parts.append(
            f" It enabled the Maven profile(s) {', '.join(profiles[:8])}, which add modules. The setting"
            " java_build_profiles names others."
        )
    if failed:
        # Each module's reason is a sentence of its own, so no list of reasons joins with a semicolon (#294).
        shown = " ".join(f"/{module.folder or ''}: {module.reason.rstrip('.')}." for module in failed[:3])
        parts.append(
            f" {len(failed)} module(s) did not compile, so the tools that read class files skip them. {shown}"
            " ForePass's build cannot download a dependency from a private repository. The target's own build can"
            " build such a module, with java_build_command and java_build_image."
        )
    if failures:
        parts.append(f" Maven could not read {len(failures)} project(s). " + " ".join(
            f"{failure.rstrip('.')}." for failure in failures[:3]))
    status = base.RunnerStatus.RAN if built else base.RunnerStatus.FAILED
    return JavaBuild("forepass", status, "".join(parts), tuple(modules), workdir)


# The modules of the target's own build.


def module_build_file(root: Path, folder: str) -> str:
    """Returns the target-relative build file that a finding of a module names.

    It is the module's pom.xml or Gradle build file. A Gradle project with no build file of its own takes its setup
    from a build above it, so the nearest Gradle build file or settings file above the folder stands in.
    """
    current = Path(folder) if folder else Path()
    for name in ("pom.xml", "build.gradle.kts", "build.gradle"):
        if (root / current / name).is_file():
            return (current / name).as_posix()
    for parent in current.parents:
        for name in ("build.gradle.kts", "build.gradle", "settings.gradle.kts", "settings.gradle"):
            if (root / parent / name).is_file():
                return (parent / name).as_posix()
    return (current / "pom.xml").as_posix()


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


def _command_modules(target: Path, workdir: Path, classpath_file: str, *, tests: bool = False) -> list[JavaModule]:
    """Returns a module for each folder of the copy with compiled classes or a classpath file.

    For a run that needs the tests, each module also takes its test classes and its test source folder.
    """
    src = workdir / "src"
    folders: set[Path] = set()
    for directory, subdirectories, files in os.walk(src):
        here = Path(directory)
        if classpath_file in files:
            folders.add(here)
        for class_folder in _CLASS_FOLDERS:
            if (here / class_folder).is_dir() and resolves_inside(here / class_folder, workdir):
                folders.add(here)
        subdirectories[:] = [name for name in subdirectories if name not in (".git", "node_modules")]
    modules: list[JavaModule] = []
    for folder in sorted(folders):
        relative = folder.relative_to(src).as_posix()
        relative = "" if relative == "." else relative
        found = [
            folder / item
            for item in _CLASS_FOLDERS
            if (folder / item).is_dir() and resolves_inside(folder / item, workdir)
        ]
        classes = found[0] if found else folder / _CLASS_FOLDERS[0]
        rewritten = folder / f"{classpath_file}.forepass"
        classpath = _classpath(workdir, rewritten) if rewritten.is_file() else ()
        candidates = (_in(relative, "src/main/java"), _generated(folder, workdir))
        sources = tuple(item for item in candidates if item and (src / item).is_dir())
        if not classes.is_dir() and not sources:
            # A folder with a classpath file and no Java code, such as an aggregator pom, is not a module to check.
            continue
        release = _pom_release(target / relative / "pom.xml" if relative else target / "pom.xml", target)
        if found:
            module = JavaModule(relative, classes, classpath, sources, release, "", rewritten.is_file())
            if tests:
                module = _with_tests(module, folder, src, workdir, relative)
                pom = target / relative / "pom.xml" if relative else target / "pom.xml"
                module = dataclasses.replace(module, pitest=_pom_pitest(pom, target))
            modules.append(module)
        else:
            reason = "The build left no target/classes or build/classes/java/main folder."
            modules.append(JavaModule(relative, None, (), sources, release, reason))
    return modules


def _with_tests(module: JavaModule, folder: Path, src: Path, workdir: Path, relative: str) -> JavaModule:
    """Returns the module with the test classes and the test source folder that the target's command left."""
    test_classes = next(
        (
            folder / item
            for item in _TEST_CLASS_FOLDERS
            if (folder / item).is_dir() and resolves_inside(folder / item, workdir)
        ),
        None,
    )
    test_source = _in(relative, _TEST_SOURCES)
    return dataclasses.replace(
        module,
        test_classes=test_classes,
        test_sources=(test_source,) if (src / test_source).is_dir() else (),
    )


def _pom_release(pom: Path, root: Path) -> str | None:
    """Returns the release that a pom's properties set, through its parents, or None."""
    if not pom.is_file():
        return None
    try:
        chain, _ = maven_pom.parent_chain(root, pom, maven_pom.read(pom))
    except maven_pom.PomError:
        return None
    defined = maven_pom.properties(chain)
    for key in ("maven.compiler.release", "maven.compiler.source"):
        if key in defined:
            resolved = maven_pom.resolve(defined[key].value, defined)
            if resolved is not None and "${" not in resolved[0]:
                return resolved[0]
    return None


# The reactor roots and the copy.


def _reactor_roots(target: Path, context: base.RunnerContext) -> list[str]:
    """Returns each pom that no other pom lists as a module, leaving out test fixtures."""
    poms = [pom for pom in maven_pom.pom_files(target, context.scope) if not _FIXTURE.search(pom)]
    listed: set[str] = set()
    for pom in poms:
        try:
            project = maven_pom.read(target / pom)
        except maven_pom.PomError:
            continue
        folder = Path(pom).parent
        groups = [project.child("modules")]
        profiles = project.child("profiles")
        for profile in profiles.children_named("profile") if profiles is not None else []:
            groups.append(profile.child("modules"))
        for group in groups:
            for module in group.children_named("module") if group is not None else []:
                name = module.text.strip() if module.text else ""
                if not name:
                    continue
                path = Path(os.path.normpath(folder / name))
                listed.add((path if name.endswith(".xml") else path / "pom.xml").as_posix())
    return [pom for pom in poms if pom not in listed]


def _module_profiles(target: Path, context: base.RunnerContext) -> list[str]:
    """Returns the id of each profile that adds modules, in any pom outside the test fixtures, sorted.

    Maven turns off a pom's `activeByDefault` profiles when `-P` turns on another profile of that pom. So when a
    profile adds modules, the list names each `activeByDefault` profile too, and those stay on.
    """
    ids: set[str] = set()
    defaults: set[str] = set()
    for pom in maven_pom.pom_files(target, context.scope):
        if _FIXTURE.search(pom):
            continue
        try:
            project = maven_pom.read(target / pom)
        except maven_pom.PomError:
            continue
        profiles = project.child("profiles")
        for profile in profiles.children_named("profile") if profiles is not None else []:
            modules = profile.child("modules")
            profile_id = profile.text_of("id")
            if not profile_id:
                continue
            if modules is not None and any(True for _ in modules.children_named("module")):
                ids.add(profile_id)
            activation = profile.child("activation")
            if activation is not None and activation.text_of("activeByDefault").lower() == "true":
                defaults.add(profile_id)
    return sorted(ids | defaults) if ids else []


def _overlaps(folder: str, slice_paths: Sequence[str]) -> bool:
    """Returns whether a module folder holds part of a slice, or lies in it. The root module holds each path."""
    folder = folder.strip("/")
    if not folder:
        return True
    return any(
        item == folder or item.startswith(folder + "/") or folder.startswith(item + "/") for item in slice_paths
    )


def _has_java(target: Path, context: base.RunnerContext) -> bool:
    for directory, subdirectories, files in os.walk(target):
        relative = Path(directory).relative_to(target)
        subdirectories[:] = [
            name
            for name in subdirectories
            if name not in _SKIP_DIRS and not context.scope.excludes((relative / name).as_posix())
        ]
        if any(name.endswith(".java") for name in files):
            return True
    return False


# Small helpers.


def _none(status: base.RunnerStatus, message: str) -> JavaBuild:
    return JavaBuild("none", status, message)


def _marker_value(stdout: str, marker: str) -> str | None:
    for line in stdout.splitlines():
        if line.startswith(marker + "\t"):
            return line.split("\t", 1)[1].strip()
    return None


def read_inside(path: Path) -> str:
    """Returns the text of a file that a build container wrote, or "" when it is not a plain file of the work folder.

    Code of the target runs with the work folder writable, so it can replace a log or a classpath file with a link to
    a file of the host. ForePass reads a file only when it is no link and its folder resolves inside the work folder.
    """
    if not resolves_inside(path, _work_root(path)) or path.is_symlink() or not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")[: 16 * 1024 * 1024]
    except OSError:
        return ""


def resolves_inside(path: Path, workdir: Path | None) -> bool:
    """Returns whether a path resolves inside the work folder, links followed."""
    if workdir is None:
        return False
    try:
        return path.resolve(strict=True).is_relative_to(workdir.resolve(strict=True))
    except (OSError, RuntimeError):
        return False


def _work_root(path: Path) -> Path | None:
    """Returns the work folder of the stage that holds a path: the nearest folder named java-build under scratch."""
    for parent in path.parents:
        if parent.name == TOOL_ID and parent.parent.name == "scratch":
            return parent
    return None


def release_number(release: str | None) -> int | None:
    """Returns the feature release of a release value, such as 8 for "1.8" and 17 for "17", or None."""
    text = (release or "").strip()
    text = text.removeprefix("1.") if text.startswith("1.") else text
    return int(text) if text.isdigit() else None


def jdk_for(release: str | None) -> int | None:
    """Returns the JDK of the Java images that a module of this release runs on, or None when none covers it.

    A module of no known release runs on JDK 21, the JDK of ForePass's build.
    """
    number = release_number(release)
    if number is None:
        return min(JDK_HOMES)
    return next((jdk for jdk in sorted(JDK_HOMES) if jdk >= number), None)


def newest_jdk(modules: Sequence["JavaModule"]) -> int:
    """Returns the JDK for a tool that reads all modules in one run: the newest JDK that one of them needs.

    A JDK runs the classes of older releases, so a run of SpotBugs or PMD over a module of Java 25 and a module of
    Java 17 runs on JDK 25. A module newer than every JDK gives the newest one.
    """
    return max((jdk_for(module.release) or max(JDK_HOMES) for module in modules), default=min(JDK_HOMES))


def jdk_env(jdk: int) -> dict[str, str]:
    """Returns the environment that points a Java image at one of its JDKs."""
    return {"JAVA_HOME": JDK_HOMES[jdk]}


def image_missing(stderr: str) -> bool:
    lowered = stderr.lower()
    return base.image_missing(lowered)


def quote(value: str) -> str:
    """Quotes a value for the shell."""
    return "'" + value.replace("'", "'\\''") + "'"


def _in(folder: str, name: str) -> str:
    return f"{folder}/{name}" if folder else name


def _drop_maven_config(root: Path) -> int:
    """Removes the configuration files of each `.mvn` folder of the copy, and returns how many it removed."""
    removed = 0
    for directory, subdirectories, files in os.walk(root):
        if Path(directory).name == ".mvn":
            for name in _MAVEN_CONFIG_FILES:
                if name in files:
                    Path(directory, name).unlink(missing_ok=True)
                    removed += 1
        subdirectories[:] = [item for item in subdirectories if item != ".git"]
    return removed


def _remove_named(root: Path, name: str) -> None:
    """Removes each file with a name under a folder of the copy."""
    for directory, _subdirectories, files in os.walk(root):
        if name in files:
            Path(directory, name).unlink(missing_ok=True)


def _remove_if_empty(folder: Path) -> None:
    try:
        folder.rmdir()
    except OSError:
        pass
