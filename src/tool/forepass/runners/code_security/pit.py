# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2b5fbe08-9e33-4d65-b62b-1930772699a0
# Created: 2026

# COMPONENT: ForePassPitRunner
# PURPOSE: Runs PIT, the mutation tester for Java, on the modules of a build with tests, for row T10-05 of
#   `forepass mutate`.
# RELATES: [[ForePassJavaBuildStage]] [[ForePassMutateTrack]] [[ForePassCategories]] [[ForePassContainer]]
# FLOW: mutate track -> PitRunner.run -> one PIT container per module -> mutations.xml -> findings per line -> SARIF
# SECURITY: PIT runs the target's tests, in the self-built image, with no network, as a non-root user, on a
#           read-only mount of the build's copy. It writes only to its own report folder.

"""The PIT runner.

PIT changes the compiled code of a module one small step at a time, such as
`>=` to `>`, and runs the tests that cover the changed line. Each change is a
mutant. A mutant that a test catches is KILLED. A mutant that every test passes
is SURVIVED, so the tests run the line but do not check what it does. A mutant
on a line that no test runs is NO_COVERAGE.

The runner reports one warning per line:

- `pit.survived` for a line with a mutant that survived.
- `pit.no-coverage` for a line whose mutants no test runs, unless the setting
  `pit_no_coverage = false` drops them.

PIT runs once per module, with the module's test-scope classpath. The slice of
the run, from the options of `forepass mutate` or the settings `mutate_modules`
and `mutate_classes`, narrows the modules and the classes. PIT skips a failing
test, and the note names each one, since the lines that only it runs show as
NO_COVERAGE.

Per decision D36, the runner honors the parts of a module's pitest-maven
configuration that describe the tests: which tests run, their groups, their
time limits, and their JVM options. It adds the module's mutators to PIT's
default set. It drops the parts that leave code out, and the note names them.
PIT's own annotations `@DoNotMutate` and `@CoverageIgnore` keep a method or
class out. A strict inline suppression mode drops them, and keeps only
`@Generated`, since generated code has no test of its own.
"""

import contextlib
import dataclasses
import hashlib
import json
import re
import shlex
import shutil
import tempfile
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from xml.parsers import expat

from forepass.core import container, masking, process, sarif, test_vm, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base
from forepass.runners.code_security import java_build, java_classes

TOOL_ID = "pit"
PIT_VERSION = "1.31.0"
RULE_SURVIVED = "pit.survived"
RULE_NO_COVERAGE = "pit.no-coverage"
_INFO_URI = "https://pitest.org/quickstart/commandline/"
_MAIN = "org.pitest.mutationtest.commandline.MutationCoverageReport"
_WORK = "/work"
_OUT = "/pit"
_IMAGE_MISSING_MARKERS = ("unable to find image", "no such image", "manifest unknown", "image not known")
_NO_TESTS_MARKER = "could not run any tests"
_MAX_LISTED = 4
_MAX_NAMED = 5

# The interfaces that PIT 1.31.0's GroovyFilter reads, in GroovyFilter.isGroovyClass, to drop a class's mutants.
_GROOVY_RUNTIME = ("groovy/lang/", "org/codehaus/groovy/runtime")
# The pitest-maven parameters that describe the tests, with the command-line option of each.
HONORED = {
    "targetTests": "--targetTests",
    "excludedTestClasses": "--excludedTestClasses",
    "excludedGroups": "--excludedGroups",
    "includedGroups": "--includedGroups",
    "includedTestMethods": "--includedTestMethods",
    "excludedRunners": "--excludedRunners",
    "timeoutConstant": "--timeoutConst",
    "timeoutFactor": "--timeoutFactor",
    "jvmArgs": "--jvmArgs",
    "argLine": "--argLine",
}
# The parameters that leave code out of the run, so the runner drops them and names them in the note.
DROPPED = (
    "targetClasses",
    "excludedClasses",
    "excludedMethods",
    "avoidCallsTo",
    "features",
    "maxMutationsPerClass",
    "maxSurviving",
)
# PIT's own default annotation filter, FANN, skips code with any of these simple names. A strict mode keeps only
# Generated, by the filter's annotation parameter.
SUPPRESSING_ANNOTATIONS = ("DoNotMutate", "CoverageIgnore")
_STRICT_FEATURES = "+FANN(annotation[Generated])"

_FAILED_TEST = re.compile(r"SEVERE : Description \[testClass=(?P<cls>[^,\]]+), name=(?P<name>.*)\]\s*$")
_METHOD = re.compile(r"\[method:(?P<method>[^\]]+)\]")
_UNDETECTED = {"SURVIVED": RULE_SURVIVED, "NO_COVERAGE": RULE_NO_COVERAGE}
# PIT names the method again at the end of some descriptions, such as "replaced int return with 0 for a/B::m".
_FOR_METHOD = re.compile(r" for [\w/$]+::[\w$<>]+$")


@dataclass(frozen=True)
class Slice:
    """The part of a target that one `forepass mutate` run covers.

    Attributes:
        modules: The module folders, relative to the target root, "." for the root. Empty means every module.
        classes: PIT class globs, such as "org.example.parser.*". Empty means every class of each module.
    """

    modules: tuple[str, ...] = ()
    classes: tuple[str, ...] = ()

    @property
    def whole(self) -> bool:
        """Returns whether the slice covers the whole target."""
        return not self.modules and not self.classes

    @property
    def key(self) -> str:
        """Returns the folder name of the slice's runs: "all", or "slice-" with a short hash of the slice."""
        if self.whole:
            return "all"
        text = json.dumps({"modules": sorted(self.modules), "classes": sorted(self.classes)}, sort_keys=True)
        return "slice-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]

    def record(self) -> dict[str, list[str]]:
        """Returns the slice as a record for the run."""
        return {"modules": list(self.modules), "classes": list(self.classes)}


@dataclass(frozen=True)
class Mutant:
    """One mutant of PIT's report."""

    status: str
    source_file: str
    mutated_class: str
    method: str
    description: str
    line: int
    killing_test: str = ""


@dataclass
class ModuleRun:
    """What PIT did on one module."""

    folder: str
    mutants: list[Mutant] = dataclasses.field(default_factory=list)
    failed_tests: list[str] = dataclasses.field(default_factory=list)
    timed_out: bool = False
    problem: str = ""
    dropped: list[str] = dataclasses.field(default_factory=list)
    images: tuple[tuple[str, str], ...] = ()
    other_images: int = 0
    # The classes of the module's class folder whose source file is not Java, such as Groovy's, which PIT skipped.
    foreign: int = 0


def read_mutations(text: str) -> list[Mutant]:
    """Reads the mutants of PIT's mutations.xml, keeping each complete one of a report that a run left unfinished.

    PIT writes the report as it goes, a class at a time, with the root attribute partial="true", so a run that stops
    leaves the classes that it finished.
    """
    mutants: list[Mutant] = []
    stack: list[str] = []
    current: dict[str, str] = {}
    texts: list[str] = []

    def start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal current
        stack.append(tag)
        texts.clear()
        if tag == "mutation":
            current = {"status": attrs.get("status", "")}

    def chars(data: str) -> None:
        texts.append(data)

    def end(tag: str) -> None:
        stack.pop()
        if tag == "mutation" and current:
            if current.get("lineNumber", "").isdigit():
                mutants.append(Mutant(
                    status=current["status"],
                    source_file=current.get("sourceFile", ""),
                    mutated_class=current.get("mutatedClass", ""),
                    method=current.get("mutatedMethod", ""),
                    description=current.get("description", ""),
                    line=int(current["lineNumber"]),
                    killing_test=current.get("killingTest", ""),
                ))
            current.clear()
        elif stack and stack[-1] == "mutation":
            current[tag] = "".join(texts).strip()
        texts.clear()

    def refuse(*_args: object) -> None:
        raise ValueError("entity")

    parser = expat.ParserCreate()
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    parser.EntityDeclHandler = refuse
    with contextlib.suppress(expat.ExpatError, ValueError):
        parser.Parse(text, True)
    return mutants


def failed_tests(log: str) -> list[str]:
    """Returns the tests that PIT's verbose log names as failing, which PIT skips, as "Class.method()"."""
    names: list[str] = []
    for line in log.splitlines():
        match = _FAILED_TEST.search(line)
        if match is None:
            continue
        method = _METHOD.search(match.group("name"))
        names.append(f"{match.group('cls')}.{method.group('method')}" if method else match.group("cls"))
    return list(dict.fromkeys(names))


def foreign_classes(classes_dir: Path) -> list[str]:
    """Returns the binary name of each top-level class of a folder that PIT would mutate and that is not Java's.

    A class's SourceFile attribute names its source file, such as "Util.kt". PIT's FAQ says that its mutants of a
    language that it does not support are mostly junk, so by default ForePass mutates the classes of Java files
    only (#483). Maven's Kotlin and Scala plugins write into the Java class folder. PIT's own filter FGROOVY drops
    each mutant of a class with a Groovy runtime interface, so such a class does not count. A class that names no
    source file counts as Java.
    """
    found: set[str] = set()
    for path in classes_dir.rglob("*.class"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            members = java_classes.read_members(path.read_bytes())
        except (OSError, java_classes.ClassFileError):
            continue
        source = members.source_file
        groovy = any(name.startswith(_GROOVY_RUNTIME) for name in members.header.interfaces)
        if source and not source.endswith(".java") and not groovy:
            found.add(members.header.name.split("$", 1)[0].replace("/", "."))
    return sorted(found)


def target_classes(classes_dir: Path) -> list[str]:
    """Returns the PIT globs of each package of a class folder, with no glob under another."""
    packages = sorted({
        ".".join(path.relative_to(classes_dir).parent.parts)
        for path in classes_dir.rglob("*.class")
        if path.is_file() and not path.is_symlink()
    })
    globs: list[str] = []
    for package in packages:
        if package and any(package.startswith(kept[:-1]) for kept in globs):
            continue
        globs.append(f"{package}.*" if package else "*")
        if not package:
            break
    return globs


def pitest_options(pitest: Sequence[tuple[str, Sequence[str]]]) -> tuple[list[str], list[str], list[str]]:
    """Returns the options from a module's pitest-maven configuration, its extra mutators, and the dropped names."""
    options: list[str] = []
    mutators: list[str] = []
    dropped: list[str] = []
    for name, values in pitest:
        usable = [value for value in values if value and "${" not in value and "@{" not in value]
        if name in HONORED and usable:
            joined = " ".join(usable) if name == "argLine" else ",".join(usable)
            options.append(f"{HONORED[name]}={joined}")
        elif name == "mutators":
            mutators += usable
        elif name in DROPPED and values:
            dropped.append(name)
    return options, mutators, dropped


def uses_platform(classpath: Iterable[Path]) -> bool:
    """Returns whether a test classpath holds the JUnit Platform engine, which JUnit 5 and later run on."""
    return any(path.name.startswith("junit-platform-engine-") for path in classpath)


def source_path(mutant: Mutant, sources: Iterable[str], root: Path) -> str | None:
    """Returns the target-relative source file of a mutant, from its class's package and its source file name."""
    package = mutant.mutated_class.rpartition(".")[0].replace(".", "/")
    for folder in sources:
        relative = "/".join(part for part in (folder, package, mutant.source_file) if part)
        if (root / relative).is_file():
            return relative
    return None


def unit_of(folder: str) -> str:
    """Returns the unit name of a module, its folder, or "." for the root module."""
    return folder or "."


def findings(runs: Sequence[ModuleRun], modules: dict[str, java_build.JavaModule], root: Path,
             no_coverage: bool) -> tuple[list[sarif.Finding], int]:
    """Returns one finding per line with an undetected mutant, and how many such lines had no source file."""
    lines: dict[tuple[str, int], list[Mutant]] = defaultdict(list)
    units: dict[tuple[str, int], str] = {}
    skipped: dict[str, int] = {}
    unplaced: set[tuple[str, int]] = set()
    for run in runs:
        if run.problem:
            # A module where no test passed, such as one whose tests all need a container engine, says nothing about
            # its lines, so its note names the problem instead.
            continue
        # A mutant of a Kotlin or Scala class, with pit_other_languages = true, has its file in another folder.
        sources = (*modules[run.folder].sources, *modules[run.folder].other_sources)
        for mutant in run.mutants:
            if mutant.status not in _UNDETECTED:
                continue
            path = source_path(mutant, sources, root)
            if path is None:
                unplaced.add((mutant.mutated_class, mutant.line))
                continue
            lines[(path, mutant.line)].append(mutant)
            units[(path, mutant.line)] = unit_of(run.folder)
            skipped[path] = len(run.failed_tests)
    result: list[sarif.Finding] = []
    for (path, line), mutants in sorted(lines.items()):
        survived = [mutant for mutant in mutants if mutant.status == "SURVIVED"]
        if not survived and not no_coverage:
            continue
        rule = RULE_SURVIVED if survived else RULE_NO_COVERAGE
        listed = survived or mutants
        changes = "; ".join(dict.fromkeys(
            f"{_FOR_METHOD.sub('', mutant.description)} in {mutant.method}" for mutant in listed
        ))
        more = f", and {len(listed) - _MAX_LISTED} more" if len(listed) > _MAX_LISTED else ""
        changes = "; ".join(changes.split("; ")[:_MAX_LISTED]) + more
        if survived:
            message = f"The tests run this line, but none fails when PIT makes {len(survived)} change(s): {changes}."
        elif skipped.get(path):
            # PIT skips a failing test before it measures coverage, so a line that only such a test runs shows here.
            message = (
                f"No passing test runs this line, so no test fails when PIT makes {len(mutants)} change(s): {changes}."
                f" PIT skipped {skipped[path]} failing test(s) of this module, which may run it."
            )
        else:
            message = f"No test runs this line, so no test fails when PIT makes {len(mutants)} change(s): {changes}."
        first = listed[0]
        result.append(sarif.Finding(
            rule_id=rule,
            message=message,
            uri=path,
            start_line=line,
            level="warning",
            fingerprint_key=f"{rule}:{first.mutated_class}#{first.method}",
            properties={"forepass/row": "T10-05", "forepass/unit": units[(path, line)]},
        ))
    return result, len(unplaced)


class PitRunner:
    """Runs PIT on each module of a build with tests."""

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
        build: java_build.JavaBuildStage,
        run_slice: Slice = Slice(),
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner
        self._build = build
        self._slice = run_slice

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Runs PIT on the modules of the slice and returns one finding per line that no test guards."""
        try:
            locked = self._lock.get(TOOL_ID)
            no_coverage = self._config.pit_no_coverage()
            threads = self._config.pit_threads()
            timeout = self._config.pit_timeout_minutes() * 60
        except ForePassError as error:
            return _result(base.RunnerStatus.FAILED, f"PIT did not run: {error}")
        build = self._build.result(context)
        if build.path == "none" or build.workdir is None:
            skipped = _result(base.RunnerStatus.SKIPPED, f"PIT did not run, because no Java build ran. {build.message}")
            return base.no_input(skipped) if build.no_input else skipped
        if not build.built_modules:
            return _result(
                base.RunnerStatus.SKIPPED,
                "PIT did not run, because the Java build compiled no module. The java-build row says why.",
            )
        chosen, unknown = self._chosen(build)
        if not chosen:
            detail = f" The slice names no module of the build: {', '.join(unknown)}." if unknown else ""
            skipped = _result(
                base.RunnerStatus.SKIPPED,
                f"PIT did not run, because no compiled module has compiled tests.{detail}",
            )
            # A slice that names no module of the build is a mistake, so its earlier findings are not fixed.
            return skipped if unknown else base.no_input(skipped, build.unbuilt_paths)

        root = context.target_path.resolve()
        scratch = context.layout.ensure_inside(context.layout.run_dir / "scratch" / TOOL_ID)
        scratch.mkdir(parents=True, exist_ok=True)
        out_dir = Path(tempfile.mkdtemp(prefix="pit-", dir=scratch))
        runs: list[ModuleRun] = []
        session: test_vm.Session | None = None
        try:
            if self._config.test_vm():
                session = test_vm.Session(runner=self._command_runner, runtime=self._config.container_runtime(),
                                          pull=self._config.network_granted("testcontainers"), scratch=out_dir)
                try:
                    session.open(locked.source or locked.digest, build.workdir)
                except test_vm.TestVmError as error:
                    status = base.RunnerStatus.SKIPPED if "does not exist" in str(error) else base.RunnerStatus.FAILED
                    return _result(status, f"PIT did not run, because the setting test_vm = true asks for ForePass's"
                                           f" test VM. {error}")
                if "pit_threads" not in self._config.raw and session.cpus:
                    # The VM has its own processors, so the default is half of them, as on the host.
                    threads = max(1, session.cpus // 2)
            for index, module in enumerate(chosen):
                outcome = self._run_module(context, build, module, out_dir / str(index), locked, threads, timeout,
                                           session, index)
                if isinstance(outcome, base.RunnerResult):
                    return outcome
                runs.append(outcome)
        finally:
            if session is not None:
                session.close()
            shutil.rmtree(out_dir, ignore_errors=True)
            with contextlib.suppress(OSError):
                scratch.rmdir()

        modules = {module.folder: module for module in chosen}
        found, unplaced = findings(runs, modules, root, no_coverage)
        message = _summary(runs, found, unplaced, unknown, no_coverage, self._slice)
        message += vm_note("PIT", session, self._config.test_vm(), self._config.network_granted("testcontainers"),
                           [image for run in runs for image in run.images], sum(run.other_images for run in runs))
        problems = [run for run in runs if run.problem]
        status = base.RunnerStatus.FAILED if len(problems) == len(runs) else base.RunnerStatus.RAN
        log = sarif.build_log(TOOL_ID, found, information_uri=_INFO_URI)
        # A module with a problem, or one that ran out of time, did not look at each of its earlier lines.
        unchecked = frozenset(unit_of(run.folder) for run in runs if run.problem or run.timed_out)
        return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=log, message=message,
                                 unchecked_units=unchecked, unchecked_paths=build.unbuilt_paths)

    def _chosen(self, build: java_build.JavaBuild) -> tuple[list[java_build.JavaModule], list[str]]:
        """Returns the modules of the slice with compiled tests, and the slice's names that match no module."""
        tested = [module for module in build.built_modules if module.test_classes is not None]
        if not self._slice.modules:
            return tested, []
        wanted = {folder if folder != "." else "" for folder in self._slice.modules}
        known = {module.folder for module in build.modules}
        unknown = sorted(folder or "." for folder in wanted - known)
        return [module for module in tested if module.folder in wanted], unknown

    def _run_module(
        self,
        context: base.RunnerContext,
        build: java_build.JavaBuild,
        module: java_build.JavaModule,
        out: Path,
        locked: tool_lock.LockedTool,
        threads: int,
        timeout: float,
        session: test_vm.Session | None = None,
        index: int = 0,
    ) -> ModuleRun | base.RunnerResult:
        """Runs PIT on one module. Returns a result only when the run must stop, such as for a missing image.

        With a test VM session, the module's PIT container runs in the VM, as its test user, with the VM's network
        and the socket of its rootless Podman, so a test may start its own containers.
        """
        run = ModuleRun(folder=module.folder)
        if module.classes is None or module.test_classes is None or build.workdir is None:
            run.problem = "it has no compiled classes or tests"
            return run
        classes = list(self._slice.classes) or target_classes(module.classes)
        if not classes:
            run.problem = "it has no class file"
            return run
        options, mutators, run.dropped = pitest_options(module.pitest)
        mutable = [module.classes]
        sources = list(module.sources)
        if self._config.pit_other_languages():
            mutable += module.other_main_classes
            sources += module.other_sources
            if not self._slice.classes:
                other = [glob for folder in module.other_main_classes for glob in target_classes(folder)]
                classes = list(dict.fromkeys([*classes, *other]))
        else:
            foreign = foreign_classes(module.classes)
            run.foreign = len(foreign) + sum(len(foreign_classes(folder)) for folder in module.other_main_classes)
            if foreign:
                # Each top-level class, and its nested and generated classes, such as a Kotlin lambda's.
                options.append(f"--excludedClasses={','.join(f'{name},{name}$*' for name in foreign)}")
        out.mkdir(parents=True)
        entries = [module.classes, module.test_classes, *module.classpath]
        (out / "classpath.txt").write_text(
            "".join(f"{build.container_path(path)}\n" for path in entries), encoding="utf-8"
        )
        honors = base.honors_tool_comments(context)
        arguments = [
            f"--reportDir={_OUT}/report",
            f"--targetClasses={','.join(classes)}",
            f"--mutableCodePaths={','.join(build.container_path(path) for path in mutable)}",
            f"--sourceDirs={','.join(f'{_WORK}/src/{folder}' for folder in sources) or _WORK + '/src'}",
            f"--classPathFile={_OUT}/classpath.txt",
            "--outputFormats=XML",
            "--skipFailingTests=true",
            "--includeLaunchClasspath=false",
            "--failWhenNoMutations=false",
            "--timestampedReports=false",
            f"--threads={threads}",
            "--verbose",
            *options,
        ]
        if mutators:
            arguments.append(f"--mutators={','.join(dict.fromkeys(['DEFAULTS', *mutators]))}")
        if not honors:
            arguments.append(f"--features={_STRICT_FEATURES}")
        # PIT's verbose log names each failing test that it skips. The log is long, so the container keeps only the
        # lines that the runner reads.
        # The JUnit 5 plugin breaks a module whose tests use JUnit 4 alone, so it joins only for the JUnit Platform.
        tool_classpath = "/opt/pit/lib/*" + (":/opt/pit/junit5/*" if uses_platform(module.classpath) else "")
        # The JVM of JAVA_HOME runs PIT and its minions: JDK 25 for a module of Java 22 to 25, else JDK 21 (#476).
        jdk = java_build.jdk_for(module.release) or max(java_build.JDK_HOMES)
        script = (
            f"\"$JAVA_HOME/bin/java\" -cp '{tool_classpath}' {_MAIN}"
            f" {' '.join(shlex.quote(item) for item in arguments)} 2>&1"
            f" | {{ grep --line-buffered -E '^>>|SEVERE : Description|{_NO_TESTS_MARKER}|Exception|PitError|Caused by'"
            f" > {_OUT}/log.txt || true; }};"
            " exit ${PIPESTATUS[0]}"
        )
        # Surefire runs the tests in the module folder, so a test that opens a file by a relative path finds it.
        workdir = f"{_WORK}/src/{module.folder}".rstrip("/")
        env = {**container.TMP_HOME_ENV, **java_build.jdk_env(jdk)}
        result: process.CommandResult | None
        if session is not None:
            # The VM holds the build at /work and the output at /pit, the same paths as in the container, so a
            # Testcontainers bind mount of a test's file finds it.
            argv = container.build_run_command(
                runtime="podman",
                image=locked.source or locked.digest,
                command=["-c", script],
                mounts=[
                    container.Mount(source=Path(test_vm.WORK), target=_WORK, read_only=True),
                    container.Mount(source=Path(test_vm.OUT), target=_OUT, read_only=False),
                    container.Mount(source=Path(test_vm.SOCKET), target=test_vm.CONTAINER_SOCKET, read_only=False),
                ],
                network="host",
                user=test_vm.TESTER_USER,
                userns="keep-id",
                workdir=workdir,
                env={**env, **test_vm.TESTCONTAINERS_ENV},
                entrypoint="bash",
                hostname="localhost",
            )
            try:
                step = session.run_step(index, argv, {"classpath.txt": (out / "classpath.txt").read_bytes()},
                                        timeout)
            except test_vm.TestVmError as error:
                run.problem = str(error).rstrip(".")
                return run
            for name, data in step.files.items():
                (out / name).parent.mkdir(parents=True, exist_ok=True)
                (out / name).write_bytes(data)
            run.images = step.images
            run.other_images = step.other_images
            run.timed_out = step.timed_out
            result = None if step.timed_out else process.CommandResult(step.exit_code, step.stdout, step.stderr)
        else:
            argv = container.build_run_command(
                runtime=self._config.container_runtime(),
                image=locked.source or locked.digest,
                command=["-c", script],
                mounts=[
                    container.Mount(source=build.workdir, target=_WORK, read_only=True),
                    container.Mount(source=out, target=_OUT, read_only=False),
                ],
                network=container.NETWORK_NONE,
                workdir=workdir,
                env=env,
                entrypoint="bash",
                hostname="localhost",
            )
            try:
                result = self._command_runner.run(argv, timeout=timeout)
            except process.CommandNotFoundError as error:
                return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
            except process.CommandTimeoutError:
                run.timed_out = True
                result = None
        if result is not None and result.exit_code != 0:
            if any(marker in result.stderr.lower() for marker in _IMAGE_MISSING_MARKERS):
                hint = "The PIT image is not built. Build it with containers/pit/build.sh."
                return _result(base.RunnerStatus.SKIPPED, hint)
        log = _read(out / "log.txt")
        run.mutants = read_mutations(_read(out / "report" / "mutations.xml"))
        run.failed_tests = failed_tests(log)
        if run.failed_tests and run.mutants and all(mutant.status == "NO_COVERAGE" for mutant in run.mutants):
            if session is None:
                where = (
                    "A test that needs a network or a container engine fails there. The setting test_vm = true runs"
                    " the tests in ForePass's test VM, where a test may start its own containers"
                )
            elif not session.pull:
                where = (
                    "In the test VM, a test that starts a container needs its image, and the grant"
                    ' [network] testcontainers = "pull" lets the VM download it'
                )
            else:
                where = "In the test VM, a test still has no network of its own"
            run.problem = (
                f"no test passed in PIT's container, and PIT skipped {len(run.failed_tests)} failing test(s), so"
                f" the run says nothing about the module's lines. {where}"
            )
        elif result is not None and result.exit_code != 0 and not run.mutants:
            if _NO_TESTS_MARKER in log.lower():
                run.problem = "PIT could not run any of its tests"
            elif uses_platform(module.classpath) and not any(
                path.name.startswith("junit-platform-launcher-") for path in module.classpath
            ):
                run.problem = (
                    "the test classpath has no JUnit Platform launcher, which PIT needs to run JUnit 5 tests."
                    " The java-build row says why"
                )
            else:
                run.problem = _error_line(log, result.stderr) or f"exit code {result.exit_code}"
        return run


_ERROR_LINE = re.compile(r"(?:PitError|Caused by|Exception in thread)\S*:?\s*(?P<text>.*)")


def _error_line(log: str, stderr: str) -> str:
    """Returns the first line of PIT's error, such as its PitError, and not a stack frame."""
    lines = [line.strip() for line in (log + "\n" + stderr).splitlines() if line.strip()]
    for line in lines:
        match = _ERROR_LINE.search(line)
        if match is not None:
            return masking.mask_secrets(line[match.start():][:200])
    return masking.mask_secrets(lines[-1][:200]) if lines else ""


def _summary(runs: Sequence[ModuleRun], found: Sequence[sarif.Finding], unplaced: int, unknown: Sequence[str],
             no_coverage: bool, run_slice: Slice) -> str:
    """Returns the literate summary of the run."""
    counts: dict[str, int] = defaultdict(int)
    for run in runs:
        for mutant in run.mutants:
            counts[mutant.status] += 1
    total = sum(counts.values())
    survived = sum(1 for item in found if item.rule_id == RULE_SURVIVED)
    uncovered = sum(1 for item in found if item.rule_id == RULE_NO_COVERAGE)
    order = ("KILLED", "SURVIVED", "NO_COVERAGE", "TIMED_OUT", "MEMORY_ERROR", "RUN_ERROR")
    statuses = ", ".join(f"{counts[name]} {name}" for name in order if counts.get(name))
    message = f"PIT {PIT_VERSION} ran on {len(runs)} module(s) and made {total} mutant(s)"
    message += f": {statuses}." if statuses else "."
    message += f" {survived} line(s) have a mutant that survived"
    message += f", and {uncovered} line(s) have mutants that no test runs." if no_coverage else "."
    if not no_coverage and counts.get("NO_COVERAGE"):
        message += " The setting pit_no_coverage = false drops the lines that no test runs."
    if not run_slice.whole:
        parts = []
        if run_slice.modules:
            parts.append(f"modules {', '.join(run_slice.modules)}")
        if run_slice.classes:
            parts.append(f"classes {', '.join(run_slice.classes)}")
        message += f" The run covers the slice of {' and '.join(parts)}."
    for run in runs:
        name = f"module {run.folder}" if run.folder else "the root module"
        if run.timed_out:
            message += (
                f" PIT ran out of time on {name}, so its findings cover only the classes that it finished. PIT"
                " reports a class when each of its mutants is done. The setting pit_timeout_minutes sets the limit,"
                " and a slice of classes splits the work."
            )
        if run.problem:
            message += f" PIT did not finish {name}: {run.problem}."
        if run.failed_tests:
            shown = ", ".join(run.failed_tests[:_MAX_NAMED])
            more = f", and {len(run.failed_tests) - _MAX_NAMED} more" if len(run.failed_tests) > _MAX_NAMED else ""
            message += (
                f" PIT skipped {len(run.failed_tests)} failing test(s) of {name}, so the lines that only they run"
                f" show as not run: {shown}{more}."
            )
        if run.dropped:
            message += (
                f" Per decision D36, PIT did not use the PIT setting(s) {', '.join(run.dropped)} of {name},"
                " which leave code out."
            )
        if run.foreign:
            message += (
                f" PIT did not mutate {run.foreign} class(es) of {name} whose source file is Kotlin, Scala, or"
                " another language that PIT does not support, since its mutants of them are mostly junk. The tests"
                " of each language ran. The setting pit_other_languages = true mutates them."
            )
    if unplaced:
        message += f" {unplaced} line(s) had no source file in the module's source folders."
    if unknown:
        names = ", ".join(unknown)
        message += f" The slice names {len(unknown)} folder(s) that are not a module of the build: {names}."
    return message


def vm_note(
    tool: str,
    session: test_vm.Session | None,
    wanted: bool,
    granted: bool,
    images: Iterable[tuple[str, str]],
    other_images: int,
) -> str:
    """Returns the summary's note on the test VM: where a tool ran the tests, and each image that they pulled."""
    if session is None:
        if granted and not wanted:
            return (' The grant [network] testcontainers = "pull" does nothing without the setting test_vm = true, so'
                    f" the tests ran in {tool}'s container with no network and no container engine.")
        return ""
    note = (
        f" {tool} ran the tests in ForePass's test VM, {test_vm.VM_NAME}, where a test may start its own containers."
        f" Before the tests, the probe tried {session.probe.checks} routes out of the VM's containers, and each was"
        " closed."
    )
    if session.left_out:
        note += f" The copy of the build left out {session.left_out} link(s) and special file(s)."
    pulled = [f"{name} ({digest})" for name, digest in sorted(set(images))]
    if pulled:
        shown = ", ".join(pulled[:_MAX_NAMED])
        more = f", and {len(pulled) - _MAX_NAMED} more" if len(pulled) > _MAX_NAMED else ""
        note += f" The VM's read-only mirrors served the tests {len(pulled)} image(s): {shown}{more}."
    elif not session.pull:
        note += ' Without the grant [network] testcontainers = "pull", the VM could download no image.'
    others = other_images
    if others:
        note += (f" The tests also held {others} image(s) that no mirror's cache confirms, such as one that a test"
                 " built, so the note does not name them.")
    return note


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
