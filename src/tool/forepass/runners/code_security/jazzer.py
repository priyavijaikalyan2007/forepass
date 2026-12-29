# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 405ac917-a2c3-4f8d-a47b-b0aea836c6ae
# Created: 2026

# COMPONENT: ForePassJazzerRunner
# PURPOSE: Runs Jazzer, the coverage-guided fuzzer for Java, on each fuzz test of a build with tests, for row T11-01
#   of `forepass fuzz`.
# RELATES: [[ForePassJavaBuildStage]] [[ForePassFuzzTrack]] [[ForePassJavaClasses]] [[ForePassContainer]]
# FLOW: fuzz track -> JazzerRunner.run -> find fuzz tests in class files -> per test: replay the stored inputs,
#       fuzz, replay each new input -> findings -> SARIF
# SECURITY: Jazzer runs the target's code, in the self-built image, with no network, as a non-root user, on a
#           read-only mount of the build's copy. Its /tmp allows programs to run, since Jazzer loads its native
#           driver from there. It writes only to the run's scratch folder and to the fuzz state folder, both inside
#           the output folder.

"""The Jazzer runner.

A fuzz test feeds generated input to one method and watches for a failure.
Jazzer learns from the code that each input runs, so it reaches deeper paths
with each try. ForePass finds two kinds of fuzz test in the compiled classes:

- A method with Jazzer's JUnit marker `@FuzzTest`, or with an annotation that
  carries it.
- A class with a `public static void fuzzerTestOneInput(...)` method, Jazzer's
  own harness form.

For each fuzz test the runner does three steps, each in a hardened container:

1. It replays each failing input that an earlier run stored. An input that
   still fails is a finding. One that passes now moves into the corpus, the
   set of useful inputs, and the note counts it as fixed.
2. It fuzzes for the time of the setting `fuzz_minutes`. Jazzer skips the
   failures of step 1 by their deduplication tokens, so the time goes to new
   ones.
3. It replays each new failing input on its own. An input that fails again is
   a finding, and the runner stores it. One that does not is dropped, and the
   note counts it.

The corpus and the stored inputs live in the fuzz state folder, so each run
starts from the progress of the last one. Jazzer's own bug detectors, such as
the one for OS command injection, run by default. Per decision D36, the runner
drops the Jazzer parameters of a module's `junit-platform.properties` that hide
findings, and the note names them.
"""

import contextlib
import dataclasses
import fnmatch
import itertools
import os
import re
import shlex
import shutil
import tempfile
import zipfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import container, masking, process, sarif, test_vm, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base
from forepass.runners.code_security import java_build, java_classes
from forepass.runners.code_security.pit import Slice, vm_note

TOOL_ID = "jazzer"
JAZZER_VERSION = "0.30.0"
RULE_CRASH = "jazzer.crash"
RULE_SECURITY = "jazzer.security-issue"
RULE_TIMEOUT = "jazzer.timeout"
RULE_OUT_OF_MEMORY = "jazzer.out-of-memory"
ROW = "T11-01"
_INFO_URI = "https://github.com/CodeIntelligenceTesting/jazzer"
_MAIN = "com.code_intelligence.jazzer.Jazzer"
_WORK = "/work"
_OUT = "/out"
_INPUTS = "/inputs"
_IMAGE_MISSING_MARKERS = ("unable to find image", "no such image", "manifest unknown", "image not known")
_FUZZ_TEST = "Lcom/code_intelligence/jazzer/junit/FuzzTest;"
_HARNESS = "fuzzerTestOneInput"
# A plain Java binary name and method name. A name from a crafted class file that is not one, such as one with a
# path separator, names no fuzz test, since each name becomes a folder of the fuzz state.
_CLASS_NAME = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
_METHOD_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_ACC_ANNOTATION = 0x2000
_MAX_CLASS_BYTES = 16 * 1024 * 1024
_MAX_LOG_BYTES = 4 * 1024 * 1024
# The largest file of a committed corpus that seeds ForePass's corpus.
_MAX_SEED_BYTES = 1024 * 1024
_MAX_NAMED = 5
# The frames of the target's code that a finding's message names.
_MAX_FRAMES = 3
# Jazzer stops after this many distinct findings of one fuzz test. The time limit ends a run first in most cases.
KEEP_GOING = 100
# The extra seconds of a container beyond its fuzzing time or its replays, for the JVM's start and stop.
_MARGIN_SECONDS = 120
_REPLAY_SECONDS = 30

# The names that libFuzzer gives a failing input: its kind and the SHA-1 of its bytes.
_INPUT_NAME = re.compile(r"(?P<kind>crash|timeout|oom|leak|slow-unit)-[0-9a-f]{40}")
_JAR = re.compile(r"jazzer(?:-api|-junit)?-(?P<version>\d[\w.\-]*)\.jar")
_EXCEPTION = re.compile(r"^== Java Exception: (?P<cls>[\w$.]+)(?::\s?(?P<text>.*))?$")
# A stack frame. A thread dump puts the class loader or the module before the class, as in "app//demo.Parser".
_FRAME = re.compile(
    r"^\s*at (?:[\w.@$\-]*/)*(?P<cls>[\w$.]+)\.(?P<method>[\w$<>\-]+)\((?P<file>[^:()]+)(?::(?P<line>\d+))?\)"
)
_MAIN_THREAD = re.compile(r"^Thread\[#?\d+,main,")
_TOKEN = re.compile(r"^DEDUP_TOKEN: (?P<token>[0-9a-f]+)\s*$")
# libFuzzer's line for an input that it ran to the end, the proof that a replay ran.
_EXECUTED = re.compile(r"^Executed \S+ in \d+ ms", re.MULTILINE)
_LIBFUZZER_ERROR = re.compile(r"==\d+== ERROR: libFuzzer: (?P<kind>timeout|out-of-memory)\b(?P<text>.*)$")
_SECURITY_ISSUE = re.compile(
    r"com\.code_intelligence\.jazzer\.api\.FuzzerSecurityIssue(?P<level>Critical|High|Medium|Low)"
)
# Jazzer's ExceptionUtils wraps two JVM errors as a low-severity issue, with the JVM option that reproduces it. They
# are an out-of-memory input and a crash, not a bug detector's finding.
_WRAPPED_OOM = re.compile(r"^Out of memory \(use '")
_WRAPPED_STACK = re.compile(r"^Stack overflow \(use '")
_PLATFORM_FRAME = ("com.code_intelligence.jazzer.", "java.", "javax.", "jdk.", "sun.", "kotlin.", "org.junit.")

# The Jazzer parameters that hide findings: ignored tokens, turned-off detectors, and code left out of the hooks.
# The runner sets each one itself, in each step, when a module's junit-platform.properties sets it. Jazzer reads the
# file in this launch mode too, and its command line wins. A planted run showed that `jazzer.ignore` hides a stored
# crash from its replay, and that an empty `--ignore=` brings it back.
HIDING = {
    "ignore": "",
    "keep_going": None,
    "disabled_hooks": "",
    "instrumentation_excludes": "",
    "custom_hook_excludes": "",
    "autofuzz_ignore": "",
    "hooks": "true",
}

# The title of each bug detector's finding, as the classes of Jazzer 0.30.0 word it, with its taxonomy row. Jazzer's
# honeypot class jaz.Zer reports "Remote Code Execution" when generated input loads it, by deserialization, by a
# reflective call, or by an expression language payload. A template payload runs a command, so it gives an OS
# command injection.
_DETECTOR_ROWS = (
    ("sql injection", "T01-01"),
    ("os command injection", "T01-03"),
    ("file path traversal", "T01-04"),
    ("server side request forgery", "T01-05"),
    ("script engine injection", "T01-17"),
    ("remote code execution", "T01-17"),
    ("regular expression injection", "T01-18"),
    ("ldap injection", "T01-28"),
)


@dataclass(frozen=True)
class FuzzTest:
    """One fuzz test.

    Attributes:
        module: The module folder, relative to the target root, "" for the root.
        class_name: The binary name of the class, such as "org.example.ParserFuzzTest".
        method: The name of the `@FuzzTest` method, or None for a `fuzzerTestOneInput` harness.
    """

    module: str
    class_name: str
    method: str | None

    @property
    def name(self) -> str:
        """Returns the test's name, such as "org.example.ParserFuzzTest::parse"."""
        return f"{self.class_name}::{self.method or _HARNESS}"

    @property
    def folder(self) -> str:
        """Returns the test's folder in the fuzz state, such as "org.example.ParserFuzzTest/parse"."""
        return f"{self.class_name}/{self.method or _HARNESS}"


@dataclass(frozen=True)
class Failure:
    """One failing input of a fuzz test, as its replay shows it."""

    input_name: str
    kind: str
    exception: str = ""
    text: str = ""
    frames: tuple[tuple[str, str, str, int], ...] = ()
    token: str = ""


@dataclass
class TestRun:
    """What Jazzer did on one fuzz test."""

    test: FuzzTest
    failures: list[Failure] = field(default_factory=list)
    fixed: int = 0
    unconfirmed: int = 0
    timed_out: bool = False
    problem: str = ""
    stopped_early: str = ""
    unreplayed: int = 0


def discover(roots: Iterable[Path], module: str) -> list[FuzzTest]:
    """Returns the fuzz tests of the class files under some class folders, in name order.

    A method is a fuzz test when it carries `@FuzzTest`, or an annotation type of the same folders that carries
    it. A class is a fuzz test when it has a public static `fuzzerTestOneInput` method.
    """
    members: list[java_classes.ClassMembers] = []
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.class")):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_CLASS_BYTES:
                continue
            with contextlib.suppress(java_classes.ClassFileError, OSError):
                members.append(java_classes.read_members(path.read_bytes()))
    markers = {_FUZZ_TEST} | {
        f"L{item.header.name};"
        for item in members
        if item.header.access & _ACC_ANNOTATION and _FUZZ_TEST in item.annotations
    }
    tests: set[FuzzTest] = set()
    for item in members:
        if item.header.is_interface:
            continue
        class_name = item.header.name.replace("/", ".")
        if not _CLASS_NAME.fullmatch(class_name):
            continue
        for method in item.methods:
            if not _METHOD_NAME.fullmatch(method.name):
                continue
            if markers.intersection(method.annotations) and not item.header.is_abstract:
                tests.add(FuzzTest(module=module, class_name=class_name, method=method.name))
            elif method.name == _HARNESS and method.is_public and method.is_static:
                tests.add(FuzzTest(module=module, class_name=class_name, method=None))
    return sorted(tests, key=lambda test: (test.class_name, test.method or ""))


def in_slice(test: FuzzTest, globs: Sequence[str]) -> bool:
    """Returns whether a fuzz test's class matches one of the slice's class globs, or the slice names none."""
    return not globs or any(fnmatch.fnmatchcase(test.class_name, glob) for glob in globs)


def target_jazzer(classpath: Iterable[Path]) -> tuple[list[Path], str]:
    """Returns a classpath without the target's own Jazzer jars, and the version that those jars carry."""
    kept: list[Path] = []
    versions: list[str] = []
    for path in classpath:
        match = _JAR.fullmatch(path.name)
        if match is None:
            kept.append(path)
        else:
            versions.append(match.group("version"))
    return kept, ", ".join(dict.fromkeys(versions))


_PROPERTIES = "junit-platform.properties"
# A properties file of more than this size is no JUnit configuration, so the reader skips it.
_PROPERTIES_LIMIT = 1 << 20


def junit_properties(entries: Sequence[Path]) -> dict[str, str]:
    """Returns the `jazzer.` parameters of the junit-platform.properties that JUnit reads for a module.

    JUnit reads the first such file on the classpath. So the reader walks the classpath in its order, a folder or a
    jar at a time. Gradle keeps the file in the test resources folder, apart from the test classes, and Maven
    copies it into the test classes. The file is a Java properties file. This reader takes the plain `key = value`
    and `key: value` lines, which is the form that the JUnit documentation shows.
    """
    text = next((found for entry in entries if (found := _properties_text(entry)) is not None), None)
    if text is None:
        return {}
    found: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        key, _sep, value = _split_property(line)
        if key.startswith("jazzer."):
            found[key[len("jazzer."):]] = value
    return found


def _properties_text(entry: Path) -> str | None:
    """Returns the text of junit-platform.properties in a classpath folder or jar, or None when it has none."""
    if entry.is_symlink():
        return None
    if entry.is_dir():
        path = entry / _PROPERTIES
        if path.is_symlink() or not path.is_file():
            return None
        with contextlib.suppress(OSError):
            if path.stat().st_size <= _PROPERTIES_LIMIT:
                return path.read_text(encoding="utf-8", errors="replace")
        return None
    if entry.suffix == ".jar" and entry.is_file():
        with contextlib.suppress(OSError, zipfile.BadZipFile, KeyError), zipfile.ZipFile(entry) as archive:
            member = archive.getinfo(_PROPERTIES)
            if member.file_size <= _PROPERTIES_LIMIT:
                return archive.read(member).decode("utf-8", errors="replace")
    return None


def _split_property(line: str) -> tuple[str, str, str]:
    """Splits one properties line into its key, its separator, and its value."""
    match = re.match(r"(?P<key>[^=:\s]+)\s*(?P<sep>[=:\s])\s*(?P<value>.*)$", line)
    if match is None:
        return line, "", ""
    return match.group("key"), match.group("sep"), match.group("value").strip()


def read_failure(input_name: str, log: str) -> Failure | None:
    """Returns the failure that a replay log shows, or None when the input passed.

    A Java exception gives its class, its text, and its stack. A timeout gives the stack of the main thread, from
    the dump of every thread that Jazzer prints.
    """
    named = _INPUT_NAME.fullmatch(input_name)
    kind = named.group("kind") if named else "crash"
    exception = text = token = ""
    frames: list[tuple[str, str, str, int]] = []
    failed = False
    collecting = False
    for line in log.splitlines():
        error = _LIBFUZZER_ERROR.search(line)
        if error is not None:
            failed = True
            kind = "timeout" if error.group("kind") == "timeout" else "oom"
        match = _EXCEPTION.match(line)
        if match is not None and not exception:
            failed = True
            exception, text = match.group("cls"), (match.group("text") or "").strip()
            collecting = not frames
            continue
        if _MAIN_THREAD.match(line) and not frames:
            collecting = True
            continue
        token_match = _TOKEN.match(line)
        if token_match is not None and not token:
            token = token_match.group("token")
        frame = _FRAME.match(line)
        if collecting and frame is not None:
            if len(frames) < 64:
                frames.append((frame.group("cls"), frame.group("method"), frame.group("file"),
                               int(frame.group("line") or 0)))
        elif collecting and frames and not line.startswith(("\t", " ", "Caused by")):
            collecting = False
    if not failed:
        return None
    if _SECURITY_ISSUE.fullmatch(exception) and _WRAPPED_OOM.match(text):
        exception, text = "java.lang.OutOfMemoryError", ""
    elif _SECURITY_ISSUE.fullmatch(exception) and _WRAPPED_STACK.match(text):
        exception, text = "java.lang.StackOverflowError", ""
    if kind == "crash" and exception.endswith("OutOfMemoryError"):
        kind = "oom"
    return Failure(input_name=input_name, kind=kind, exception=exception, text=text, frames=tuple(frames),
                   token=token)


def detector_row(text: str) -> str | None:
    """Returns the taxonomy row of a bug detector's finding, from the first line of its title."""
    title = text.lower()
    for words, row in _DETECTOR_ROWS:
        if title.startswith(words):
            return row
    return None


def source_of(frame: tuple[str, str, str, int], sources: Sequence[str], root: Path) -> str | None:
    """Returns the target-relative source file of a stack frame, from its class's package and its file name."""
    class_name, _method, file_name, _line = frame
    if class_name.startswith(_PLATFORM_FRAME) or "/" in file_name or file_name.startswith("."):
        return None
    package = class_name.rpartition(".")[0].replace(".", "/")
    for folder in sources:
        relative = "/".join(part for part in (folder, package, file_name) if part)
        if (root / relative).is_file():
            return relative
    return None


def findings(runs: Sequence[TestRun], sources: Sequence[str], root: Path,
             saved: dict[tuple[str, str], str]) -> tuple[list[sarif.Finding], int]:
    """Returns one finding per distinct failure of each fuzz test, and how many had no source file.

    Args:
        runs: The runs of each fuzz test.
        sources: The source folders of every module, main and test, relative to the target root.
        root: The target root.
        saved: The output-relative path of each failing input, by the test's name and the input's name.
    """
    result: list[sarif.Finding] = []
    unplaced = 0
    for run in runs:
        seen: set[str] = set()
        for failure in run.failures:
            anchor = next(((frame, path) for frame in failure.frames
                           if (path := source_of(frame, sources, root)) is not None), None)
            # A timeout has no deduplication token, and the line where the dump catches a loop varies, so its key
            # is its method.
            where = f"{anchor[0][0]}#{anchor[0][1]}" if anchor else ""
            key = failure.token or f"{failure.kind}:{failure.exception}:{where}"
            if key in seen:
                continue
            seen.add(key)
            if anchor is None:
                unplaced += 1
                continue
            frame, path = anchor
            stack = [item for item in failure.frames if source_of(item, sources, root) is not None][:_MAX_FRAMES]
            result.append(_finding(run.test, failure, frame, path, saved.get((run.test.name, failure.input_name), ""),
                                   stack))
    return result, unplaced


def _finding(test: FuzzTest, failure: Failure, frame: tuple[str, str, str, int], path: str,
             saved: str, stack: Sequence[tuple[str, str, str, int]] = ()) -> sarif.Finding:
    """Returns the finding of one failure, on its first frame in the target's source.

    The message names the first frames of the stack in the target's source, since the fault can be in a caller,
    such as a fuzz test that passes a bad argument to a method that checks it.
    """
    where = f" The input is saved at {saved} in the output folder." if saved else ""
    if len(stack) > 1:
        shown = ", then ".join(f"{cls.rpartition('.')[2]}.{method} line {line}" for cls, method, _file, line in stack)
        where = f" The stack in the target's code runs through {shown}.{where}"
    detail = masking.mask_secrets(failure.text.split("\\n")[0].split("\n")[0][:200]).strip()
    security = _SECURITY_ISSUE.fullmatch(failure.exception)
    properties: dict[str, str] = {"forepass/row": ROW, "forepass/unit": test.name}
    if failure.kind == "timeout":
        rule, level = RULE_TIMEOUT, "warning"
        message = f"Fuzz test {test.name} found an input that runs past the time limit of one input.{where}"
    elif failure.kind == "oom":
        rule, level = RULE_OUT_OF_MEMORY, "warning"
        message = f"Fuzz test {test.name} found an input that uses more memory than the limit.{where}"
    elif security is not None:
        rule = RULE_SECURITY
        level = "error" if security.group("level") in ("Critical", "High") else "warning"
        row = detector_row(detail)
        if row is not None:
            properties["forepass/row"] = row
        else:
            properties.pop("forepass/row")
        message = (
            f"Jazzer's bug detector reports {detail or 'a security issue'}, of severity"
            f" {security.group('level').lower()}, in fuzz test {test.name}.{where}"
        )
    else:
        rule, level = RULE_CRASH, "warning"
        thrown = f"{failure.exception}: {detail}" if detail else failure.exception
        message = f"Fuzz test {test.name} throws {thrown} for an input that Jazzer found.{where}"
    return sarif.Finding(
        rule_id=rule,
        message=message,
        uri=path,
        start_line=frame[3] or 1,
        level=level,
        fingerprint_key=f"{rule}:{test.name}:{failure.exception}:{frame[0]}#{frame[1]}",
        properties=properties,
    )


class JazzerRunner:
    """Runs Jazzer on each fuzz test of a build with tests."""

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
        build: java_build.JavaBuildStage,
        state_dir: Path,
        run_slice: Slice = Slice(),
    ) -> None:
        """Makes a runner.

        Args:
            lock: The pinned tools.
            config: The configuration.
            command_runner: The subprocess boundary.
            build: The Java build stage, with tests.
            state_dir: The fuzz state folder, inside the output folder, which keeps the corpus and the stored
                failing inputs between runs.
            run_slice: The modules and the class globs of the run.
        """
        self._lock = lock
        self._config = config
        self._command_runner = command_runner
        self._build = build
        self._state = state_dir
        self._slice = run_slice
        # The test VM's session of a run with test_vm = true, and what its steps brought back (#481).
        self._session: test_vm.Session | None = None
        self._steps = itertools.count()
        self._images: set[tuple[str, str]] = set()
        self._other_images = 0
        self._truncated = 0

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Runs Jazzer on the fuzz tests of the slice and returns one finding per distinct failure."""
        try:
            locked = self._lock.get(TOOL_ID)
            seconds = self._config.fuzz_minutes() * 60
            input_seconds = self._config.fuzz_input_seconds()
            memory = self._config.fuzz_memory_mb()
        except ForePassError as error:
            return _result(base.RunnerStatus.FAILED, f"Jazzer did not run: {error}")
        build = self._build.result(context)
        if build.path == "none" or build.workdir is None:
            message = f"Jazzer did not run, because no Java build ran. {build.message}"
            skipped = _result(base.RunnerStatus.SKIPPED, message)
            return base.from_build(skipped, build)
        chosen, unknown = self._chosen(build)
        tests = [
            test
            for module in chosen
            for test in discover(_class_folders(module), module.folder)
            if in_slice(test, self._slice.classes)
        ]
        if not tests:
            detail = f" The slice names no module of the build: {', '.join(unknown)}." if unknown else ""
            return base.no_input(_result(
                base.RunnerStatus.SKIPPED,
                "Jazzer did not run, because no compiled module has a fuzz test: a method with @FuzzTest, or a class"
                f" with a public static fuzzerTestOneInput method.{detail}",
            ), build.unbuilt_paths)

        root = context.target_path.resolve()
        scratch = context.layout.ensure_inside(context.layout.run_dir / "scratch" / TOOL_ID)
        scratch.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="jazzer-", dir=scratch))
        modules = {module.folder: module for module in chosen}
        runs: list[TestRun] = []
        saved: dict[tuple[str, str], str] = {}
        versions: dict[str, str] = {}
        dropped: dict[str, list[str]] = {}
        try:
            if self._config.test_vm():
                opened = self._open_vm(build, locked, modules, tests, work)
                if opened is not None:
                    return opened
            for index, test in enumerate(tests):
                module = modules[test.module]
                classpath, version = target_jazzer(module.classpath)
                if version:
                    versions[module.folder] = version
                properties = (
                    junit_properties([path for path in (module.test_classes, module.classes) if path] + classpath)
                    if test.method
                    else {}
                )
                overrides = {name: value for name, value in HIDING.items() if name in properties and value is not None}
                hidden = sorted(name for name in HIDING if name in properties)
                if hidden:
                    dropped[module.folder] = hidden
                outcome = self._run_test(context, build, module, classpath, test, work / str(index), locked,
                                         seconds, input_seconds, memory, overrides, saved)
                if isinstance(outcome, base.RunnerResult):
                    return outcome
                runs.append(outcome)
        finally:
            if self._session is not None:
                self._session.close()
            shutil.rmtree(work, ignore_errors=True)
            with contextlib.suppress(OSError):
                scratch.rmdir()

        sources = [folder for module in build.modules for folder in (*module.sources, *module.test_sources)]
        found, unplaced = findings(runs, sources, root, saved)
        message = _summary(runs, found, unplaced, unknown, versions, dropped, self._slice, seconds)
        message += vm_note("Jazzer", self._session, self._config.test_vm(),
                           self._config.network_granted("testcontainers"), self._images, self._other_images)
        if self._truncated:
            message += (
                f" {self._truncated} step(s) in the test VM gave back more files than the limit, so some corpus"
                " entries or failing inputs did not come back."
            )
        problems = [run for run in runs if run.problem]
        status = base.RunnerStatus.FAILED if len(problems) == len(runs) else base.RunnerStatus.RAN
        log = sarif.build_log(TOOL_ID, found, information_uri=_INFO_URI)
        # A fuzz test with a problem did not look for its earlier failures, so they are not fixed.
        unchecked = frozenset(run.test.name for run in problems)
        return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=log, message=message,
                                 unchecked_units=unchecked, unchecked_paths=build.unbuilt_paths)

    def _open_vm(
        self,
        build: java_build.JavaBuild,
        locked: tool_lock.LockedTool,
        modules: dict[str, java_build.JavaModule],
        tests: Sequence[FuzzTest],
        work: Path,
    ) -> base.RunnerResult | None:
        """Opens the test VM's session, after each corpus mountpoint exists in the copy. Returns a result to stop.

        The VM holds a copy of the build, made when the session opens, so a mountpoint made later would not be there.
        """
        try:
            for folder in sorted({test.module for test in tests}):
                _mountpoint(build, modules[folder])
        except ForePassError as error:
            return _result(base.RunnerStatus.FAILED, f"Jazzer did not run: {error}")
        session = test_vm.Session(runner=self._command_runner, runtime=self._config.container_runtime(),
                                  pull=self._config.network_granted("testcontainers"), scratch=work)
        try:
            session.open(locked.source or locked.digest, build.workdir)
        except test_vm.TestVmError as error:
            # The session may have started the VM and taken its lock before the step that failed.
            session.close()
            status = base.RunnerStatus.SKIPPED if "does not exist" in str(error) else base.RunnerStatus.FAILED
            return _result(status, "Jazzer did not run, because the setting test_vm = true asks for ForePass's"
                                   f" test VM. {error}")
        self._session = session
        return None

    def _chosen(self, build: java_build.JavaBuild) -> tuple[list[java_build.JavaModule], list[str]]:
        """Returns the compiled modules of the slice, and the slice's names that match no module."""
        compiled = [module for module in build.built_modules]
        if not self._slice.modules:
            return compiled, []
        wanted = {folder if folder != "." else "" for folder in self._slice.modules}
        known = {module.folder for module in build.modules}
        unknown = sorted(folder or "." for folder in wanted - known)
        return [module for module in compiled if module.folder in wanted], unknown

    def _run_test(
        self,
        context: base.RunnerContext,
        build: java_build.JavaBuild,
        module: java_build.JavaModule,
        classpath: Sequence[Path],
        test: FuzzTest,
        out: Path,
        locked: tool_lock.LockedTool,
        seconds: float,
        input_seconds: int,
        memory: int,
        overrides: dict[str, str],
        saved: dict[tuple[str, str], str],
    ) -> TestRun | base.RunnerResult:
        """Runs the three steps on one fuzz test. Returns a result only when the run must stop."""
        run = TestRun(test=test)
        work = f"{_WORK}/src/{module.folder}".rstrip("/")
        try:
            stored = self._inside(self._state / "inputs" / test.folder)
            corpus_root = self._inside(self._state / "corpus" / ".cifuzz-corpus")
            corpus = self._inside(corpus_root / test.folder)
            mountpoint = _mountpoint(build, module)
        except ForePassError as error:
            run.problem = str(error)
            return run
        for folder in (stored, corpus, out):
            folder.mkdir(parents=True, exist_ok=True)
        _seed(mountpoint / test.folder, corpus, (build.workdir / "src").resolve() if build.workdir else corpus)
        entries = [path for path in (module.test_classes, module.classes) if path is not None] + list(classpath)
        cp = ":".join(["/opt/jazzer/*", *(build.container_path(path) for path in entries)])
        heap = memory * 3 // 4
        (out / "java.args").write_text(
            f'-Xmx{heap}m\n-XX:+EnableDynamicAgentLoading\n-cp\n"{cp}"\n{_MAIN}\n', encoding="utf-8"
        )
        common = [f"--target_class={test.class_name}"]
        if test.method:
            common.append(f"--target_method={test.method}")
        common += ["--reproducer_path=/tmp", f"-timeout={input_seconds}", f"-rss_limit_mb={memory}"]
        common += [f"--{name}={value}" for name, value in overrides.items()]
        step = _Step(build=build, locked=locked, out=out, corpus=corpus_root, workdir=work,
                     jdk=java_build.jdk_for(module.release) or max(java_build.JDK_HOMES), test_folder=test.folder)

        # Step 1: replay every stored input.
        names = sorted(path.name for path in stored.iterdir()
                       if _INPUT_NAME.fullmatch(path.name) and path.is_file() and not path.is_symlink())
        ignore: list[str] = []
        if names:
            try:
                replayed = self._replay(step, out / "stored", stored, names, common, input_seconds)
            except test_vm.TestVmError as error:
                run.problem = f"the test VM could not replay the stored failing inputs: {str(error).rstrip('.')}"
                return run
            if isinstance(replayed, base.RunnerResult):
                return replayed
            missing = [name for name in names if not replayed[name][1]]
            if missing:
                # A replay that did not run proves nothing, so each stored input stays, and the fuzz test stops.
                run.problem = (
                    f"Jazzer could not replay {len(missing)} stored failing input(s), so their findings do not"
                    f" appear in this run: {replayed[missing[0]][2] or 'no result'}"
                )
                return run
            for name in names:
                failure = replayed[name][0]
                if failure is None:
                    run.fixed += 1
                    with contextlib.suppress(OSError):
                        shutil.move(str(stored / name), str(corpus / name))
                    continue
                run.failures.append(failure)
                saved[(test.name, name)] = self._saved(context, stored / name)
                if failure.token:
                    ignore.append(failure.token)

        # Step 2: fuzz.
        new = out / "new"
        new.mkdir()
        fuzz = [item for item in common if not item.startswith("--ignore=")]
        fuzz += [f"--keep_going={KEEP_GOING}", f"--max_duration={max(1, int(seconds))}s",
                 f"-max_total_time={max(1, int(seconds))}", f"-artifact_prefix={_OUT}/new/"]
        if ignore or "ignore" in overrides:
            fuzz.append(f"--ignore={','.join(dict.fromkeys(ignore))}")
        if test.method is None:
            fuzz.append(f"{work}/.cifuzz-corpus/{test.folder}")
        script = (
            f"\"$JAVA_HOME/bin/java\" @{_OUT}/java.args {' '.join(shlex.quote(item) for item in fuzz)}"
            f" > {_OUT}/fuzz.log 2>&1; echo $? > {_OUT}/fuzz.exit"
        )
        try:
            result = self._execute(step, script, None, seconds + _MARGIN_SECONDS, ["fuzz.log", "fuzz.exit", "new"])
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError:
            run.timed_out = True
            result = None
        except test_vm.TestVmError as error:
            run.problem = f"the test VM could not run the fuzz test: {str(error).rstrip('.')}"
            return run
        if result is not None and result.exit_code != 0 and _image_missing(result.stderr):
            return _result(base.RunnerStatus.SKIPPED, "The Jazzer image is not built. Build it with"
                                                      " containers/jazzer/build.sh.")
        log = _read(out / "fuzz.log")
        found = sorted(path.name for path in new.iterdir() if _INPUT_NAME.fullmatch(path.name) and path.is_file())
        stop = next((match for line in log.splitlines() if (match := _LIBFUZZER_ERROR.search(line))), None)
        if stop is not None:
            run.stopped_early = stop.group("kind")
        if not found and not run.timed_out and "Done " not in log and _read(out / "fuzz.exit").strip() != "0":
            run.problem = _error_line(log) or "Jazzer stopped without a result"
            return run

        # Step 3: replay each new input on its own, and store each one that fails again.
        fresh = [name for name in found if name not in names]
        if fresh:
            try:
                replayed = self._replay(step, out / "confirm", new, fresh, common, input_seconds)
            except test_vm.TestVmError as error:
                run.problem = f"the test VM could not replay the new failing inputs: {str(error).rstrip('.')}"
                return run
            if isinstance(replayed, base.RunnerResult):
                return replayed
            for name in fresh:
                failure, ran, _error = replayed[name]
                if not ran:
                    # The input failed while Jazzer fuzzed, so it stays for the next run's replay.
                    run.unreplayed += 1
                    with contextlib.suppress(OSError):
                        shutil.copy2(new / name, stored / name)
                    continue
                if failure is None or (failure.token and failure.token in ignore):
                    run.unconfirmed += failure is None
                    continue
                with contextlib.suppress(OSError):
                    shutil.copy2(new / name, stored / name)
                run.failures.append(failure)
                saved[(test.name, name)] = self._saved(context, stored / name)
        return run

    def _replay(
        self,
        step: "_Step",
        out: Path,
        inputs: Path,
        names: Sequence[str],
        common: Sequence[str],
        input_seconds: int,
    ) -> dict[str, tuple[Failure | None, bool, str]] | base.RunnerResult:
        """Replays each input on its own in one container.

        Returns, for each input, its failure or None, whether the replay ran, and the error of one that did not. A
        replay ran when it shows a failure, or libFuzzer's line for an input that it ran to the end.
        """
        out.mkdir(parents=True)
        (out / "java.args").write_text(_read(step.out / "java.args"), encoding="utf-8")
        args = " ".join(shlex.quote(item) for item in common)
        lines = [
            f"\"$JAVA_HOME/bin/java\" @{_OUT}/java.args {args} {shlex.quote(f'{_INPUTS}/{name}')}"
            f" > {shlex.quote(f'{_OUT}/{name}.log')} 2>&1"
            for name in names
        ]
        script = " ; ".join(lines) + " ; true"
        timeout = len(names) * (input_seconds + _REPLAY_SECONDS) + _MARGIN_SECONDS
        try:
            result = self._execute(dataclasses.replace(step, out=out), script, inputs, timeout,
                                   [f"{name}.log" for name in names])
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError:
            result = None
        if result is not None and result.exit_code != 0 and _image_missing(result.stderr):
            return _result(base.RunnerStatus.SKIPPED, "The Jazzer image is not built. Build it with"
                                                      " containers/jazzer/build.sh.")
        outcome: dict[str, tuple[Failure | None, bool, str]] = {}
        for name in names:
            log = _read(out / f"{name}.log")
            failure = read_failure(name, log)
            ran = failure is not None or _EXECUTED.search(log) is not None
            outcome[name] = (failure, ran, "" if ran else _error_line(log))
        return outcome

    def _execute(
        self, step: "_Step", script: str, inputs: Path | None, timeout: float, results: Sequence[str]
    ) -> process.CommandResult:
        """Runs one step's container, in the test VM with a session, else on the host.

        In the VM, the step's output folder starts with the step's files, this test's corpus, and the inputs. The
        step brings back the named results, and the runner writes each one inside the step's folder or the corpus.

        Raises:
            process.CommandTimeoutError: If the step ran out of time.
            test_vm.TestVmError: If the VM could not run the step.
        """
        if self._session is None:
            return self._command_runner.run(self._argv(step, script, inputs), timeout=timeout)
        files: dict[str, bytes] = {"java.args": (step.out / "java.args").read_bytes()}
        for path in _regular_files(step.corpus / step.test_folder):
            files[f"corpus/{path.relative_to(step.corpus).as_posix()}"] = path.read_bytes()
        for path in _regular_files(inputs) if inputs is not None else ():
            files[f"inputs/{path.relative_to(inputs).as_posix()}"] = path.read_bytes()
        done = self._session.run_step(next(self._steps), self._vm_argv(step, script, inputs is not None), files,
                                      timeout, results=[*results, "corpus"],
                                      folders=["new", "inputs", "corpus", *_parents(f"corpus/{step.test_folder}")])
        for name, data in done.files.items():
            if name.startswith("corpus/"):
                base_folder, relative = step.corpus, name.removeprefix("corpus/")
            else:
                base_folder, relative = step.out, name
            destination = (base_folder / relative).resolve()
            if not destination.is_relative_to(base_folder.resolve()):
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        self._images.update(done.images)
        self._other_images = max(self._other_images, done.other_images)
        self._truncated += done.truncated
        if done.timed_out:
            raise process.CommandTimeoutError(f"the step ran out of its {int(timeout)} seconds in the test VM")
        return process.CommandResult(done.exit_code, done.stdout, done.stderr)

    def _vm_argv(self, step: "_Step", script: str, with_inputs: bool) -> list[str]:
        """Returns the step's podman command in the test VM, as tester, with the VM's network and Podman socket.

        The VM holds the build at /work and the step's folder at /pit, which mounts at /out, as on the host. The
        corpus and the inputs are folders of /pit.
        """
        out = Path(test_vm.OUT)
        mounts = [
            container.Mount(source=Path(test_vm.WORK), target=_WORK, read_only=True),
            container.Mount(source=out, target=_OUT, read_only=False),
            container.Mount(source=out / "corpus", target=f"{step.workdir}/.cifuzz-corpus", read_only=False),
            container.Mount(source=Path(test_vm.SOCKET), target=test_vm.CONTAINER_SOCKET, read_only=False),
        ]
        if with_inputs:
            mounts.append(container.Mount(source=out / "inputs", target=_INPUTS, read_only=True))
        return container.build_run_command(
            runtime="podman",
            image=step.locked.source or step.locked.digest,
            command=["-c", script],
            mounts=mounts,
            network="host",
            user=test_vm.TESTER_USER,
            userns="keep-id",
            workdir=step.workdir,
            env={**container.TMP_HOME_ENV, **java_build.jdk_env(step.jdk), **test_vm.TESTCONTAINERS_ENV},
            entrypoint="bash",
            hostname="localhost",
            exec_tmp=True,
        )

    def _argv(self, step: "_Step", script: str, inputs: Path | None) -> list[str]:
        """Returns the hardened container command of one step, in the module's folder, as Surefire runs tests."""
        if step.build.workdir is None:
            raise ForePassError("The Java build has no work folder.")
        mounts = [
            container.Mount(source=step.build.workdir, target=_WORK, read_only=True),
            container.Mount(source=step.out, target=_OUT, read_only=False),
            container.Mount(source=step.corpus, target=f"{step.workdir}/.cifuzz-corpus", read_only=False),
        ]
        if inputs is not None:
            mounts.append(container.Mount(source=inputs, target=_INPUTS, read_only=True))
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=step.locked.source or step.locked.digest,
            command=["-c", script],
            mounts=mounts,
            network=container.NETWORK_NONE,
            workdir=step.workdir,
            env={**container.TMP_HOME_ENV, **java_build.jdk_env(step.jdk)},
            entrypoint="bash",
            hostname="localhost",
            exec_tmp=True,
        )

    def _inside(self, path: Path) -> Path:
        """Returns a path of the fuzz state, resolved, after a check that it stays inside the state folder.

        Raises:
            ForePassError: If the path resolves outside the state folder, such as through a link.
        """
        state = self._state.resolve()
        resolved = path.resolve()
        if resolved != state and not resolved.is_relative_to(state):
            raise ForePassError(f"the fuzz state path {path} resolves outside the fuzz state folder")
        return resolved

    def _saved(self, context: base.RunnerContext, path: Path) -> str:
        """Returns a stored input's path relative to the output folder that holds the fuzz state."""
        try:
            return path.relative_to(self._state.parent.parent).as_posix()
        except ValueError:
            return path.name


@dataclass(frozen=True)
class _Step:
    """What each container of one fuzz test shares."""

    build: java_build.JavaBuild
    locked: tool_lock.LockedTool
    out: Path
    corpus: Path
    workdir: str
    # The JDK that runs the fuzz test: JDK 25 for a module of Java 22 to 25, else JDK 21 (#476).
    jdk: int = 21
    # The fuzz test's folder in the corpus, such as "demo.ParserFuzzTest/parse", which a step in the VM sends.
    test_folder: str = ""


def _class_folders(module: java_build.JavaModule) -> list[Path]:
    """Returns the class folders where a module's fuzz tests may be: its tests', each other language's, and its main."""
    folders = (module.test_classes, *module.other_test_classes, module.classes, *module.other_main_classes)
    return [path for path in folders if path is not None]


def _regular_files(folder: Path) -> list[Path]:
    """Returns each regular file under a folder, without following a link, sorted."""
    if folder.is_symlink() or not folder.is_dir():
        return []
    found = []
    for directory, subdirectories, files in os.walk(folder, followlinks=False):
        subdirectories[:] = sorted(name for name in subdirectories if not (Path(directory) / name).is_symlink())
        found += [path for name in files if (path := Path(directory) / name).is_file() and not path.is_symlink()]
    return sorted(found)


def _parents(path: str) -> list[str]:
    """Returns a relative folder and each of its parents, outermost first, such as ["corpus/a", "corpus/a/b"]."""
    parts = path.split("/")
    return ["/".join(parts[:index]) for index in range(2, len(parts) + 1)]


def _mountpoint(build: java_build.JavaBuild, module: java_build.JavaModule) -> Path:
    """Returns the folder in the build's copy where the corpus mounts, `.cifuzz-corpus` in the module folder.

    JUnit's Jazzer keeps the corpus in `.cifuzz-corpus` of its working folder. A corpus that the project keeps there
    stays in place: it seeds ForePass's corpus first, and the mount then covers it. A rename there, just before a
    container starts, left a stale read-only folder in the container in a real run, so nothing is renamed.

    Raises:
        ForePassError: If the module folder resolves outside the build's copy.
    """
    if build.workdir is None:
        raise ForePassError("the Java build has no work folder")
    source = (build.workdir / "src").resolve()
    folder = (source / module.folder).resolve() if module.folder else source
    if not folder.is_relative_to(source):
        raise ForePassError(f"the module folder {module.folder} resolves outside the build's copy")
    point = folder / ".cifuzz-corpus"
    if point.is_symlink() or (point.exists() and not point.is_dir()):
        point.unlink()
    point.mkdir(exist_ok=True)
    return point


def _seed(committed: Path, corpus: Path, root: Path) -> None:
    """Copies the regular files of a committed corpus into ForePass's corpus, without links or large files.

    The corpus folder must resolve inside the build's copy, so a link at any level of its path reads nothing.
    """
    # The path ends in the corpus folder, the class folder, and the method folder. None may be a link.
    node = committed
    for _level in range(3):
        if node.is_symlink():
            return
        node = node.parent
    try:
        resolved = committed.resolve(strict=True)
    except (OSError, RuntimeError):
        return
    if not resolved.is_relative_to(root) or not resolved.is_dir():
        return
    for path in resolved.iterdir():
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_SEED_BYTES:
            continue
        target = corpus / path.name
        if not target.exists():
            with contextlib.suppress(OSError):
                shutil.copy2(path, target)


# The class of an exception, such as org.junit.platform.commons.JUnitException.
_EXCEPTION_KIND = re.compile(r"\b(?P<kind>(?:[a-z][a-z0-9_]*\.)*[A-Z][A-Za-z0-9_$]*(?:Exception|Error))\b")


def _error_line(log: str) -> str:
    """Names the class of the first exception in Jazzer's log and of its deepest cause, and never their text.

    An exception's text can quote the target or a fuzz input, so no report repeats it (#513).
    """
    lines = [line.strip() for line in log.splitlines()]
    first = next((match["kind"] for line in lines if line and not line.startswith("at ")
                  and (match := _EXCEPTION_KIND.search(line))), "")
    cause = next((match["kind"] for line in reversed(lines) if line.startswith("Caused by: ")
                  and (match := _EXCEPTION_KIND.search(line))), "")
    if first and cause and cause != first:
        return f"it stopped with {first}, caused by {cause}"
    return f"it stopped with {first}" if first else ""


def _image_missing(stderr: str) -> bool:
    return any(marker in stderr.lower() for marker in _IMAGE_MISSING_MARKERS)


def _summary(runs: Sequence[TestRun], found: Sequence[sarif.Finding], unplaced: int, unknown: Sequence[str],
             versions: dict[str, str], dropped: dict[str, list[str]], run_slice: Slice, seconds: float) -> str:
    """Returns the literate summary of the run."""
    minutes = f"{seconds / 60:g}"
    message = (
        f"Jazzer {JAZZER_VERSION} ran {len(runs)} fuzz test(s) for up to {minutes} minute(s) each, and found"
        f" {len(found)} distinct failure(s)."
    )
    fixed = sum(run.fixed for run in runs)
    if fixed:
        message += f" {fixed} stored failing input(s) pass now, so they moved into the corpus."
    unreplayed = sum(run.unreplayed for run in runs)
    if unreplayed:
        message += (
            f" {unreplayed} new failing input(s) could not be replayed, so the run stored them for the next run's"
            " replay and reports them then."
        )
    unconfirmed = sum(run.unconfirmed for run in runs)
    if unconfirmed:
        message += f" {unconfirmed} failing input(s) did not fail again on replay, so the run dropped them."
    if not run_slice.whole:
        parts = []
        if run_slice.modules:
            parts.append(f"modules {', '.join(run_slice.modules)}")
        if run_slice.classes:
            parts.append(f"classes {', '.join(run_slice.classes)}")
        message += f" The run covers the slice of {' and '.join(parts)}."
    stopped = [run for run in runs if run.stopped_early]
    if stopped:
        shown = ", ".join(f"{run.test.name} ({run.stopped_early})" for run in stopped[:_MAX_NAMED])
        message += (
            f" libFuzzer stops a fuzz test at its first timeout, or when it passes the memory limit, so"
            f" {len(stopped)} fuzz test(s) stopped early: {shown}."
        )
    for run in runs:
        if run.timed_out:
            message += f" The container of {run.test.name} ran out of time, so its results may be partial."
        if run.problem:
            message += f" Jazzer did not run {run.test.name}: {run.problem}."
    for folder, version in sorted(versions.items()):
        name = f"Module {folder}" if folder else "The root module"
        message += f" {name} names Jazzer {version}. ForePass ran its own Jazzer {JAZZER_VERSION} in place of it."
    for folder, names in sorted(dropped.items()):
        name = f"module {folder}" if folder else "the root module"
        message += (
            f" Per decision D36, Jazzer did not use the parameter(s) {', '.join(names)} of the"
            f" junit-platform.properties of {name}, which hide findings."
        )
    if unplaced:
        message += f" {unplaced} failure(s) had no stack frame in the target's source folders."
    if unknown:
        names = ", ".join(unknown)
        message += f" The slice names {len(unknown)} folder(s) that are not a module of the build: {names}."
    return message


def _read(path: Path) -> str:
    """Returns a log's text, or its last 4 MB for a longer one, since its end says how the run stopped."""
    try:
        with path.open("rb") as handle:
            size = handle.seek(0, 2)
            handle.seek(max(0, size - _MAX_LOG_BYTES))
            data = handle.read(_MAX_LOG_BYTES)
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
