# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a7ee962d-ec48-4ee5-a184-9c545562013c
# Created: 2026

# COMPONENT: ForePassJdepsRunner
# PURPOSE: Reads the class uses of the Java build with the JDK's jdeps, and checks them against [architecture].
# RELATES: [[ForePassRunner]] [[ForePassJavaBuild]] [[ForePassArchitectureRules]] [[ForePassArchUnitRunner]]
# FLOW: code track -> JdepsRunner.run -> one jdeps call for each module -> class uses -> rules -> SARIF
# SECURITY: Reads class files offline in a hardened container, as a user that is not root, with the build's work
#           folder mounted read only. The target itself is not mounted.

"""The jdeps runner, Task #474.

jdeps comes with the JDK, so it runs from the image of ForePass's Java build,
with the JDK that the newest module needs. It is the second tool of another
origin beside ArchUnit, per decision D40, and ForePass checks its uses with the
same rules.

Three facts of jdeps shape the call, each found on public code on 27 December
2026:

- By default jdeps hides a use inside one archive, and a class folder is an
  archive, so the call passes `-filter:none`.
- Given a class folder that holds `module-info.class`, jdeps resolves the
  module's requirements first. It stops when one is missing, when two jars on
  the module path export one package, or when a jar there is a multi-release
  jar and no release is named. JUnit's modules hit the last two. So the call
  passes the class files of the folder, without `module-info.class`, and jdeps
  resolves no module. On Keycloak's services jar, the class files gave the same
  44169 class pairs as the folder.
- One jdeps call reads one module, in as many runs of jdeps as `find -exec`
  needs. A module that jdeps cannot read leaves only that module unchecked.
"""

import re
from pathlib import Path

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, scan_inputs
from forepass.runners.code_security import architecture, java_build

TOOL_ID = "jdeps"
_IMAGE_TOOL_ID = "java-build"
_WORK = "/work"
_SCRIPT = "jdeps-modules.sh"
_LIST = "jdeps-modules.txt"
_INFO_URI = "https://docs.oracle.com/en/java/javase/21/docs/specs/man/jdeps.html"
_TIMEOUT_SECONDS = 3600.0
_MARKER = "@@forepass-module"
# One line of `-verbose:class`: the using class, the used class, and where jdeps found the used class.
_USE = re.compile(r"^\s+([\w$.]+)\s+->\s+([\w$.]+)\s+\S.*$")
_ERROR = re.compile(r"Exception|Error|error:")

# Each line of the list holds a class folder. The script passes its class files, without a module descriptor or the
# META-INF folder, and prints a marker with the module's number and the exit code after each module, so ForePass
# tells the modules apart. find's exit code is not zero when one run of jdeps failed.
_SCRIPT_TEXT = f"""\
set -u
jdeps="$1"
number=0
while IFS= read -r classes; do
  number=$((number + 1))
  find "$classes" -path '*/META-INF' -prune -o -type f -name '*.class' ! -name module-info.class \
    -exec "$jdeps" -verbose:class -filter:none {{}} + 2>&1
  echo "{_MARKER} $number $?"
done < "$2"
"""


def parse(stdout: str, count: int) -> tuple[list[architecture.Use], dict[int, str]]:
    """Reads the script's output.

    Args:
        stdout: The output of the script.
        count: The number of modules that the script read.

    Returns:
        Each use, and for each module that jdeps did not read, its number from 1 and its error: the first line that
        names an exception or an error, or else the last line jdeps wrote.
    """
    uses: list[architecture.Use] = []
    failed: dict[int, str] = {}
    pending: list[architecture.Use] = []
    last = error = ""
    seen: set[int] = set()
    for line in stdout.splitlines():
        if line.startswith(_MARKER):
            parts = line.split()
            if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                number, code = int(parts[1]), int(parts[2])
                seen.add(number)
                if code == 0:
                    uses.extend(pending)
                else:
                    failed[number] = error or last or f"exit code {code}"
            pending, last, error = [], "", ""
            continue
        match = _USE.match(line)
        if match:
            pending.append(architecture.Use(match.group(1), match.group(2)))
        elif line.strip():
            last = line.strip()[:300]
            if not error and _ERROR.search(line):
                error = last
    for number in range(1, count + 1):
        if number not in seen:
            failed[number] = "jdeps did not finish"
    return uses, failed


class JdepsRunner:
    """Checks the target's architecture with the class uses that jdeps reads, from the Java build's image."""

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
        build: java_build.JavaBuildStage | None = None,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner
        self._build = build

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier. jdeps comes with the JDK of the Java build's pinned image."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads the class uses of each built module, and checks them against the target's architecture."""
        try:
            locked = self._lock.get(_IMAGE_TOOL_ID)
            declared = self._config.architecture()
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"jdeps did not run: {error}")
        if self._build is None:
            return _result(base.RunnerStatus.SKIPPED, "jdeps reads class files, and no Java build ran.")
        build = self._build.result(context)
        modules = build.built_modules
        if build.path == "none" or build.workdir is None or not modules:
            reason = "no Java build ran" if build.path == "none" else "the Java build compiled no module"
            skipped = _result(base.RunnerStatus.SKIPPED, f"jdeps reads class files, and {reason}.")
            return base.no_input(skipped) if build.no_input else skipped

        jdk = java_build.newest_jdk(modules)
        folders = "".join(f"{build.container_path(module.classes or Path())}\n" for module in modules)
        inputs = scan_inputs.write(context.layout, _LIST, folders)
        scan_inputs.write(context.layout, _SCRIPT, _SCRIPT_TEXT)
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            entrypoint="sh",
            command=[
                scan_inputs.container_path(_SCRIPT),
                f"{java_build.JDK_HOMES[jdk]}/bin/jdeps",
                scan_inputs.container_path(_LIST),
            ],
            mounts=[container.Mount(source=build.workdir, target=_WORK, read_only=True), inputs],
            network=container.NETWORK_NONE,
            workdir=container.CONTAINER_TMP,
            env={**container.TMP_HOME_ENV, **java_build.jdk_env(jdk)},
            hostname="localhost",
        )
        try:
            result = self._command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return _result(base.RunnerStatus.FAILED, str(error))
        if result.exit_code != 0:
            if java_build.image_missing(result.stderr):
                return _result(
                    base.RunnerStatus.SKIPPED,
                    "The image of ForePass's Java build is not built. Build it with containers/java-build/build.sh.",
                )
            detail = result.stderr.strip()[-300:] or f"exit code {result.exit_code}"
            return _result(base.RunnerStatus.FAILED, f"jdeps did not run: {detail}")
        uses, failed = parse(result.stdout, len(modules))
        if len(failed) == len(modules):
            detail = next(iter(failed.values()))
            return _result(base.RunnerStatus.FAILED, f"jdeps read no module. The first error: {detail}")

        root = context.target_path.resolve()
        read = [module for number, module in enumerate(modules, start=1) if number not in failed]
        source_folders = tuple((folder, module.classes) for module in read for folder in module.sources)
        label = f"jdeps of JDK {jdk}"
        report = architecture.report(TOOL_ID, label, uses, declared, root, source_folders, context.scope)
        message = f"{label} read the classes of {len(read)} built module(s).{report.note}"
        unchecked = set(build.unbuilt_paths)
        if failed:
            names = [modules[number - 1].folder or "the root module" for number in sorted(failed)]
            first = failed[min(failed)]
            message += (
                f" jdeps could not read {len(failed)} module(s), so their files stay unchecked: {', '.join(names[:5])}."
                f" The first error: {first}"
            )
            for number in failed:
                unchecked.update(modules[number - 1].paths)
        not_built = [module for module in build.modules if not module.built]
        if not_built:
            message += f" {len(not_built)} module(s) did not compile, so jdeps did not read them."
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(unchecked))


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    """Returns a result with no SARIF."""
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
