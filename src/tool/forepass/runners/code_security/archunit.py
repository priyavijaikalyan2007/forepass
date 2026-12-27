# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a374434a-5c3e-47cf-942f-d044f47b94e9
# Created: 2026

# COMPONENT: ForePassArchUnitRunner
# PURPOSE: Reads the class uses of the Java build with ArchUnit 1.5.1, and checks them against [architecture].
# RELATES: [[ForePassRunner]] [[ForePassJavaBuild]] [[ForePassArchitectureRules]] [[ForePassJdepsRunner]]
# FLOW: code track -> ArchUnitRunner.run -> class folders -> ForePassArchUnit container -> uses -> rules -> SARIF
# SECURITY: Reads class files offline in a hardened container, as a user that is not root, with the build's work
#           folder mounted read only. The target itself is not mounted.

"""The ArchUnit runner, Task #474.

ArchUnit reads class files with its own importer. ForePass's reader in the
image prints each use between two packages, with its lines, and ForePass
checks the rules of `[architecture]` in `architecture.py`. jdeps reads the same
class files as a second tool of another origin, per decision D40. The two
differ: ArchUnit reads a use in an annotation, which jdeps does not, and jdeps
reads the class of a constant that javac inlined, which ArchUnit does not.
"""

import json

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, scan_inputs
from forepass.runners.code_security import architecture, java_build

TOOL_ID = "archunit"
ARCHUNIT_VERSION = "1.5.1"
_LABEL = f"ArchUnit {ARCHUNIT_VERSION}"
_WORK = "/work"
_FOLDERS = "archunit-classes.txt"
_INFO_URI = "https://www.archunit.org/"
_TIMEOUT_SECONDS = 3600.0


def parse(stdout: str) -> tuple[int, list[architecture.Use]] | None:
    """Reads the output of ForePass's ArchUnit reader, or returns None when it holds no count of classes.

    Returns:
        The number of classes that ArchUnit read, and each use.
    """
    classes: int | None = None
    uses: list[architecture.Use] = []
    for line in stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("classes"), int):
            classes = item["classes"]
            continue
        origin, target, lines, source = item.get("origin"), item.get("target"), item.get("lines"), item.get("source")
        if not isinstance(origin, str) or not isinstance(target, str):
            continue
        numbers = tuple(line for line in lines if isinstance(line, int)) if isinstance(lines, list) else ()
        uses.append(architecture.Use(origin, target, numbers, source if isinstance(source, str) else None))
    return None if classes is None else (classes, uses)


class ArchUnitRunner:
    """Checks the target's architecture with the class uses that ArchUnit reads, from a self-built image."""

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
        """Returns the pinned tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads the class uses of the built modules, and checks them against the target's architecture."""
        try:
            locked = self._lock.get(TOOL_ID)
            declared = self._config.architecture()
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"ArchUnit did not run: {error}")
        if self._build is None:
            return _result(base.RunnerStatus.SKIPPED, "ArchUnit reads class files, and no Java build ran.")
        build = self._build.result(context)
        modules = build.built_modules
        if build.path == "none" or build.workdir is None or not modules:
            reason = "no Java build ran" if build.path == "none" else "the Java build compiled no module"
            skipped = _result(base.RunnerStatus.SKIPPED, f"ArchUnit reads class files, and {reason}.")
            return base.no_input(skipped) if build.no_input else skipped

        folders = [build.container_path(module.classes) for module in modules if module.classes is not None]
        inputs = scan_inputs.write(context.layout, _FOLDERS, "".join(f"{folder}\n" for folder in folders))
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=[scan_inputs.container_path(_FOLDERS)],
            mounts=[container.Mount(source=build.workdir, target=_WORK, read_only=True), inputs],
            network=container.NETWORK_NONE,
            workdir=container.CONTAINER_TMP,
            env=dict(container.TMP_HOME_ENV),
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
                    "The ArchUnit image is not built. Build it with containers/archunit/build.sh.",
                )
            detail = result.stderr.strip()[-300:] or f"exit code {result.exit_code}"
            return _result(base.RunnerStatus.FAILED, f"ArchUnit did not run: {detail}")
        parsed = parse(result.stdout)
        if parsed is None:
            detail = result.stderr.strip()[-300:] or "no output"
            return _result(base.RunnerStatus.FAILED, f"ArchUnit wrote no output that ForePass can read: {detail}")
        classes, uses = parsed

        root = context.target_path.resolve()
        source_folders = tuple((folder, module.classes) for module in modules for folder in module.sources)
        report = architecture.report(TOOL_ID, _LABEL, uses, declared, root, source_folders, context.scope)
        message = f"{_LABEL} read {classes} class(es) of {len(modules)} built module(s).{report.note}"
        failed = [module for module in build.modules if not module.built]
        if failed:
            message += f" {len(failed)} module(s) did not compile, so ArchUnit did not read them."
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=build.unbuilt_paths)


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    """Returns a result with no SARIF."""
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
