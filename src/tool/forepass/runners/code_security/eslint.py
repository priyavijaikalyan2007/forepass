# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 88477cc9-d32b-48e3-b77c-ec259f0cfa43
# Created: 2026

# COMPONENT: ForePassEslintRunner
# PURPOSE: Runs the self-built ESLint image against a folder and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassEslintConverter]]
# FLOW: code track -> EslintRunner.run -> container -> CommandRunner -> converter -> SARIF
# SECURITY: Runs the ForePass config with config look-up off, so a target cannot disable a rule.

"""The ESLint static-analysis runner.

ESLint with the security plugins covers the JavaScript and TypeScript
code-security rows. It has no official ForePass image, so ForePass runs a
self-built image whose Dockerfile is in `containers/eslint`. When that image is
not built, the runner reports a skip with a hint to build it.

The scan runs with config look-up disabled and the ForePass config supplied, so
a target cannot disable a security rule through its own ESLint config. It also
runs with inline config disabled, so a target cannot hide a finding with an
`eslint-disable` comment in its source. It parses without type information, so
the scan needs no installed dependencies and runs offline. ESLint exits non-zero
when it finds an error, so a non-zero exit with output on standard output is a
successful run, not a failure.
"""

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions
from forepass.runners.code_security import eslint_json

# Markers in a runtime's error output that mean the image was not built or found.
_IMAGE_MISSING_MARKERS = (
    "unable to find image",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "image not known",
)


class EslintRunner:
    """Runs ESLint for the code-security concern, from a self-built image."""

    _TOOL_ID = "eslint"
    _MOUNT_TARGET = "/scan"
    _CONFIG_PATH = "/forepass/eslint.config.mjs"
    _INFO_URI = "https://github.com/eslint/eslint"
    _BUILD_HINT = "Build it with containers/eslint/build.sh."
    _TIMEOUT_SECONDS = 1800.0

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return self._TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return self._TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Runs ESLint against the target folder and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"ESLint is not pinned in tools.lock: {error}")

        argv = self._build_argv(locked, context)
        try:
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        if result.exit_code != 0 and not result.stdout.strip():
            if _image_is_missing(result.stderr):
                return self._skipped(f"The ESLint image is not built. {self._BUILD_HINT}")
            detail = base.exit_detail(result.exit_code)
            return self._failed(f"ESLint did not run: {detail}")

        try:
            findings = eslint_json.to_findings(
                result.stdout, mount_prefix=self._MOUNT_TARGET, source_root=context.target_path.resolve()
            )
            unparsed = eslint_json.unparsed_paths(result.stdout, self._MOUNT_TARGET)
        except base.UnreadableOutput as error:
            return base.unreadable(self._TOOL_ID, "ESLint", error)
        message = f"ESLint reported {len(findings)} finding(s)."
        if unparsed:
            message += f" ESLint could not parse {len(unparsed)} file(s), so it did not check them."
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(
            tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message, unchecked_paths=unparsed
        )

    def _build_argv(self, locked: tool_lock.LockedTool, context: base.RunnerContext) -> list[str]:
        """Builds the hardened, offline container command for the scan."""
        mount = container.Mount(
            source=context.target_path.resolve(),
            target=self._MOUNT_TARGET,
            read_only=True,
        )
        command = ["--no-config-lookup"]
        if not base.honors_tool_comments(context):
            # A stricter inline mode ignores each `eslint-disable` and inline rule comment.
            command.append("--no-inline-config")
        command += [
            "-c",
            self._CONFIG_PATH,
            "-f",
            "json",
            "--no-error-on-unmatched-pattern",
        ]
        for pattern in exclusions.eslint_ignore_patterns():
            command += ["--ignore-pattern", pattern]
        command.append(".")
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=command,
            mounts=[mount, *base.scope_masks(context, self._MOUNT_TARGET)],
            network=container.NETWORK_NONE,
            workdir=self._MOUNT_TARGET,
        )

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _image_is_missing(stderr: str) -> bool:
    """Returns whether the runtime error means the image was not built or found."""
    lowered = stderr.lower()
    return any(marker in lowered for marker in _IMAGE_MISSING_MARKERS)
