# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6bb088e9-6017-498f-88b7-96786f63ff96
# Created: 2026

# COMPONENT: ForePassDetectSecretsRunner
# PURPOSE: Runs the self-built detect-secrets image against a folder and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassDetectSecretsConverter]]
# FLOW: code track -> DetectSecretsRunner.run -> container -> CommandRunner -> converter -> SARIF
# SECURITY: Scans offline in a hardened container. detect-secrets stores a hash, never the secret.

"""The detect-secrets secrets runner.

detect-secrets scans for secrets with entropy and keyword heuristics. It has no
official image, so ForePass runs a self-built image whose Dockerfile is in
`containers/detect-secrets`. When that image is not built, the runner reports a
skip with a hint to build it, so the run continues. The scan runs with
`--all-files`, because the image has no git, and in the target working directory,
so the reported paths are target-relative.
"""

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions
from forepass.runners.secrets import detect_secrets_sarif

# Markers in a runtime's error output that mean the image was not built or found.
_IMAGE_MISSING_MARKERS = (
    "unable to find image",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "image not known",
)


class DetectSecretsRunner:
    """Runs detect-secrets for the secrets concern, from a self-built image."""

    _TOOL_ID = "detect-secrets"
    _MOUNT_TARGET = "/scan"
    _INFO_URI = "https://github.com/Yelp/detect-secrets"
    _BUILD_HINT = "Build it with containers/detect-secrets/build.sh."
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
        """Runs detect-secrets against the target folder and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"detect-secrets is not pinned in tools.lock: {error}")

        argv = self._build_argv(locked, context)
        try:
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        if result.exit_code != 0 and not result.stdout.strip():
            if _image_is_missing(result.stderr):
                return self._skipped(f"The detect-secrets image is not built. {self._BUILD_HINT}")
            detail = base.exit_detail(result.exit_code)
            return self._failed(f"detect-secrets did not run: {detail}")

        try:
            findings = detect_secrets_sarif.to_findings(
                result.stdout, mount_prefix=self._MOUNT_TARGET, source_root=context.target_path.resolve()
            )
        except base.UnreadableOutput as error:
            return base.unreadable(self._TOOL_ID, "detect-secrets", error)
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(
            tool_id=self._TOOL_ID,
            status=base.RunnerStatus.RAN,
            sarif=log,
            message=f"detect-secrets reported {len(findings)} secret finding(s).",
        )

    def _build_argv(self, locked: tool_lock.LockedTool, context: base.RunnerContext) -> list[str]:
        """Builds the hardened, offline container command for the scan."""
        mount = container.Mount(
            source=context.target_path.resolve(),
            target=self._MOUNT_TARGET,
            read_only=True,
        )
        command = [
            "scan",
            "--all-files",
            "--exclude-files",
            exclusions.detect_secrets_regex(),
            *exclusions.detect_secrets_digest_args(),
        ]
        if not base.honors_tool_comments(context):
            # A stricter inline mode reports a secret on a `pragma: allowlist secret` line.
            command += ["--disable-filter", "detect_secrets.filters.allowlist.is_line_allowlisted"]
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
