# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 91e99513-6591-4ecd-a4f3-40d83a3fb721
# Created: 2026

# COMPONENT: ForePassTruffleHogRunner
# PURPOSE: Runs the pinned TruffleHog image against a folder and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassTruffleHogConverter]]
# FLOW: code track -> TruffleHogRunner.run -> container -> CommandRunner -> converter -> SARIF
# SECURITY: Scans in a hardened container. Verification needs network, which is off by default.

"""The TruffleHog secrets runner.

TruffleHog detects committed secrets. This runner runs the digest-pinned image
from tools.lock against the target folder, in a hardened container, and converts
the output to SARIF. Verification contacts provider hosts, so it needs network
access. The default is no network, in which case the runner disables
verification. TruffleHog drops an unverified finding whose secret holds a word
of its lists, and the setting `trufflehog_word_filter` keeps such findings by
default. The runner never fails hard when the runtime is missing. It reports a
skip, so the run can continue and the report can record it.
"""

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions, scan_inputs
from forepass.runners.secrets import trufflehog_sarif

# The results that TruffleHog writes when the word filter keeps its findings: its default three, and the unverified
# findings that its word lists would drop.
KEEP_FILTERED_RESULTS = "--results=verified,unknown,unverified,filtered_unverified"


class TruffleHogRunner:
    """Runs TruffleHog for the secrets concern."""

    _TOOL_ID = "trufflehog"
    _MOUNT_TARGET = "/scan"
    _INFO_URI = "https://github.com/trufflesecurity/trufflehog"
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
        """Runs TruffleHog against the target folder and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"TruffleHog is not pinned in tools.lock: {error}")

        argv = self._build_argv(locked, context)
        try:
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        if result.exit_code != 0 and not result.stdout.strip():
            detail = base.exit_detail(result.exit_code)
            return self._failed(f"TruffleHog did not run: {detail}")

        findings = trufflehog_sarif.to_findings(
            result.stdout, mount_prefix=self._MOUNT_TARGET, source_root=context.target_path.resolve()
        )
        message = f"TruffleHog reported {len(findings)} secret finding(s)."
        # A line that is not JSON names no file, so the whole target counts as not checked (#503).
        unreadable = trufflehog_sarif.unreadable_lines(result.stdout)
        if unreadable:
            message += (f" {unreadable} line(s) of its output were not JSON, so ForePass cannot tell which files it"
                        " checked.")
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(
            tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
            unchecked_paths=frozenset({"/"}) if unreadable else frozenset(),
        )

    def _build_argv(self, locked: tool_lock.LockedTool, context: base.RunnerContext) -> list[str]:
        """Builds the hardened container command for the scan."""
        network = self._network_mode()
        exclude_mount = scan_inputs.write(
            context.layout, "trufflehog-exclude.txt", exclusions.trufflehog_exclude_paths()
        )
        tool_args = [
            "filesystem",
            self._MOUNT_TARGET,
            "--json",
            "--no-update",
            "--exclude-paths",
            scan_inputs.container_path("trufflehog-exclude.txt"),
        ]
        if network == container.NETWORK_NONE:
            tool_args.append("--no-verification")
        if self._config.trufflehog_word_filter() == "keep":
            # TruffleHog drops an unverified finding whose secret holds a word of its lists, so a scan with no network
            # would hide a real webhook URL. The setting keeps them (#532).
            tool_args.append(KEEP_FILTERED_RESULTS)
        if not base.honors_tool_comments(context):
            # A stricter inline mode reports a secret on a `trufflehog:ignore` line.
            tool_args.append("--no-ignore-tag")

        target_mount = container.Mount(
            source=context.target_path.resolve(),
            target=self._MOUNT_TARGET,
            read_only=True,
        )
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=tool_args,
            mounts=[target_mount, exclude_mount, *base.scope_masks(context, self._MOUNT_TARGET)],
            network=network,
        )

    def _network_mode(self) -> str:
        """Returns the network mode for TruffleHog, or none when not granted.

        The configuration accepts only TruffleHog's documented mode, "bridge", so no other network reaches the
        container (#511).
        """
        return self._config.network_mode(self._TOOL_ID) or container.NETWORK_NONE

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)
