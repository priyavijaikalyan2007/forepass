# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4c575dad-5058-474d-89cc-4795e09b6035
# Created: 2026

# COMPONENT: ForePassGitleaksRunner
# PURPOSE: Runs the pinned gitleaks image against a folder and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassGitleaksConverter]]
# FLOW: code track -> GitleaksRunner.run -> container -> CommandRunner -> converter -> SARIF
# SECURITY: Scans offline in a hardened container. gitleaks does not verify, so no network.

"""The gitleaks secrets runner.

gitleaks detects committed secrets by pattern. This runner runs the digest-pinned
image from tools.lock against the target folder, in a hardened container with no
network, and converts the output to SARIF. It never fails hard when the runtime
is missing; it reports a skip so the run continues.

ForePass passes a config of its own, so gitleaks reads no `.gitleaks.toml` from
the target. Per decision D36, that config adds the rules of the target's own
`.gitleaks.toml` at its root, each with the prefix "target-", so a target rule
never replaces a default rule. It drops the allowlists and the disabled rules,
which hide findings. A target rule that gitleaks cannot load would stop the
scan, so the runner then scans again without the target rules, and says so.
"""

from pathlib import Path


from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions, scan_inputs, tool_settings
from forepass.runners.secrets import gitleaks_sarif


# The gitleaks ignore file, which lists the fingerprints that gitleaks skips.
_IGNORE_FILE = ".gitleaksignore"


class GitleaksRunner:
    """Runs gitleaks for the secrets concern."""

    _TOOL_ID = "gitleaks"
    _MOUNT_TARGET = "/scan"
    _INFO_URI = "https://github.com/gitleaks/gitleaks"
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
        """Runs gitleaks against the target folder and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"gitleaks is not pinned in tools.lock: {error}")

        rules, note = _target_rules(context.target_path.resolve())
        try:
            result = self._command_runner.run(self._build_argv(locked, context, rules), timeout=self._TIMEOUT_SECONDS)
            if rules and result.exit_code != 0 and not result.stdout.strip():
                # A target rule that gitleaks cannot load stops the scan. Scan with the default rules alone.
                result = self._command_runner.run(self._build_argv(locked, context, []), timeout=self._TIMEOUT_SECONDS)
                note = ("gitleaks could not load the rules of .gitleaks.toml, so it scanned with its default rules"
                        " alone.")
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        if result.exit_code != 0 and not result.stdout.strip():
            detail = base.exit_detail(result.exit_code)
            return self._failed(f"gitleaks did not run: {detail}")

        try:
            findings = gitleaks_sarif.to_findings(result.stdout, mount_prefix=self._MOUNT_TARGET)
        except base.UnreadableOutput as error:
            return base.unreadable(self._TOOL_ID, "gitleaks", error)
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(
            tool_id=self._TOOL_ID,
            status=base.RunnerStatus.RAN,
            sarif=log,
            message=" ".join(part for part in (f"gitleaks reported {len(findings)} secret finding(s).", note) if part),
        )

    def _build_argv(self, locked: tool_lock.LockedTool, context: base.RunnerContext, rules: list[dict]) -> list[str]:
        """Builds the hardened, offline container command for the scan, with the target rules added."""
        config_text = exclusions.gitleaks_config_toml()
        if rules:
            config_text += "\n# The rules of the target's .gitleaks.toml, without their allowlists.\n"
            config_text += tool_settings.gitleaks_rules_toml(rules)
        config_mount = scan_inputs.write(context.layout, "gitleaks.toml", config_text)
        tool_args = [
            "dir",
            self._MOUNT_TARGET,
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--no-banner",
            "--exit-code",
            "0",
            "--config",
            scan_inputs.container_path("gitleaks.toml"),
        ]
        # gitleaks applies a .gitleaksignore file from the ignore path and from
        # the scanned folder. The ignore path is the inputs folder, which has
        # none, and an empty file hides the target's own, per decision D35.
        tool_args += ["--gitleaks-ignore-path", scan_inputs.MOUNT_TARGET]
        if not base.honors_tool_comments(context):
            # A stricter inline mode reports a secret on a `gitleaks:allow` line.
            tool_args.append("--ignore-gitleaks-allow")
        target = context.target_path.resolve()
        target_mount = container.Mount(source=target, target=self._MOUNT_TARGET, read_only=True)
        mounts = [target_mount, config_mount, *base.scope_masks(context, self._MOUNT_TARGET)]
        ignore_target = f"{self._MOUNT_TARGET}/{_IGNORE_FILE}"
        # The scope can already hide the file, such as when git ignores it.
        if (target / _IGNORE_FILE).is_file() and all(mount.target != ignore_target for mount in mounts):
            empty = scan_inputs.empty_file(context.layout)
            mounts.append(container.Mount(source=empty, target=ignore_target))
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=tool_args,
            mounts=mounts,
            network=container.NETWORK_NONE,
        )

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _target_rules(target: Path) -> tuple[list[dict], str]:
    """Returns the rules of the target's root .gitleaks.toml that ForePass adds, and a note for the message."""
    source = target / tool_settings.GITLEAKS_NAMES[0]
    if not source.is_file():
        return [], ""
    text = tool_settings.read_text(source)
    rules, review = tool_settings.gitleaks_rules(text) if text is not None else ([], None)
    if review is None or review.unreadable:
        return [], f"ForePass could not read {source.name}, so none of its rules were used."
    if not rules:
        return [], ""
    return rules, f"ForePass added {len(rules)} rule(s) of {source.name}."
