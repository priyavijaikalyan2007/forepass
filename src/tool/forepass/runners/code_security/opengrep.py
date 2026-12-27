# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b8d0325f-2386-4a09-bd50-daa433163a11
# Created: 2026

# COMPONENT: ForePassOpengrepRunner
# PURPOSE: Runs the self-built Opengrep image against a folder with a rule set and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassOpengrepConverter]]
# FLOW: code track -> OpengrepRunner.run -> container -> CommandRunner -> converter -> SARIF
# SECURITY: Scans offline in a hardened container with a read-only rule set mount.

"""The Opengrep static-analysis runner.

Opengrep finds code-security patterns across the tier-1 languages. ForePass runs
the self-built image against the target, with the ForePass rule set mounted
read-only, offline. It converts Opengrep's SARIF to ForePass findings. When the
image is not built, it skips with a hint to run the build script.
"""

import dataclasses
from pathlib import Path

from forepass.core import container, line_keys, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, exclusions
from forepass.runners.code_security import opengrep_sarif, tenant_filter

_IMAGE_MISSING_MARKERS = (
    "unable to find image",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "image not known",
)


class OpengrepRunner:
    """Runs Opengrep for the code-security concern."""

    _TOOL_ID = "opengrep"
    _MOUNT_TARGET = "/scan"
    _MOUNT_RULES = "/rules"
    _INFO_URI = "https://github.com/opengrep/opengrep"
    _BUILD_HINT = "Build it with containers/opengrep/build.sh."
    _TIMEOUT_SECONDS = 3600.0

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
        rules_dir: Path,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner
        self._rules_dir = rules_dir

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return self._TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return self._TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Runs Opengrep against the target folder and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"Opengrep is not pinned in tools.lock: {error}")

        if not self._rules_dir.is_dir():
            return self._skipped(f"The Opengrep rule set is missing at {self._rules_dir}.")

        argv = self._build_argv(locked, context)
        try:
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        category_map = categories.opengrep_category_map(self._rules_dir)
        findings = opengrep_sarif.to_findings(
            result.stdout,
            mount_prefix=self._MOUNT_TARGET,
            honor_in_source=base.honors_tool_comments(context),
            source_root=context.target_path.resolve(),
            category_of=lambda rule_id: category_map.category_of(self._TOOL_ID, rule_id),
            note_categories=self._config.note_categories(),
            row_of=category_map.opengrep_rows.get,
        )
        if not findings and not _looks_like_sarif(result.stdout):
            if _image_is_missing(result.stderr):
                return self._skipped(f"The Opengrep image is not built. {self._BUILD_HINT}")
            detail = result.stderr.strip()[:200] or f"exit code {result.exit_code}"
            return self._failed(f"Opengrep did not run: {detail}")

        # The collector rules of row T03-07 find each vector search. Their results stay out of the report, and the
        # tenant check compares them (#473).
        findings = [finding for finding in findings if not finding.rule_id.startswith(tenant_filter.COLLECTOR_PREFIX)]
        tenants = tenant_filter.check(
            tenant_filter.collected(result.stdout, mount_prefix=self._MOUNT_TARGET),
            source_root=context.target_path.resolve(),
            tenancy=self._config.tenancy(),
            honor_in_source=base.honors_tool_comments(context),
        )
        level = "note" if categories.row_category(tenant_filter.ROW) in self._config.note_categories() else None
        derived = [dataclasses.replace(finding, level=level or finding.level) for finding in tenants.findings]
        findings += line_keys.with_line_keys(derived, context.target_path.resolve())
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        problems = opengrep_sarif.run_problems(
            result.stdout, mount_prefix=self._MOUNT_TARGET, rules_prefix=self._MOUNT_RULES
        )
        return base.RunnerResult(
            tool_id=self._TOOL_ID,
            status=base.RunnerStatus.RAN,
            sarif=log,
            message=f"Opengrep reported {len(findings)} finding(s)." + tenants.note + problems_note(problems),
        )

    def _build_argv(self, locked: tool_lock.LockedTool, context: base.RunnerContext) -> list[str]:
        """Builds the hardened, offline container command for the scan."""
        tool_args = [
            "scan",
            "--config",
            self._MOUNT_RULES,
            self._MOUNT_TARGET,
            "--sarif",
            "--no-rewrite-rule-ids",
            # Opengrep's built-in ignore list skips test folders and keeps
            # build output, and a target's .semgrepignore can hide any file.
            # ForePass turns both off and passes its own default exclusions.
            "--x-ignore-semgrepignore-files",
            # A taint rule that sets interfile follows a value across files, such as from a controller to the
            # service that builds a prompt (#473). Only such rules pay for it. On LangChain4j's 4461 Java files,
            # the scan took 28 seconds with it and 10 without it.
            "--enable-interfile",
            *exclusions.opengrep_exclude_args(),
        ]
        if not base.honors_tool_comments(context):
            # A stricter inline mode reports the lines that a `nosem` comment hides.
            tool_args.append("--disable-nosem")
        mounts = [
            container.Mount(source=context.target_path.resolve(), target=self._MOUNT_TARGET, read_only=True),
            container.Mount(source=self._rules_dir.resolve(), target=self._MOUNT_RULES, read_only=True),
            *base.scope_masks(context, self._MOUNT_TARGET),
        ]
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


def _looks_like_sarif(stdout: str) -> bool:
    """Returns whether stdout looks like a SARIF log, even with no findings."""
    return '"runs"' in stdout and '"version"' in stdout


def _image_is_missing(stderr: str) -> bool:
    """Returns whether the runtime error means the image was not built or found."""
    lowered = stderr.lower()
    return any(marker in lowered for marker in _IMAGE_MISSING_MARKERS)



def problems_note(problems: opengrep_sarif.RunProblems) -> str:
    """Returns the sentences that name the problems of a run, or "" when it had none (#485)."""
    note = ""
    if problems.rule_files:
        shown = ", ".join(problems.rule_files[:3])
        note += f" {len(problems.rule_files)} rule file(s) did not load, so their rules did not run: {shown}."
    if problems.parse_errors:
        path, line = problems.parse_errors[0]
        files = len({path for path, _ in problems.parse_errors})
        note += (f" Opengrep could not fully parse {files} file(s), so it skipped part of each, such as {path} at"
                 f" line {line}.")
    if problems.other_errors:
        note += f" Opengrep listed {problems.other_errors} other error(s) of the run."
    return note
