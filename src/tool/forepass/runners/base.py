# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0945d3b1-0902-48be-b6fd-6cf6de13dccb
# Created: 2026

# COMPONENT: ForePassRunner
# PURPOSE: Defines the runner contract, its result, and a registry of runners.
# RELATES: [[ForePassPackage]] [[ForePassOutputLayout]]
# FLOW: Track -> RunnerRegistry.get -> Runner.run(context) -> RunnerResult -> normalizer
# SECURITY: A runner converts tool output to SARIF. The context never carries a secret value.

"""The runner interface for ForePass.

A runner is a thin adapter. It starts one tool against a target and converts
the tool's output to SARIF. Each runner reports whether it ran, was skipped, or
failed, so the normalizer can place a skipped tool in the not-tested report.
The registry maps a stable runner name to its runner.
"""

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Protocol, runtime_checkable

from forepass.core import container
from forepass.core.errors import ForePassError
from forepass.core.output_layout import OutputLayout
from forepass.runners import scan_inputs
from forepass.runners.scan_scope import ScanScope


class RunnerStatus(Enum):
    """The outcome of a runner, which decides where its result is reported."""

    RAN = auto()
    SKIPPED = auto()
    FAILED = auto()


@dataclass(frozen=True)
class RunnerContext:
    """The inputs a runner needs for one run.

    Attributes:
        target_path: The folder, package, or working copy the runner examines.
        layout: The output layout, used for the run directory and the guard.
        settings: The per-tool settings from the configuration, such as the
            network permission. The default is an empty mapping, which means
            no setting is granted.
        inline_suppressions: The inline suppression mode for the run: "always",
            "forepass", or "never". A runner turns off its tool's own comments
            in the two stricter modes.
        scope: The paths the run leaves out: the configured exclusions and the
            files that git ignores. The default leaves out nothing more than
            the default exclusions.
    """

    target_path: Path
    layout: OutputLayout
    settings: Mapping[str, object] = field(default_factory=dict)
    inline_suppressions: str = "always"
    scope: ScanScope = field(default_factory=ScanScope)


@dataclass(frozen=True)
class RunnerResult:
    """The output of one runner.

    Attributes:
        tool_id: The identifier of the tool that ran, as pinned in tools.lock.
        status: Whether the runner ran, was skipped, or failed.
        sarif: The SARIF log as a parsed object, or None when nothing ran.
        message: A short, non-sensitive explanation for a skip or a failure.
        unchecked_units: The units that the runner could not check in this run, such as a fuzz test that did not
            start. Each finding of a unit names it in its `forepass/unit` property. An earlier finding of an
            unchecked unit is not fixed, since the run did not look.
        unchecked_paths: The target-relative files that the runner could not check, such as a file it could not
            parse, and the folders, each ending in "/", such as a module that did not build. "/" alone is the whole
            target. An earlier finding of the runner in such a file or folder is not fixed.
        no_input: Whether the runner skipped because the target has nothing for it to check, such as no shell script.
            It looked, so its earlier findings are fixed, except in its unchecked paths.
        optional: Whether the runner skipped because the user's settings leave it off, such as a tool that waits for
            a network grant. Its earlier findings stay not checked, but the skip does not make the run incomplete.
        declined: Whether the user's own setting disables the check, such as `infer = false` or a grant of "none".
            An optional skip that the user did not decline waits for a setting, which gives exit status 4.
    """

    tool_id: str
    status: RunnerStatus
    sarif: dict | None
    message: str = ""
    unchecked_units: frozenset[str] = frozenset()
    unchecked_paths: frozenset[str] = frozenset()
    no_input: bool = False
    optional: bool = False
    declined: bool = False


def no_input(result: RunnerResult, unchecked_paths: frozenset[str] = frozenset()) -> RunnerResult:
    """Marks a skipped result as one where the target has nothing for the runner to check.

    Args:
        result: The skipped result.
        unchecked_paths: The files or folders that the runner still could not check, such as a module that did not
            compile, where an earlier finding stays not checked.
    """
    return dataclasses.replace(result, no_input=True, unchecked_paths=result.unchecked_paths | unchecked_paths)


def optional(result: RunnerResult, *, declined: bool = False) -> RunnerResult:
    """Marks a skipped result as one that the user's settings leave off.

    Args:
        result: The skipped result.
        declined: Whether a setting that the user wrote disables the check, such as `infer = false`. Without it, the
            check waits for a setting that the user has not written, such as a network grant.
    """
    return dataclasses.replace(result, optional=True, declined=declined)


def from_build(result: RunnerResult, build: object) -> RunnerResult:
    """Marks a tool that needs a build as the build was: with no input, or off by the user's choice (#503).

    Args:
        result: The tool's result when the build gave it nothing to read.
        build: The build, with the fields no_input, optional, and declined.
    """
    if getattr(build, "no_input", False):
        return no_input(result)
    if getattr(build, "optional", False):
        return optional(result, declined=bool(getattr(build, "declined", False)))
    return result


def incomplete(result: RunnerResult) -> bool:
    """Returns whether a runner's check did not complete, which gives a run exit status 3 (#503).

    A runner that failed, or skipped for a reason other than its input or the user's settings, did not complete. So
    did one that ran but names a file or a unit that it could not check. A tool with no input, or one that a setting
    leaves off, completed what the user asked for.
    """
    if result.unchecked_paths or result.unchecked_units:
        return True
    if result.status is RunnerStatus.RAN:
        return False
    return not (result.no_input or result.optional)


def awaits_setting(result: RunnerResult) -> bool:
    """Returns whether a check is off only because it waits for a setting that the user has not written.

    Such a check gives exit status 4 unless the setting unconfigured_checks is "exit-0". A check that the user turned
    off, such as with `infer = false`, does not wait.
    """
    return result.optional and not result.declined and not incomplete(result)


class UnreadableOutput(ForePassError):
    """Raised by a converter when a tool's output is not in the form that the tool always writes.

    The message is ForePass's own fixed text, such as "not JSON", and never holds the output, which can quote the
    target's source.
    """


def unreadable(tool_id: str, label: str, error: UnreadableOutput) -> RunnerResult:
    """Returns the failed result of a runner whose tool wrote output that ForePass could not read."""
    return RunnerResult(
        tool_id=tool_id, status=RunnerStatus.FAILED, sarif=None,
        message=f"{label} wrote output that ForePass could not read: {error} So its check did not complete.",
    )


# What Docker and Podman write when an image is not on the machine.
IMAGE_MISSING_MARKERS = ("unable to find image", "no such image", "manifest unknown", "image not known")


def image_missing(stderr: str) -> bool:
    """Returns whether a container command failed because its image is not on the machine.

    It reads the tool's standard error for fixed markers only, so no text of it reaches a report (#513).
    """
    lowered = stderr.lower()
    return any(marker in lowered for marker in IMAGE_MISSING_MARKERS)


def exit_detail(exit_code: int) -> str:
    """Returns the safe description of a failed tool process (#513).

    A tool's standard error and output can quote the target's source or a secret, so no report repeats them. The
    exit status alone names the failure.
    """
    return f"it exited with status {exit_code}"


def honors_tool_comments(context: RunnerContext) -> bool:
    """Returns whether a tool may apply its own suppression comments in this run.

    Only the mode "always" lets a tool honor its own comments. The modes
    "forepass" and "never" turn them off, per decision D29.
    """
    return context.inline_suppressions == "always"


def scope_masks(context: RunnerContext, mount_target: str) -> list[container.Mount]:
    """Returns the mounts that hide each excluded folder and file from a tool.

    Args:
        context: The run context, with the scope and the output layout.
        mount_target: The path at which the runner mounts the target.

    Returns:
        A read-only mount of an empty folder over each excluded folder, and
        of an empty file over each excluded file.
    """
    scope = context.scope
    if not scope.has_exclusions():
        return []
    empty_dir = scan_inputs.empty_dir(context.layout)
    empty_file = scan_inputs.empty_file(context.layout)
    return scope.mask_mounts(context.target_path, mount_target, empty_dir, empty_file)


@runtime_checkable
class Runner(Protocol):
    """The contract every tool adapter implements."""

    @property
    def name(self) -> str:
        """Returns the stable runner name, such as "secrets"."""
        ...

    @property
    def tool_id(self) -> str:
        """Returns the identifier of the pinned tool the runner starts."""
        ...

    def run(self, context: RunnerContext) -> RunnerResult:
        """Runs the tool against the context and returns a result."""
        ...


class RunnerRegistry:
    """A registry that maps each runner name to its runner."""

    def __init__(self) -> None:
        self._runners: dict[str, Runner] = {}

    def register(self, runner: Runner) -> None:
        """Registers a runner under its name.

        Args:
            runner: The runner to register.

        Raises:
            ForePassError: If a runner with the same name is already registered.
        """
        if runner.name in self._runners:
            raise ForePassError(
                f"A runner named '{runner.name}' is already registered. "
                "Each runner needs a unique name."
            )
        self._runners[runner.name] = runner

    def get(self, name: str) -> Runner:
        """Returns the runner with the given name.

        Args:
            name: The runner name to look up.

        Returns:
            The registered runner.

        Raises:
            ForePassError: If no runner has that name.
        """
        runner = self._runners.get(name)
        if runner is None:
            known = ", ".join(self.names()) or "none"
            raise ForePassError(
                f"No runner named '{name}'. The registered runners are: {known}."
            )
        return runner

    def names(self) -> list[str]:
        """Returns the registered runner names in sorted order."""
        return sorted(self._runners)
