# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: bb9f6dd6-ab0b-41be-9a39-0630ac88e993
# Created: 2026

# COMPONENT: ForePassHadolintRunner
# PURPOSE: Runs the pinned hadolint image on the target's Dockerfiles and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassHadolintConverter]]
# FLOW: code track -> HadolintRunner.run -> container -> converter -> SARIF
# SECURITY: Scans offline in a hardened container, over the target mounted read-only. A config
#           of ForePass's own replaces any .hadolint.yaml in the target, and keeps only the
#           settings of that file that add checks.

"""The hadolint runner for Dockerfiles.

hadolint checks Dockerfiles. ForePass runs it for row T19-01, a Dockerfile that
does not do what it reads as, such as a second CMD that replaces the first, and
for the Dockerfile rows of category 2, such as an install with no pinned
version. hadolint also runs ShellCheck on each RUN instruction.

ForePass runs the official image, pinned by digest. The runner finds each
Dockerfile in the scan scope by its name. It passes a config of its own, so
hadolint reads no `.hadolint.yaml` from the target. Per decision D36, that
config keeps the settings of the target's `.hadolint.yaml` at its root that add
checks: the trusted registries, the label schema, strict labels, and the rules
raised to an error. It drops the settings that can hide a finding, such as
`ignored`. In the two stricter inline modes, the option
`--disable-ignore-pragma` turns off each `# hadolint ignore=` comment.
"""

import os
from pathlib import Path

import yaml

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, exclusions, scan_inputs, tool_settings
from forepass.runners.code_security import hadolint_json
from forepass.runners.scan_scope import ScanScope

# Markers in a runtime's error output that mean the image was not found.
_IMAGE_MISSING_MARKERS = (
    "unable to find image",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "image not known",
)

# The names of a Dockerfile, per the language table in
# specs/research/02-languages.md. A Containerfile is the same format.
_BASE_NAMES = ("dockerfile", "containerfile")
_SUFFIX = ".dockerfile"

_CONFIG_FILE = "hadolint-config.yaml"
_EMPTY_CONFIG = "{}\n"


def dockerfiles(root: Path, scope: ScanScope) -> list[str]:
    """Finds the Dockerfiles in the scan scope.

    A Dockerfile is named `Dockerfile`, `Dockerfile.<name>`, `<name>.dockerfile`,
    `Containerfile`, or `Containerfile.<name>`, in any case.

    Args:
        root: The target root.
        scope: The scan scope, whose exclusions the walk honors.

    Returns:
        The relative paths of the Dockerfiles, sorted.
    """
    found: list[str] = []
    excluded_dirs = set(exclusions.DEFAULT_EXCLUDE_DIRS)
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in excluded_dirs and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            lowered = name.lower()
            named = lowered in _BASE_NAMES or lowered.startswith(tuple(f"{base}." for base in _BASE_NAMES))
            if not (named or lowered.endswith(_SUFFIX)):
                continue
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if scope.excludes(relative) or path.is_symlink() or not path.is_file():
                continue
            found.append(relative)
    return found


class HadolintRunner:
    """Runs hadolint on the target's Dockerfiles, from the pinned official image."""

    _TOOL_ID = "hadolint"
    _MOUNT_TARGET = "/scan"
    _INFO_URI = "https://github.com/hadolint/hadolint"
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
        """Runs hadolint on the target's Dockerfiles and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"hadolint is not pinned in tools.lock: {error}")

        target = context.target_path.resolve()
        files = dockerfiles(target, context.scope)
        if not files:
            return base.no_input(self._skipped("The target has no Dockerfile, so hadolint did not run."))

        config_text, note = _forepass_config(target)
        argv = self._build_argv(locked, context, files, config_text)
        try:
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
            if config_text != _EMPTY_CONFIG and (result.exit_code != 0 or not hadolint_json.is_json_list(result.stdout)):
                # hadolint rejects a whole config that it cannot read. Scan with no target settings.
                argv = self._build_argv(locked, context, files, _EMPTY_CONFIG)
                result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
                note = "hadolint could not read the settings of the target's config, so it ran without them."
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        # The option --no-fail makes a result exit zero, so any other exit is a failure.
        if result.exit_code != 0 or not hadolint_json.is_json_list(result.stdout):
            if _image_is_missing(result.stderr):
                return self._skipped(
                    f"The hadolint image is not present. Pull it with: docker pull {locked.source or locked.digest}"
                )
            detail = result.stderr.strip()[:200] or f"exit code {result.exit_code}"
            return self._failed(f"hadolint did not run: {detail}")

        category_map = categories.CategoryMap()
        findings = hadolint_json.to_findings(
            result.stdout,
            source_root=target,
            category_of=lambda rule_id: category_map.category_of(self._TOOL_ID, rule_id),
            note_categories=self._config.note_categories(),
        )
        message = f"hadolint checked {len(files)} Dockerfile(s) and reported {len(findings)} finding(s)."
        unparsed = hadolint_json.unparsed_paths(result.stdout)
        if unparsed:
            message += f" hadolint could not parse {len(unparsed)} Dockerfile(s), so it did not check them."
        if note:
            message += f" {note}"
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=unparsed)

    def _build_argv(
        self, locked: tool_lock.LockedTool, context: base.RunnerContext, files: list[str], config_text: str
    ) -> list[str]:
        """Builds the hardened, offline container command for the scan."""
        mount = container.Mount(source=context.target_path.resolve(), target=self._MOUNT_TARGET, read_only=True)
        inputs = scan_inputs.write(context.layout, _CONFIG_FILE, config_text)
        command = [
            "/bin/hadolint",
            "--no-fail",
            "--no-color",
            "--format",
            "json",
            "--config",
            scan_inputs.container_path(_CONFIG_FILE),
        ]
        if not base.honors_tool_comments(context):
            # A stricter inline mode reports the lines that a hadolint ignore comment hides.
            command.append("--disable-ignore-pragma")
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=[*command, *files],
            mounts=[mount, *base.scope_masks(context, self._MOUNT_TARGET), inputs],
            network=container.NETWORK_NONE,
            workdir=self._MOUNT_TARGET,
        )

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _forepass_config(target: Path) -> tuple[str, str]:
    """Returns the hadolint config that ForePass passes, and a note for the message.

    hadolint reads a `.hadolint.yaml` or `.hadolint.yml` from the folder it runs
    in, the target root. The config keeps only its settings that add checks.
    """
    source = next((target / name for name in tool_settings.HADOLINT_NAMES if (target / name).is_file()), None)
    if source is None:
        return _EMPTY_CONFIG, ""
    text = tool_settings.read_text(source)
    config, review = tool_settings.hadolint_config(text) if text is not None else ({}, None)
    if review is None or review.unreadable:
        return _EMPTY_CONFIG, f"ForePass could not read {source.name}, so none of its settings were used."
    if not config:
        return _EMPTY_CONFIG, ""
    used = ", ".join(review.kept)
    return yaml.safe_dump(config, sort_keys=True), f"ForePass used these settings of {source.name}: {used}."


def _image_is_missing(stderr: str) -> bool:
    """Returns whether the runtime error means the image was not found."""
    lowered = stderr.lower()
    return any(marker in lowered for marker in _IMAGE_MISSING_MARKERS)
