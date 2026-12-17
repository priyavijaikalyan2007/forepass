# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 24e5549c-4ab7-4afa-be3f-4fab622d7003
# Created: 2026

# COMPONENT: ForePassActionlintRunner
# PURPOSE: Runs the self-built actionlint image on the target's GitHub Actions workflows and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassActionlintConverter]] [[ForePassShellCheckRunner]]
# FLOW: code track -> ActionlintRunner.run -> config filter -> container -> converter -> SARIF
# SECURITY: Scans offline in a hardened container, over the target mounted read-only. The ignore
#           patterns of a target's actionlint config never apply.

"""The actionlint runner for GitHub Actions workflows.

actionlint checks the workflow files in `.github/workflows`. ForePass runs it
for row T19-01, the logic defects of a workflow, such as an `if:` that is
always true, a job that needs a job that does not exist, or an expression whose
type is wrong. It also runs ShellCheck on each shell `run:` step and pyflakes
on each Python `run:` step.

A target can keep an actionlint config, `.github/actionlint.yaml`. It holds two
facts about the target, the labels of its self-hosted runners and its
configuration variables, and it can hold ignore patterns. The runner keeps the
two facts and drops the ignore patterns, per decision D35. It reads the config
with PyYAML inside the image, so ForePass needs no YAML library, and it passes
the facts to actionlint as a config file of its own.

A ShellCheck directive inside a `run:` step works as in a shell script. In
the two stricter inline modes, the runner mounts a copy of each such workflow
with each `disable=` removed over the original.
"""

import json
import os
import shutil
from collections import defaultdict
from pathlib import Path

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, exclusions, scan_inputs
from forepass.runners.code_security import actionlint_json
from forepass.runners.code_security.shellcheck import strip_disables
from forepass.runners.scan_scope import ScanScope

# Markers in a runtime's error output that mean the image was not built or found.
_IMAGE_MISSING_MARKERS = (
    "unable to find image",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "image not known",
)

_WORKFLOW_SUFFIXES = (".yml", ".yaml")
_CONFIG_NAMES = ("actionlint.yaml", "actionlint.yml")

# The actionlint exit codes: 0 when it found nothing, 1 when it found something.
# 2 means bad options, and 3 a fatal error.
_SUCCESS_EXITS = frozenset({0, 1})

# Reads a target's actionlint config and prints only its two facts, as JSON. It
# runs inside the image, which holds PyYAML. A config that does not parse gives
# no facts, and the runner says so.
_FILTER_SCRIPT = """
import json, sys, yaml
try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
except Exception as error:
    print(json.dumps({"error": type(error).__name__}))
    sys.exit(0)
config = {}
if isinstance(data, dict):
    runner = data.get("self-hosted-runner")
    if isinstance(runner, dict) and isinstance(runner.get("labels"), list):
        config["self-hosted-runner"] = {"labels": [str(label) for label in runner["labels"]]}
    if isinstance(data.get("config-variables"), list):
        config["config-variables"] = [str(name) for name in data["config-variables"]]
print(json.dumps({"config": config, "ignores": isinstance(data, dict) and bool(data.get("paths"))}))
"""


def workflow_files(root: Path, scope: ScanScope) -> dict[str, list[str]]:
    """Finds the workflow files in the scan scope, grouped by their project folder.

    Args:
        root: The target root.
        scope: The scan scope, whose exclusions the walk honors.

    Returns:
        A map from each project folder, relative to the target, to the workflow
        files in its `.github/workflows`, relative to that folder. The target
        root is the folder "".
    """
    found: dict[str, list[str]] = defaultdict(list)
    excluded_dirs = set(exclusions.DEFAULT_EXCLUDE_DIRS)
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in excluded_dirs and not scope.excludes((relative_dir / name).as_posix())
        )
        if relative_dir.name != "workflows" or relative_dir.parent.name != ".github":
            continue
        project = relative_dir.parent.parent.as_posix()
        project = "" if project == "." else project
        for name in sorted(files):
            path = Path(directory) / name
            relative = (relative_dir / name).as_posix()
            if not name.lower().endswith(_WORKFLOW_SUFFIXES) or scope.excludes(relative):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            found[project].append(f".github/workflows/{name}")
    return dict(found)


class ActionlintRunner:
    """Runs actionlint on the target's GitHub Actions workflows, from a self-built image."""

    _TOOL_ID = "actionlint"
    _MOUNT_TARGET = "/scan"
    _CONFIG_MOUNT = "/forepass-config.yaml"
    _INFO_URI = "https://github.com/rhysd/actionlint"
    _BUILD_HINT = "Build it with containers/actionlint/build.sh."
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
        """Runs actionlint on each project's workflows and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"actionlint is not pinned in tools.lock: {error}")

        target = context.target_path.resolve()
        projects = workflow_files(target, context.scope)
        if not projects:
            return self._skipped("The target has no GitHub Actions workflow, so actionlint did not run.")

        scratch = context.layout.ensure_inside(context.layout.run_dir / "scratch" / self._TOOL_ID)
        try:
            return self._scan_projects(locked, context, target, projects, scratch)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))
        finally:
            # A stripped copy holds target source, so a leftover is both clutter and a leak.
            shutil.rmtree(scratch, ignore_errors=True)
            _remove_if_empty(scratch.parent)

    def _scan_projects(
        self,
        locked: tool_lock.LockedTool,
        context: base.RunnerContext,
        target: Path,
        projects: dict[str, list[str]],
        scratch: Path,
    ) -> base.RunnerResult:
        """Runs actionlint once for each project folder and joins the findings."""
        image = locked.source or locked.digest
        category_map = categories.CategoryMap()
        findings: list[sarif.Finding] = []
        notes: list[str] = []
        for index, (project, files) in enumerate(sorted(projects.items())):
            config_text, note = self._config_facts(image, target, project)
            if note:
                notes.append(note)
            filename = f"actionlint-config-{index}.json"
            inputs = scan_inputs.write(context.layout, filename, config_text)
            overlays = self._overlays(context, target, project, files, scratch / str(index))
            argv = self._build_argv(
                image, context, project, files, [inputs, *overlays], scan_inputs.container_path(filename)
            )
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
            if result.exit_code not in _SUCCESS_EXITS or not actionlint_json.is_json_list(result.stdout):
                if _image_is_missing(result.stderr):
                    return self._skipped(f"The actionlint image is not built. {self._BUILD_HINT}")
                detail = result.stderr.strip()[:200] or f"exit code {result.exit_code}"
                return self._failed(f"actionlint did not run: {detail}")
            findings += actionlint_json.to_findings(
                result.stdout,
                project=project,
                source_root=target,
                category_of=lambda rule_id: category_map.category_of(self._TOOL_ID, rule_id),
                note_categories=self._config.note_categories(),
            )
        count = sum(len(files) for files in projects.values())
        message = f"actionlint checked {count} workflow(s) and reported {len(findings)} finding(s)."
        message = " ".join([message, *notes])
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)

    def _config_facts(self, image: str, target: Path, project: str) -> tuple[str, str]:
        """Returns the config that ForePass passes to actionlint, and a note for the message.

        The config keeps only the runner labels and the configuration variables
        of the target's own config. With no target config, it is empty.
        """
        github = target / project / ".github"
        source = next((github / name for name in _CONFIG_NAMES if (github / name).is_file()), None)
        if source is None or source.is_symlink():
            return "{}", ""
        mount = container.Mount(source=source, target=self._CONFIG_MOUNT, read_only=True)
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=image,
            command=["-c", _FILTER_SCRIPT, self._CONFIG_MOUNT],
            mounts=[mount],
            network=container.NETWORK_NONE,
            entrypoint="python3",
        )
        result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        relative = source.relative_to(target).as_posix()
        try:
            parsed = json.loads(result.stdout.strip())
        except json.JSONDecodeError:
            parsed = {"error": "no output"}
        if not isinstance(parsed, dict) or "config" not in parsed:
            return "{}", f"ForePass could not read {relative}, so its runner labels and variables were not used."
        note = f"ForePass used the runner labels and variables of {relative}."
        if parsed.get("ignores"):
            note += " Its ignore patterns hide no finding."
        return json.dumps(parsed["config"]), note

    def _overlays(
        self, context: base.RunnerContext, target: Path, project: str, files: list[str], scratch: Path
    ) -> list[container.Mount]:
        """Returns a mount of a stripped copy over each workflow with a ShellCheck disable=, in a strict mode."""
        if base.honors_tool_comments(context):
            return []
        mounts: list[container.Mount] = []
        for relative in files:
            origin = target / project / relative
            try:
                text = origin.read_text(encoding="utf-8", errors="surrogateescape")
                if "disable=" not in text:
                    continue
                copy = scratch / relative
                copy.parent.mkdir(parents=True, exist_ok=True)
                copy.write_text(strip_disables(text), encoding="utf-8", errors="surrogateescape")
            except OSError:
                # actionlint reads the original, so the directive applies. The
                # suppression comment finder still reports it.
                continue
            mounts.append(container.Mount(source=copy, target=self._project_path(project, relative)))
        return mounts

    def _build_argv(
        self,
        image: str,
        context: base.RunnerContext,
        project: str,
        files: list[str],
        extra_mounts: list[container.Mount],
        config_path: str,
    ) -> list[str]:
        """Builds the hardened, offline container command for one project.

        The extra mounts are the ForePass config and, in a strict mode, the
        stripped copies. They come after the target, so each one lies over it.
        """
        mount = container.Mount(source=context.target_path.resolve(), target=self._MOUNT_TARGET, read_only=True)
        command = ["-no-color", "-format", "{{json .}}", "-config-file", config_path, *files]
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=image,
            command=command,
            mounts=[mount, *base.scope_masks(context, self._MOUNT_TARGET), *extra_mounts],
            network=container.NETWORK_NONE,
            workdir=self._project_path(project, ""),
        )

    def _project_path(self, project: str, relative: str) -> str:
        """Returns the in-container path of a file in a project folder."""
        parts = [self._MOUNT_TARGET, project, relative]
        return "/".join(part for part in parts if part)

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _remove_if_empty(directory: Path) -> None:
    """Removes a folder when it is empty, so the run history holds no empty scratch."""
    try:
        directory.rmdir()
    except OSError:
        pass


def _image_is_missing(stderr: str) -> bool:
    """Returns whether the runtime error means the image was not built or found."""
    lowered = stderr.lower()
    return any(marker in lowered for marker in _IMAGE_MISSING_MARKERS)
