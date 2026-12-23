# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 442dd492-a652-4a96-a050-b5f1861802f2
# Created: 2026

# COMPONENT: ForePassComposeRunner
# PURPOSE: Validates the target's Docker Compose files with `docker compose config` and checks host port conflicts.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassComposeConverter]]
# FLOW: code track -> ComposeRunner.run -> project list -> container -> converter -> SARIF
# SECURITY: Runs offline in a hardened container, as a non-root user, with the target mounted read-only.
#           Compose needs no Docker daemon to read a file, so no socket is mounted.

"""The Docker Compose runner, for row T19-01.

`docker compose config` reads a Compose project the way `docker compose up`
does, and rejects what Compose would reject at start: a `depends_on` entry
that names no service, a misspelled key, a key given twice, a network that is
not declared, two services with one container name, or a value of the wrong
type. It warns about a variable with no value. ForePass runs it on each Compose
project of the target, with every profile on, and checks the resolved model
for two services that publish the same host port.

A project is what one `docker compose config` run reads:

- In a folder with a default file, such as `compose.yaml`, Compose's own
  discovery, which adds `compose.override.yaml` when it is there.
- Each other Compose file in that folder, such as `compose.prod.yaml`, with
  the default file before it, as `docker compose -f compose.yaml -f
  compose.prod.yaml` reads it.
- Each Compose file in a folder without a default file, alone.

`--no-env-resolution` keeps Compose from reading `env_file` entries, which
are often ignored by git and missing from a checkout. Compose still reads the
folder's `.env` file to fill in variables, as it does at start.
"""

import os
import re
from pathlib import Path

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions, scan_inputs
from forepass.runners.code_security import compose_report
from forepass.runners.scan_scope import ScanScope

_PROJECTS_INPUT = "compose-projects.txt"
_MOUNT_TARGET = "/scan"
_COMPOSE_NAME = re.compile(r"^(?:docker-)?compose(?:\.[A-Za-z0-9_.-]+)?\.ya?ml$", re.IGNORECASE)
_OVERRIDE_NAME = re.compile(r"^(?:docker-)?compose\.override\.ya?ml$")
# Compose's default files, in the order its discovery tries them.
_DEFAULT_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")

# The script that runs in the container. Each line of the project list holds
# a folder and the files to pass with -f, separated by tabs. Each event is one
# marked line, so the runner reads only those. The model is JSON, whose
# strings hold no raw line break, so removing the line breaks keeps it valid.
_SCRIPT = r"""
set -u
W=/tmp/forepass
mkdir -p "$W"
TAB=$(printf '\t')
i=0
while IFS= read -r line; do
  i=$((i + 1))
  saved=$IFS; IFS=$TAB; set -f; set -- $line; IFS=$saved; set +f
  folder=$1; shift
  n=$#
  for file in "$@"; do set -- "$@" -f "$file"; done
  shift "$n"
  (cd "/scan/$folder" && docker-compose "$@" --profile '*' config --format json --no-env-resolution) \
    </dev/null >"$W/out" 2>"$W/err"
  rc=$?
  while IFS= read -r err; do printf '@@stderr\t%s\t%s\n' "$i" "$err"; done <"$W/err"
  if [ "$rc" -eq 0 ]; then printf '@@json\t%s\t%s\n' "$i" "$(tr -d '\r\n' <"$W/out")"; fi
  printf '@@project\t%s\t%s\n' "$i" "$rc"
done <"$1"
exit 0
"""


def compose_files(root: Path, scope: ScanScope) -> list[str]:
    """Finds the Compose files in the scan scope, as sorted target-relative paths."""
    found: list[str] = []
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            path = Path(directory) / name
            relative = (relative_dir / name).as_posix()
            if _COMPOSE_NAME.match(name) and not scope.excludes(relative) and path.is_file() and not path.is_symlink():
                found.append(relative)
    return sorted(found)


def compose_projects(root: Path, scope: ScanScope) -> list[compose_report.Project]:
    """Finds the Compose files in the scan scope and groups them into projects."""
    by_folder: dict[str, list[str]] = {}
    for relative in compose_files(root, scope):
        folder, _, name = relative.rpartition("/")
        by_folder.setdefault(folder or ".", []).append(name)
    projects: list[compose_report.Project] = []
    for folder, names in sorted(by_folder.items()):
        if any(mark in folder or any(mark in name for name in names) for mark in ("\t", "\n", "\r")):
            continue
        default = next((name for name in _DEFAULT_NAMES if name in names), None)
        overrides = [name for name in names if _OVERRIDE_NAME.match(name)]
        others = [name for name in names if name != default and name not in overrides]
        if default is not None:
            projects.append(compose_report.Project(folder, (), _uris(folder, [*overrides, default])))
        for name in others:
            files = (default, name) if default is not None else (name,)
            projects.append(compose_report.Project(folder, files, _uris(folder, list(reversed(files)))))
    return projects


class ComposeRunner:
    """Validates the target's Compose files with the self-built Docker Compose image."""

    _TOOL_ID = "compose"
    _INFO_URI = "https://github.com/docker/compose"
    _TIMEOUT_SECONDS = 900.0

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
        """Runs `docker compose config` on each Compose project of the target and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"Docker Compose did not run: {error}")
        target = context.target_path.resolve()
        projects = compose_projects(target, context.scope)
        if not projects:
            return base.no_input(self._skipped("The target has no Docker Compose file, so Docker Compose did not run."))

        listing = "".join("\t".join([project.folder, *project.files]) + "\n" for project in projects)
        inputs = scan_inputs.write(context.layout, _PROJECTS_INPUT, listing)
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=["-c", _SCRIPT, "sh", scan_inputs.container_path(_PROJECTS_INPUT)],
            mounts=[container.Mount(source=target, target=_MOUNT_TARGET), inputs],
            network=container.NETWORK_NONE,
            env=dict(container.TMP_HOME_ENV),
            entrypoint="sh",
        )
        try:
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        results = compose_report.parse(result.stdout)
        if not results:
            if _image_is_missing(result.stderr):
                return self._skipped(
                    "The Docker Compose image is not built. Build it with: containers/compose/build.sh"
                )
            detail = result.stderr.strip()[-200:] or f"exit code {result.exit_code}"
            return self._failed(f"Docker Compose did not run: {detail}")

        # A service without a limit is a note, per D33 and D39, unless both settings ask for its level.
        required = self._config.compose_hardening() == "required" and "8" not in self._config.note_categories()
        findings = compose_report.to_findings(
            projects, results, source_root=target, limits_level="warning" if required else "note"
        )
        rejected = sum(1 for item in results.values() if item.exit_code not in (None, 0))
        files = len({uri for project in projects for uri in project.sources})
        message = (
            f"Docker Compose checked {len(projects)} project(s) in {files} file(s) and reported"
            f" {len(findings)} finding(s)."
        )
        if rejected:
            message += (
                f" Compose rejected {rejected} project(s). It stops at the first error of a project,"
                " so fix it and run again to see the next one."
            )
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _uris(folder: str, names: list[str]) -> tuple[str, ...]:
    """Returns target-relative paths of files in a folder."""
    return tuple(name if folder == "." else f"{folder}/{name}" for name in names)


def _image_is_missing(stderr: str) -> bool:
    """Returns whether the runtime error means the image was not found."""
    lowered = stderr.lower()
    return any(marker in lowered for marker in ("no such image", "unable to find image", "image not known"))
