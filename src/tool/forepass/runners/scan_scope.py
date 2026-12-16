# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 40b0a389-6868-4b60-93e5-f1a0d71408fa
# Created: 2026

# COMPONENT: ForePassScanScope
# PURPOSE: Holds the paths a run leaves out: the configured exclusions and the files that git ignores.
# RELATES: [[ForePassRunner]] [[ForePassCodeTrack]] [[ForePassContainer]] [[ForePassConfiguration]]
# FLOW: code track -> scan_scope.resolve -> ScanScope -> runner masks and the finding filter
# SECURITY: git runs in a hardened, offline container on a read-only mount, so target git config cannot run on the host.

"""The scan scope of a run.

A run leaves out two kinds of path beyond the default exclusions:

- The prefixes in the setting `exclude_paths`, relative to the target root.
- The files that the target's `.gitignore` files exclude, unless the setting
  `scan_ignored_files` is true, per decision D34.

ForePass applies the scope twice. Each container runner mounts an empty folder
over each excluded folder, and an empty file over each excluded file, so the
tool never reads it. Then the code track drops each finding whose path is in
the scope, whatever the tool did, so the scope holds for every runner.

git decides which files are ignored, because git's rules are subtle: a tracked
file is never ignored, and a later pattern can re-include a file. git reads the
target's own git config, which can name a command, so ForePass runs git in the
pinned gitleaks image, offline, with the target mounted read-only. A target
that is not a git repository has its `.gitignore` files read through an empty
git folder in the container's scratch space. A linked worktree keeps its git
folder outside the target, so ForePass mounts that folder read-only at the
path that the worktree's `.git` file names.
"""

import posixpath
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from forepass.core import container, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError

# The pinned image that carries git. It is already a pinned code-track tool.
GIT_TOOL_ID = "gitleaks"

# The states of the ignored-file check, as the reports name them.
IGNORED_SKIPPED = "skipped"
IGNORED_SCANNED = "scanned"
IGNORED_UNKNOWN = "unknown"

_MOUNT_TARGET = "/scan"
_TIMEOUT_SECONDS = 600.0

# A path that holds one of these characters cannot be a container volume
# destination, so it is not masked. The finding filter still leaves it out.
_UNMOUNTABLE = (":", ",")

# The most folders one container masks. The finding filter covers the rest.
_MAX_MASKS = 256

# A worktree's git folder is never mounted over one of these container paths.
_SYSTEM_PATHS = ("/bin", "/dev", "/etc", "/lib", "/proc", "/sbin", "/scan", "/sys", "/usr")

# The marker the script writes when the target has no usable git index.
_NO_INDEX_MARKER = "forepass: no git index"

# Lists the ignored paths, NUL-separated. In a repository, git uses its index,
# so a tracked file is never listed. Elsewhere, an empty git folder in /tmp
# reads the .gitignore files alone. No value from the target reaches the script.
_IGNORED_SCRIPT = (
    # -f turns off globbing, so the * of safe.directory stays literal.
    "set -ef; "
    'G="git -c safe.directory=* -c core.fsmonitor=false"; '
    "if [ -e /scan/.git ] && $G -C /scan rev-parse --is-inside-work-tree >/dev/null 2>&1; then "
    "exec $G -C /scan ls-files -z --others --ignored --exclude-standard --directory; "
    "fi; "
    f"echo '{_NO_INDEX_MARKER}' >&2; "
    "$G init -q --bare /tmp/forepass-empty; "
    "exec $G --git-dir=/tmp/forepass-empty --work-tree=/scan "
    "ls-files -z --others --ignored --exclude-standard --directory"
)


@dataclass(frozen=True)
class ScanScope:
    """The paths that a run leaves out, relative to the target root.

    Attributes:
        exclude_paths: The prefixes from the setting `exclude_paths`.
        ignored_paths: The files and folders that git ignores in the target.
        ignored_state: Whether the run skipped the ignored files, scanned them
            by the setting, or could not tell which files are ignored.
        message: A short explanation of the ignored-file check for the reports.
    """

    exclude_paths: tuple[str, ...] = ()
    ignored_paths: tuple[str, ...] = ()
    ignored_state: str = IGNORED_SCANNED
    message: str = ""

    def excludes(self, uri: str) -> bool:
        """Returns whether a target-relative path is out of the scope."""
        return any(_under(uri, prefix) for prefix in (*self.exclude_paths, *self.ignored_paths))

    def mask_mounts(
        self, target_root: Path, mount_target: str, empty_dir: Path, empty_file: Path
    ) -> list[container.Mount]:
        """Returns the read-only mounts that hide each excluded folder and file from a tool.

        Args:
            target_root: The target folder on the host.
            mount_target: The path at which the runner mounts the target.
            empty_dir: An empty host folder inside the output folder.
            empty_file: An empty host file inside the output folder.

        Returns:
            One mount of the empty folder over each excluded folder, and of the
            empty file over each excluded file, outermost first. A link or a
            path that leaves the root is not masked.
        """
        root = target_root.resolve()
        masked: list[tuple[str, Path]] = []
        for prefix in sorted({*self.exclude_paths, *self.ignored_paths}):
            if len(masked) >= _MAX_MASKS:
                break
            if any(_under(prefix, outer) for outer, _ in masked) or any(mark in prefix for mark in _UNMOUNTABLE):
                continue
            path = root / prefix
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                continue
            if path.is_dir():
                masked.append((prefix, empty_dir))
            elif path.is_file():
                masked.append((prefix, empty_file))
        return [container.Mount(source=source, target=f"{mount_target}/{prefix}") for prefix, source in masked]

    def filter_sarif(self, log: dict | None) -> tuple[dict | None, int]:
        """Returns the SARIF log without the results out of the scope, and how many it dropped."""
        if not isinstance(log, dict) or not (self.exclude_paths or self.ignored_paths):
            return log, 0
        dropped = 0
        runs = []
        for run in log.get("runs", []):
            if not isinstance(run, dict):
                runs.append(run)
                continue
            results = run.get("results", [])
            kept = [result for result in results if not (isinstance(result, dict) and self.excludes(uri_of(result)))]
            dropped += len(results) - len(kept)
            runs.append({**run, "results": kept})
        return {**log, "runs": runs}, dropped


def resolve(
    target: Path,
    *,
    config: Configuration,
    lock: tool_lock.ToolLock,
    command_runner: process.CommandRunner,
) -> ScanScope:
    """Builds the scan scope of a run from the configuration and the target.

    Raises:
        ForePassError: If a configured exclusion is not a path in the target.
    """
    exclude_paths = config.exclude_paths()
    if config.scan_ignored_files():
        return ScanScope(
            exclude_paths=exclude_paths,
            ignored_state=IGNORED_SCANNED,
            message="The setting scan_ignored_files is true, so the run scanned the files that git ignores.",
        )
    try:
        locked = lock.get(GIT_TOOL_ID)
    except ForePassError:
        return _unknown(exclude_paths, "gitleaks is not pinned in tools.lock, and its image carries git.")
    argv = container.build_run_command(
        runtime=config.container_runtime(),
        image=locked.source or locked.digest,
        command=["-c", _IGNORED_SCRIPT],
        mounts=[container.Mount(source=target.resolve(), target=_MOUNT_TARGET), *_linked_git_mounts(target)],
        network=container.NETWORK_NONE,
        env={"HOME": "/tmp"},
        entrypoint="sh",
    )
    try:
        result = command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
    except (process.CommandNotFoundError, process.CommandTimeoutError) as error:
        return _unknown(exclude_paths, f"git could not run: {error}")
    if result.exit_code != 0:
        detail = result.stderr.strip()[:200] or f"exit code {result.exit_code}"
        return _unknown(exclude_paths, f"git could not list the ignored files: {detail}")
    ignored = tuple(sorted(set(_relative_paths(result.stdout.split("\0")))))
    source = "the .gitignore files mark" if _NO_INDEX_MARKER in result.stderr else "git marks"
    return ScanScope(
        exclude_paths=exclude_paths,
        ignored_paths=ignored,
        ignored_state=IGNORED_SKIPPED,
        message=f"The run skipped {len(ignored)} path(s) that {source} as ignored.",
    )


def uri_of(result: dict) -> str:
    """Returns the file path of a SARIF result, or an empty string."""
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations or not isinstance(locations[0], dict):
        return ""
    artifact = locations[0].get("physicalLocation", {}).get("artifactLocation", {})
    uri = artifact.get("uri", "") if isinstance(artifact, dict) else ""
    return uri if isinstance(uri, str) else ""


def _linked_git_mounts(target: Path) -> list[container.Mount]:
    """Returns the read-only mounts of a linked worktree's git folders, or none.

    A linked worktree, or a submodule, has a `.git` file that names its git
    folder. That folder, and the common folder it points to, sit outside the
    target, so git in the container cannot read the index without them. Each
    is mounted at the container path that the `.git` file implies.
    """
    dot_git = target / ".git"
    if dot_git.is_symlink() or not dot_git.is_file():
        return []
    try:
        first_line = dot_git.read_text(encoding="utf-8", errors="replace")[:4096].splitlines()[0]
    except (OSError, IndexError):
        return []
    if not first_line.startswith("gitdir:"):
        return []
    named = first_line[len("gitdir:"):].strip()
    container_git = posixpath.normpath(named if named.startswith("/") else f"{_MOUNT_TARGET}/{named}")
    host_git = (target / named).resolve()
    if not (host_git / "HEAD").is_file():
        return []
    pairs = [(host_git, container_git)]
    commondir = host_git / "commondir"
    if commondir.is_file():
        try:
            common = commondir.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return []
        container_common = posixpath.normpath(posixpath.join(container_git, common))
        host_common = (host_git / common).resolve()
        if host_git.is_relative_to(host_common):
            pairs = [(host_common, container_common)]
        else:
            pairs.append((host_common, container_common))
    if any(not _mountable(path) for _, path in pairs):
        return []
    return [container.Mount(source=host, target=path) for host, path in pairs]


def _mountable(container_path: str) -> bool:
    """Returns whether a worktree's git folder may be mounted at a container path."""
    if not container_path.startswith("/") or container_path == "/":
        return False
    if any(mark in container_path for mark in _UNMOUNTABLE):
        return False
    return not any(_under(container_path, system) for system in _SYSTEM_PATHS)


def _unknown(exclude_paths: tuple[str, ...], reason: str) -> ScanScope:
    """Returns a scope that scans the ignored files, because git could not tell which they are."""
    return ScanScope(
        exclude_paths=exclude_paths,
        ignored_state=IGNORED_UNKNOWN,
        message=f"The run scanned the files that git ignores, because {reason[0].lower()}{reason[1:]}",
    )


def _relative_paths(entries: Iterable[str]) -> Iterable[str]:
    """Yields each listed path without its trailing slash, skipping any that is not target-relative."""
    for entry in entries:
        path = entry.rstrip("/")
        if not path or path.startswith("/") or ".." in path.split("/"):
            continue
        yield path


def _under(path: str, prefix: str) -> bool:
    """Returns whether a path is the prefix or lies under it."""
    return path == prefix or path.startswith(prefix + "/")
