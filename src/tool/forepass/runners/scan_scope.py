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

A run leaves out three kinds of path beyond the default exclusions:

- The prefixes in the setting `exclude_paths`, relative to the target root.
- The paths that match a pattern of a `.forepassignore` file, or of the
  setting `exclude_patterns`. The patterns take the syntax of `.gitignore`.
- The files that the target's `.gitignore` files exclude, unless the setting
  `scan_ignored_files` is true, per decision D34.

A `.forepassignore` file is the target's statement to ForePass, not a tool's
ignore file, so ForePass applies it, and the reports name each file and count
the paths it leaves out. Unlike `.gitignore`, it applies to tracked files too.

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

import os
import posixpath
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from forepass.core import container, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import exclusions

# The pinned image that carries git. It is already a pinned code-track tool.
GIT_TOOL_ID = "gitleaks"

# The name of the ForePass ignore file, in any folder of the target.
FOREPASS_IGNORE_FILE = ".forepassignore"

# The states of the ignored-file check, as the reports name them.
IGNORED_SKIPPED = "skipped"
IGNORED_SCANNED = "scanned"
IGNORED_UNKNOWN = "unknown"

_MOUNT_TARGET = "/scan"

# The environment of git in the container. HOME is the container's own /tmp
# tmpfs, not a folder on the host.
_GIT_ENV = dict(container.TMP_HOME_ENV)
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

# The marker between the matched paths and the scannable files in the output
# of the pattern script. No path holds a colon and a space this way.
_ALL_MARKER = ":: forepass: all files"

# Lists the tracked and untracked paths that the ForePass patterns match,
# NUL-separated. The patterns come from each .forepassignore file and from the
# "--exclude=" arguments that follow the script. git reads no .gitignore file
# for the match, so the list holds only what the ForePass patterns name. In a
# repository, git lists each matched tracked file, so the script then lists
# every file the scan can see, after a marker, and ForePass folds a folder
# whose files all match into one path. The first argument is "standard" when
# the run skips the files that git ignores. Outside a repository, an empty git
# folder in /tmp lists the files, and git folds each matched folder itself.
_PATTERN_SCRIPT = (
    "set -ef; "
    'G="git -c safe.directory=* -c core.fsmonitor=false"; '
    f"E=--exclude-per-directory={FOREPASS_IGNORE_FILE}; "
    'S="$1"; shift; '
    "if [ -e /scan/.git ] && $G -C /scan rev-parse --is-inside-work-tree >/dev/null 2>&1; then "
    '$G -C /scan ls-files -z --cached --others --ignored --directory "$E" "$@"; '
    f"printf '%s\\0' '{_ALL_MARKER}'; "
    'if [ "$S" = standard ]; then exec $G -C /scan ls-files -z --cached --others --exclude-standard; fi; '
    "exec $G -C /scan ls-files -z --cached --others; "
    "fi; "
    "$G init -q --bare /tmp/forepass-empty; "
    "exec $G --git-dir=/tmp/forepass-empty --work-tree=/scan "
    'ls-files -z --others --ignored --directory "$E" "$@"'
)

# The most .forepassignore files that one run reads.
_MAX_IGNORE_FILES = 1000


@dataclass(frozen=True)
class ScanScope:
    """The paths that a run leaves out, relative to the target root.

    Attributes:
        exclude_paths: The prefixes from the setting `exclude_paths`.
        ignored_paths: The files and folders that git ignores in the target.
        ignored_state: Whether the run skipped the ignored files, scanned them
            by the setting, or could not tell which files are ignored.
        message: A short explanation of the ignored-file check for the reports.
        exclude_patterns: The patterns of the setting `exclude_patterns`.
        ignore_files: The `.forepassignore` files of the target, relative to its root.
        pattern_paths: The files and folders that those patterns match.
        pattern_message: A short explanation of the pattern check for the reports.
        slice_paths: The folders and files of a slice, or none for the whole target. Each other path is out of
            the scope, except a folder that holds part of the slice (#469).
    """

    exclude_paths: tuple[str, ...] = ()
    ignored_paths: tuple[str, ...] = ()
    ignored_state: str = IGNORED_SCANNED
    message: str = ""
    exclude_patterns: tuple[str, ...] = ()
    ignore_files: tuple[str, ...] = ()
    pattern_paths: tuple[str, ...] = ()
    pattern_message: str = ""
    slice_paths: tuple[str, ...] = ()

    def excludes(self, uri: str) -> bool:
        """Returns whether a target-relative path is out of the scope."""
        return any(_under(uri, prefix) for prefix in self._all_prefixes()) or self.outside_slice(uri)

    def outside_slice(self, uri: str) -> bool:
        """Returns whether a path is out of the slice. A folder that holds part of the slice is not."""
        if not self.slice_paths:
            return False
        path = uri.strip("/")
        if not path or path == ".":
            return False
        return not any(_under(path, item) or _under(item, path) for item in self.slice_paths)

    def hides_setting(self, uri: str) -> bool:
        """Returns whether a tool's settings file is out of the scope.

        A settings file in a folder that holds part of the slice stays in, such as a root `pyproject.toml` for a
        slice of `services/api`. A tool reads it for the files of the slice, as in a run of the whole target.
        """
        if any(_under(uri, prefix) for prefix in self._all_prefixes()):
            return True
        if not self.outside_slice(uri):
            return False
        parent = uri.strip("/").rsplit("/", 1)[0] if "/" in uri.strip("/") else ""
        return bool(parent) and self.outside_slice(parent)

    def without_slice(self) -> "ScanScope":
        """Returns the scope of the whole target, with the same exclusions, for a step that needs it all."""
        return replace(self, slice_paths=())

    def has_exclusions(self) -> bool:
        """Returns whether the scope leaves out any path beyond the default exclusions."""
        return bool(self.exclude_paths or self.ignored_paths or self.pattern_paths or self.slice_paths)

    def excluded_prefixes(self) -> tuple[str, ...]:
        """Returns each path prefix out of the scope, from each source, as a run records it."""
        return self._all_prefixes()

    def _all_prefixes(self) -> tuple[str, ...]:
        """Returns every excluded path prefix, from each source."""
        return (*self.exclude_paths, *self.ignored_paths, *self.pattern_paths)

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
        for prefix in sorted(set(self._all_prefixes()) | set(self._outside_slice_prefixes(root))):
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

    def unmasked(self, target_root: Path) -> int:
        """Returns how many paths out of the scope a container cannot hide, past the cap of masks.

        A tool in a container reads those paths. The finding filter still drops what it reports there.
        """
        root = target_root.resolve()
        prefixes = sorted(set(self._all_prefixes()) | set(self._outside_slice_prefixes(root)))
        outermost: list[str] = []
        for prefix in prefixes:
            if not any(_under(prefix, outer) for outer in outermost):
                outermost.append(prefix)
        return max(0, len(outermost) - _MAX_MASKS)

    def _outside_slice_prefixes(self, root: Path) -> list[str]:
        """Returns each folder and file beside a step of a slice path, which the slice leaves out."""
        found: list[str] = []
        steps = {""}
        for item in self.slice_paths:
            parts = item.split("/")
            steps.update("/".join(parts[:index]) for index in range(1, len(parts)))
        for step in sorted(steps):
            folder = root / step if step else root
            if folder.is_symlink() or not folder.is_dir():
                continue
            try:
                names = sorted(entry.name for entry in folder.iterdir())
            except OSError:
                continue
            for name in names:
                relative = f"{step}/{name}" if step else name
                if self.outside_slice(relative):
                    found.append(relative)
        return found

    def filter_sarif(self, log: dict | None) -> tuple[dict | None, int]:
        """Returns the SARIF log without the results out of the scope, and how many it dropped."""
        if not isinstance(log, dict) or not self.has_exclusions():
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


def scoped_files(root: Path, scope: ScanScope) -> list[str]:
    """Returns each regular file in the scan scope, as a sorted target-relative path.

    The walk skips the default excluded folders and each path that the scope excludes. It follows no link, and it
    returns no link.
    """
    found: list[str] = []
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if not scope.excludes(relative) and path.is_file() and not path.is_symlink():
                found.append(relative)
    return sorted(found)


def resolve(
    target: Path,
    *,
    config: Configuration,
    lock: tool_lock.ToolLock,
    command_runner: process.CommandRunner,
) -> ScanScope:
    """Builds the scan scope of a run from the configuration and the target.

    Raises:
        ForePassError: If a configured exclusion is not a path in the target,
            or a configured pattern is not one line.
    """
    scope = _ignored_scope(target, config=config, lock=lock, command_runner=command_runner)
    return _with_patterns(scope, target, config=config, lock=lock, command_runner=command_runner)


def _ignored_scope(
    target: Path,
    *,
    config: Configuration,
    lock: tool_lock.ToolLock,
    command_runner: process.CommandRunner,
) -> ScanScope:
    """Builds the scope of the configured prefixes and of the files that git ignores."""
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
        env=_GIT_ENV,
        entrypoint="sh",
    )
    try:
        result = command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
    except (process.CommandNotFoundError, process.CommandTimeoutError, container.ImageMissingError) as error:
        return _unknown(exclude_paths, f"git could not run: {error}")
    if result.exit_code != 0:
        detail = f"it exited with status {result.exit_code}"
        return _unknown(exclude_paths, f"git could not list the ignored files: {detail}")
    ignored = tuple(sorted(set(_relative_paths(result.stdout.split("\0")))))
    source = "the .gitignore files mark" if _NO_INDEX_MARKER in result.stderr else "git marks"
    return ScanScope(
        exclude_paths=exclude_paths,
        ignored_paths=ignored,
        ignored_state=IGNORED_SKIPPED,
        message=f"The run skipped {len(ignored)} path(s) that {source} as ignored.",
    )


def _with_patterns(
    scope: ScanScope,
    target: Path,
    *,
    config: Configuration,
    lock: tool_lock.ToolLock,
    command_runner: process.CommandRunner,
) -> ScanScope:
    """Adds the paths that the ForePass patterns match to a scope.

    The patterns come from each `.forepassignore` file and from the setting
    `exclude_patterns`. git matches them, so the syntax is exactly that of
    `.gitignore`. The setting `scan_ignored_files` does not turn them off.
    """
    patterns = config.exclude_patterns()
    ignore_files = find_ignore_files(target)
    if not patterns and not ignore_files:
        return scope
    scope = replace(scope, exclude_patterns=patterns, ignore_files=ignore_files)
    try:
        locked = lock.get(GIT_TOOL_ID)
    except ForePassError:
        reason = "gitleaks is not pinned in tools.lock, and its image carries git."
        return replace(scope, pattern_message=_unapplied(reason))
    argv = container.build_run_command(
        runtime=config.container_runtime(),
        image=locked.source or locked.digest,
        command=[
            "-c",
            _PATTERN_SCRIPT,
            "sh",
            "all" if config.scan_ignored_files() else "standard",
            *(f"--exclude={pattern}" for pattern in patterns),
        ],
        mounts=[container.Mount(source=target.resolve(), target=_MOUNT_TARGET), *_linked_git_mounts(target)],
        network=container.NETWORK_NONE,
        env=_GIT_ENV,
        entrypoint="sh",
    )
    try:
        result = command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
    except (process.CommandNotFoundError, process.CommandTimeoutError, container.ImageMissingError) as error:
        return replace(scope, pattern_message=_unapplied(f"git could not run: {error}"))
    if result.exit_code != 0:
        detail = f"it exited with status {result.exit_code}"
        return replace(scope, pattern_message=_unapplied(f"git could not match the patterns: {detail}"))
    entries = result.stdout.split("\0")
    if _ALL_MARKER in entries:
        split = entries.index(_ALL_MARKER)
        matched = fold_folders(set(_relative_paths(entries[:split])), set(_relative_paths(entries[split + 1:])))
    else:
        matched = tuple(sorted(set(_relative_paths(entries))))
    return replace(scope, pattern_paths=matched, pattern_message=f"The patterns left out {len(matched)} path(s).")


def fold_folders(matched: set[str], files: set[str]) -> tuple[str, ...]:
    """Replaces the matched files of each folder whose scannable files all match with the folder.

    Args:
        matched: The matched paths. A folder ends a path only when git folded it.
        files: Every file that the scan can see, relative to the target root.

    Returns:
        The outermost folders whose files all match, and each other matched
        path, sorted. A folder with no scannable file is never folded in.
    """
    def is_matched(path: str) -> bool:
        parts = path.split("/")
        return any("/".join(parts[:end]) in matched for end in range(1, len(parts) + 1))

    totals: dict[str, int] = {}
    hits: dict[str, int] = {}
    for path in files:
        hit = is_matched(path)
        parts = path.split("/")
        for end in range(1, len(parts)):
            folder = "/".join(parts[:end])
            totals[folder] = totals.get(folder, 0) + 1
            hits[folder] = hits.get(folder, 0) + hit
    full = sorted(folder for folder, total in totals.items() if hits[folder] == total)
    outer: list[str] = []
    for folder in full:
        if not any(_under(folder, kept) for kept in outer):
            outer.append(folder)
    rest = (path for path in matched if not any(_under(path, folder) for folder in outer))
    return tuple(sorted({*outer, *rest}))


def find_ignore_files(target: Path) -> tuple[str, ...]:
    """Returns each `.forepassignore` file in the target, relative to its root.

    The search skips the default exclusions and does not follow a link, the
    same as git, which reads no ignore file through a link.
    """
    root = target.resolve()
    found: list[str] = []
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(
            name
            for name in dirs
            if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not (Path(current) / name).is_symlink()
        )
        path = Path(current) / FOREPASS_IGNORE_FILE
        if FOREPASS_IGNORE_FILE in files and path.is_file() and not path.is_symlink():
            found.append(path.relative_to(root).as_posix())
            if len(found) >= _MAX_IGNORE_FILES:
                break
    return tuple(found)


def _unapplied(reason: str) -> str:
    """Returns the report message for ForePass patterns that the run could not apply."""
    return f"The run scanned the paths that the ForePass patterns name, because {reason[0].lower()}{reason[1:]}"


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
