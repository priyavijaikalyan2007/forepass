# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 531d3801-64f6-4aba-9ffb-1d177940797c
# Created: 2026

# COMPONENT: ForePassShellCheckRunner
# PURPOSE: Runs the self-built ShellCheck image on the target's shell scripts and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassShellCheckConverter]]
# FLOW: code track -> ShellCheckRunner.run -> scratch copy -> container -> converter -> SARIF
# SECURITY: Scans offline in a hardened container, over a scratch copy of the scripts. A target's
#           .shellcheckrc reaches ShellCheck only as a copy that keeps the settings that do not
#           hide findings. The scratch copy is removed.

"""The ShellCheck runner for shell scripts.

ShellCheck checks shell scripts. ForePass runs it for row T19-01, the logic
defects, such as a test that is always true, and for row T02-15, the other
defects, such as an unquoted expansion. It reports each error and warning. The
levels "info" and "style" stay out, because the noise run of step 4 found that
each false finding was at one of those levels.

ShellCheck checks only the files that it is given. The runner finds the shell
scripts in the scan scope: each file named `.sh`, `.bash`, or `.bats`, and
each file whose first line names a shell that ShellCheck supports. A script for
another shell, such as zsh, is counted and not checked.

ShellCheck has no option to ignore its own `# shellcheck disable=` comments. So
the runner copies the scripts to a scratch folder in the run, and in the two
stricter inline modes it removes each `disable=` from the copies. Each line
keeps its number. The scratch copy is removed after the scan.

ShellCheck reads a `.shellcheckrc` or `shellcheckrc` from the folder of each
script and from each folder above it. Per decision D36, the runner copies each
such file of the target beside the copied scripts, with only the settings that
describe the scripts or add checks: `shell`, `source-path`, `external-sources`,
`enable`, and `extended-analysis=full`. It drops `disable`, which hides
findings in every mode.
"""

import os
import re
import shutil
from pathlib import Path

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, exclusions, tool_settings
from forepass.runners.code_security import shellcheck_json
from forepass.runners.scan_scope import ScanScope

# Markers in a runtime's error output that mean the image was not built or found.
_IMAGE_MISSING_MARKERS = (
    "unable to find image",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "image not known",
)

# The file name endings of a shell script, per the language table in
# specs/research/02-languages.md. ShellCheck reads the shell from the ending.
_SHELL_SUFFIXES = (".sh", ".bash", ".bats")

# The shells that ShellCheck supports, as a shebang names them. A bats file is
# checked as bash.
_SUPPORTED_SHELLS = frozenset({"sh", "bash", "dash", "ksh", "busybox", "bats"})

# Other shells that a shebang can name. ShellCheck cannot check them.
_OTHER_SHELLS = frozenset({"zsh", "fish", "csh", "tcsh", "mksh", "ash", "yash", "elvish", "nu", "xonsh"})

# The longest script the runner copies. A larger file is generated, not written.
_MAX_FILE_BYTES = 2 * 1024 * 1024

# A ShellCheck directive comment, such as "# shellcheck disable=SC2086".
_DIRECTIVE = re.compile(r"#\s*shellcheck\s+(?P<body>.*)$")
_DISABLE = re.compile(r"(?:^|\s)disable=\S*")

# The ShellCheck exit codes: 0 when it found nothing, 1 when it found something,
# and 2 when it could not read some files. 3 and 4 mean bad options.
_SUCCESS_EXITS = frozenset({0, 1, 2})


def strip_disables(text: str) -> str:
    """Removes each disable= from the ShellCheck directives in a script.

    A directive keeps its other keys, such as shell= and source=, and any
    comment after a second "#". A directive with no other key becomes a plain
    comment. Each line keeps its number.

    Args:
        text: The script text.

    Returns:
        The text with no disable= in any directive.
    """
    lines = text.split("\n")
    for index, line in enumerate(lines):
        match = _DIRECTIVE.search(line)
        if match is None:
            continue
        keys, separator, comment = match.group("body").partition("#")
        if "disable=" not in keys:
            continue
        keys = _DISABLE.sub("", keys).strip()
        trailer = f" #{comment}" if separator else ""
        replacement = f"# shellcheck {keys}{trailer}" if keys else f"#{trailer}"
        lines[index] = line[: match.start()] + replacement
    return "\n".join(lines)


def shell_files(root: Path, scope: ScanScope) -> tuple[list[str], int]:
    """Finds the shell scripts in the scan scope.

    Args:
        root: The target root.
        scope: The scan scope, whose exclusions the walk honors.

    Returns:
        The relative paths of the scripts to check, sorted, and the number of
        scripts for a shell that ShellCheck does not support.
    """
    found: list[str] = []
    unsupported = 0
    excluded_dirs = set(exclusions.DEFAULT_EXCLUDE_DIRS)
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in excluded_dirs and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if scope.excludes(relative) or path.is_symlink() or not path.is_file():
                continue
            shell = _shebang_shell(path)
            if shell in _OTHER_SHELLS:
                unsupported += 1
            elif shell in _SUPPORTED_SHELLS or name.lower().endswith(_SHELL_SUFFIXES):
                found.append(relative)
    return found, unsupported


def _shebang_shell(path: Path) -> str | None:
    """Returns the shell that a file's shebang names, or None when it has none."""
    try:
        with path.open("rb") as handle:
            first = handle.readline(256)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    words = first[2:].decode("utf-8", errors="replace").split()
    if not words:
        return None
    program = words[0].rsplit("/", 1)[-1]
    if program == "env":
        # Skip the options of env, such as -S, to reach the program.
        rest = [word for word in words[1:] if not word.startswith("-")]
        program = rest[0].rsplit("/", 1)[-1] if rest else ""
    return program or None


class ShellCheckRunner:
    """Runs ShellCheck on the target's shell scripts, from a self-built image."""

    _TOOL_ID = "shellcheck"
    _MOUNT_TARGET = "/work"
    _SOURCE_DIR = "src"
    _LIST_FILE = "files.txt"
    _INFO_URI = "https://www.shellcheck.net"
    _BUILD_HINT = "Build it with containers/shellcheck/build.sh."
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
        """Runs ShellCheck on the target's shell scripts and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"ShellCheck is not pinned in tools.lock: {error}")

        target = context.target_path.resolve()
        scripts, unsupported = shell_files(target, context.scope)
        if not scripts:
            message = _with_unsupported("The target has no shell script, so ShellCheck did not run.", unsupported)
            return base.no_input(self._skipped(message))

        workdir = context.layout.ensure_inside(context.layout.run_dir / "scratch" / self._TOOL_ID)
        try:
            copied = self._copy_scripts(target, scripts, workdir, strip=not base.honors_tool_comments(context))
            if copied is None:
                return self._skipped("ShellCheck could not copy the shell scripts to a scratch folder, so it did not run.")
            not_checked = _with_oversized(_with_unsupported("", unsupported), len(scripts) - len(copied))
            if not copied:
                return self._skipped(f"Each shell script was too large, so ShellCheck did not run.{not_checked}")
            rc_note = _copy_rc_files(target, copied, workdir / self._SOURCE_DIR)
            return self._scan(locked, context, workdir, copied, not_checked + rc_note)
        finally:
            # The copy holds target source, so a leftover is both clutter and a leak.
            shutil.rmtree(workdir, ignore_errors=True)
            _remove_if_empty(workdir.parent)

    def _scan(
        self,
        locked: tool_lock.LockedTool,
        context: base.RunnerContext,
        workdir: Path,
        scripts: list[str],
        not_checked: str,
    ) -> base.RunnerResult:
        """Runs the container on the copied scripts and converts the output."""
        argv = self._build_argv(locked, workdir)
        try:
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        if result.exit_code not in _SUCCESS_EXITS or not shellcheck_json.is_json1(result.stdout):
            if _image_is_missing(result.stderr):
                return self._skipped(f"The ShellCheck image is not built. {self._BUILD_HINT}")
            detail = result.stderr.strip()[:200] or f"exit code {result.exit_code}"
            return self._failed(f"ShellCheck did not run: {detail}")

        prefix = f"{self._MOUNT_TARGET}/{self._SOURCE_DIR}"
        findings = shellcheck_json.to_findings(
            result.stdout,
            mount_prefix=prefix,
            source_root=context.target_path.resolve(),
            category_of=lambda rule_id: categories.CategoryMap().category_of(self._TOOL_ID, rule_id),
            note_categories=self._config.note_categories(),
        )
        message = f"ShellCheck checked {len(scripts)} script(s) and reported {len(findings)} finding(s)."
        unparsed = shellcheck_json.unparsed_paths(result.stdout, prefix)
        if unparsed:
            message += (
                f" ShellCheck stopped at a syntax error in {len(unparsed)} script(s), so it checked them only in part."
            )
        if result.exit_code == 2:
            # ShellCheck names no unreadable script in its JSON, so no earlier finding of this run counts as fixed.
            message += " ShellCheck could not read some scripts."
            unparsed = frozenset(scripts)
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(
            tool_id=self._TOOL_ID,
            status=base.RunnerStatus.RAN,
            sarif=log,
            message=message + not_checked,
            unchecked_paths=frozenset(unparsed),
        )

    def _copy_scripts(self, target: Path, scripts: list[str], workdir: Path, *, strip: bool) -> list[str] | None:
        """Copies each script to the scratch folder and writes the list of files.

        Returns the scripts copied, or None when the scratch folder cannot be written.
        """
        source_dir = workdir / self._SOURCE_DIR
        copied: list[str] = []
        try:
            source_dir.mkdir(parents=True, exist_ok=True)
            for relative in scripts:
                origin = target / relative
                if origin.stat().st_size > _MAX_FILE_BYTES:
                    continue
                data = origin.read_bytes()
                if strip:
                    data = strip_disables(data.decode("utf-8", errors="surrogateescape")).encode(
                        "utf-8", errors="surrogateescape"
                    )
                destination = source_dir / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                copied.append(relative)
            listing = "".join(f"{self._MOUNT_TARGET}/{self._SOURCE_DIR}/{relative}\n" for relative in copied)
            (workdir / self._LIST_FILE).write_text(listing, encoding="utf-8")
        except OSError:
            return None
        return copied

    def _build_argv(self, locked: tool_lock.LockedTool, workdir: Path) -> list[str]:
        """Builds the hardened, offline container command for the scan."""
        mount = container.Mount(source=workdir, target=self._MOUNT_TARGET, read_only=True)
        # ShellCheck reads only the rc files that the runner copied beside the
        # scripts. The folders above the mount and the image's home hold none.
        command = [
            "--format=json1",
            "--severity=warning",
            f"--files-from={self._MOUNT_TARGET}/{self._LIST_FILE}",
        ]
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=command,
            mounts=[mount],
            network=container.NETWORK_NONE,
        )

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _copy_rc_files(target: Path, scripts: list[str], source_dir: Path) -> str:
    """Copies each target rc file in a folder of a copied script, or above one, with only the kept settings.

    Returns a sentence for the runner message that names the rc files used, or
    an empty string. An rc file that cannot be read or written is left out, so
    ShellCheck runs with its defaults for those scripts.
    """
    folders = {Path(relative).parent for relative in scripts}
    for folder in list(folders):
        folders.update(folder.parents)
    used: list[str] = []
    for folder in sorted(folders):
        for name in tool_settings.SHELLCHECK_NAMES:
            text = tool_settings.read_text(target / folder / name)
            if text is None:
                continue
            content, review = tool_settings.shellcheck_rc(text)
            try:
                destination = source_dir / folder / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(content, encoding="utf-8")
            except OSError:
                continue
            if review.kept:
                used.append((folder / name).as_posix())
    if not used:
        return ""
    return f" ForePass used the settings of {', '.join(used)} that hide no finding."


def _with_unsupported(message: str, unsupported: int) -> str:
    """Adds the count of scripts for a shell that ShellCheck does not support."""
    if not unsupported:
        return message
    return f"{message} {unsupported} script(s) are for a shell that ShellCheck does not support, such as zsh, so they were not checked."


def _with_oversized(message: str, oversized: int) -> str:
    """Adds the count of scripts that the runner did not copy, because each was too large."""
    if not oversized:
        return message
    return f"{message} {oversized} script(s) are larger than 2 MB, so they were not checked."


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
