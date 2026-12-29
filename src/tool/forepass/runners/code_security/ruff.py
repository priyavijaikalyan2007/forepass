# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: dc336581-fa9d-4362-a574-ff61aa45377f
# Created: 2026

# COMPONENT: ForePassRuffRunner
# PURPOSE: Runs the self-built Ruff image for the Python logic rules and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassRuffConverter]]
# FLOW: code track -> RuffRunner.run -> container -> CommandRunner -> converter -> SARIF
# SECURITY: Scans offline in a hardened container. A ForePass file lies over each Ruff config file in the target and keeps only its Python version.

"""The Ruff runner for the Python logic rules.

Ruff checks Python source. ForePass runs it for taxonomy row T19-01, the likely
logic defects that a code pattern shows, such as a comparison of a value with
itself. Ruff has no image that ForePass pins, so ForePass runs a self-built
image whose Dockerfile is in `containers/ruff`. When that image is not built,
the runner reports a skip with a hint to build it, so the run continues.

The runner selects only the rules in LOGIC_RULES, each a stable rule listed
from the pinned image. ForePass decides the scan scope, so Ruff does not read
`.gitignore` files itself.

Ruff reads a `ruff.toml`, a `.ruff.toml`, or a `pyproject.toml` in each folder,
and the nearest one applies to each file. Per decision D36, the runner mounts a
copy of ForePass's own over each such file, which keeps only the Python version
that the folder declares: its `target-version`, or the lower bound of its
`requires-python`. So Ruff checks each folder for that version, and reports
syntax that the version does not have, as rule `ruff.unsupported-syntax`. The
copy drops each setting that hides findings, such as `ignore`.
"""

import os
import shutil
from pathlib import Path


from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions, tool_settings
from forepass.runners.code_security import ruff_json
from forepass.runners.scan_scope import ScanScope

# Markers in a runtime's error output that mean the image was not built or found.
_IMAGE_MISSING_MARKERS = (
    "unable to find image",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "image not known",
)

# The stable Ruff rules that find a likely logic defect, for row T19-01. Each
# was listed from `ruff rule --all` in the pinned image.
LOGIC_RULES: tuple[str, ...] = (
    # Pyflakes: a format string and its arguments that do not match, a key or a
    # starred target that repeats, a test that is always true, an `is` test on
    # a literal, a statement outside its block, and a name that is not defined.
    "F501", "F502", "F503", "F504", "F505", "F506", "F507", "F508", "F509",
    "F521", "F522", "F523", "F524", "F525",
    "F601", "F602", "F621", "F622", "F631", "F632", "F633", "F634",
    "F701", "F702", "F704", "F706", "F707",
    "F821", "F822", "F823", "F901",
    # flake8-bugbear: an operator or a call that does not do what it reads as,
    # a mutable default, a jump in `finally`, a useless comparison or
    # expression, and a closure that does not bind its loop variable.
    "B002", "B003", "B005", "B006", "B011", "B012", "B015", "B016", "B018",
    "B020", "B021", "B022", "B023", "B025", "B029", "B030", "B031", "B032",
    "B033", "B034", "B035", "B039",
    # flake8-pie: a class field or an enum value that repeats.
    "PIE794", "PIE796",
    # Pylint errors: a special method that returns the wrong type, a format or
    # a logging call with the wrong arguments, and a statement that cannot work.
    "PLE0100", "PLE0101", "PLE0115", "PLE0116", "PLE0117", "PLE0118",
    "PLE0237", "PLE0241", "PLE0302", "PLE0303", "PLE0304", "PLE0305",
    "PLE0307", "PLE0308", "PLE0309", "PLE0604", "PLE0605", "PLE0643",
    "PLE0704", "PLE1132", "PLE1142", "PLE1205", "PLE1206", "PLE1300",
    "PLE1307", "PLE1310", "PLE1507", "PLE1519", "PLE1520", "PLE1700",
    # Pylint warnings and refactors: a self-assignment, a comparison with
    # itself or of two constants, a NaN test with `==`, and an exception that
    # is built and never raised.
    "PLW0120", "PLW0127", "PLW0128", "PLW0129", "PLW0131", "PLW0133",
    "PLW0177", "PLW0245", "PLW0406", "PLW0642", "PLW0711", "PLW1501",
    "PLW1508",
    "PLR0124", "PLR0133", "PLR1704", "PLR1708",
    # Ruff: a mutable default, a wrong index or argument, a print or an
    # assignment inside an assert, a test on an empty collection, a file mode
    # that is not octal, and a path prefix compared by character.
    "RUF008", "RUF009", "RUF016", "RUF018", "RUF024", "RUF026", "RUF030",
    "RUF032", "RUF033", "RUF034", "RUF040", "RUF043", "RUF049", "RUF060",
    "RUF064", "RUF068", "RUF071",
    # flake8-2020: a version test that breaks on a later Python version.
    "YTT101", "YTT102", "YTT103", "YTT201", "YTT202", "YTT203", "YTT204",
    "YTT301", "YTT302", "YTT303",
)


class RuffRunner:
    """Runs Ruff for the Python logic rules, from a self-built image."""

    _TOOL_ID = "ruff"
    _MOUNT_TARGET = "/scan"
    _INFO_URI = "https://github.com/astral-sh/ruff"
    _BUILD_HINT = "Build it with containers/ruff/build.sh."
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
        """Runs Ruff against the target folder and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"Ruff is not pinned in tools.lock: {error}")

        target = context.target_path.resolve()
        workdir = context.layout.ensure_inside(context.layout.run_dir / "scratch" / self._TOOL_ID)
        try:
            overlays, versions = _config_overlays(target, context.scope, workdir)
            argv = self._build_argv(locked, context, overlays)
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
            _remove_if_empty(workdir.parent)

        # The option --exit-zero makes a finding exit zero, so any other exit is a failure.
        if result.exit_code != 0:
            if _image_is_missing(result.stderr):
                return self._skipped(f"The Ruff image is not built. {self._BUILD_HINT}")
            detail = base.exit_detail(result.exit_code)
            return self._failed(f"Ruff did not run: {detail}")

        try:
            findings = ruff_json.to_findings(
                result.stdout, mount_prefix=self._MOUNT_TARGET, source_root=context.target_path.resolve()
            )
            unparsed = ruff_json.unparsed_paths(result.stdout, self._MOUNT_TARGET)
        except base.UnreadableOutput as error:
            return base.unreadable(self._TOOL_ID, "Ruff", error)
        message = f"Ruff reported {len(findings)} logic finding(s)."
        if unparsed:
            message += f" Ruff could not parse {len(unparsed)} file(s), so it did not check them."
        if versions:
            message += f" Ruff checked {versions} folder(s) for the Python version that each declares."
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=unparsed)

    def _build_argv(
        self, locked: tool_lock.LockedTool, context: base.RunnerContext, overlays: list[tuple[Path, str]]
    ) -> list[str]:
        """Builds the hardened, offline container command for the scan.

        Each overlay is a ForePass copy of a Ruff config file, mounted over the
        target's own. The options on the command line, such as --select,
        override each config file.
        """
        mount = container.Mount(source=context.target_path.resolve(), target=self._MOUNT_TARGET, read_only=True)
        config_mounts = [
            container.Mount(source=source, target=f"{self._MOUNT_TARGET}/{relative}", read_only=True)
            for source, relative in overlays
        ]
        # On a slice, a config file above the slice is both masked and copied, and the copy wins.
        copied = {mount.target for mount in config_mounts}
        masks = [mask for mask in base.scope_masks(context, self._MOUNT_TARGET) if mask.target not in copied]
        command = [
            "check",
            "--no-cache",
            "--exit-zero",
            "--no-respect-gitignore",
            "--output-format",
            "json",
            "--select",
            ",".join(LOGIC_RULES),
            "--extend-exclude",
            ",".join(exclusions.DEFAULT_EXCLUDE_DIRS),
        ]
        if not base.honors_tool_comments(context):
            # A stricter inline mode reports the lines that a noqa or a ruff comment hides.
            command.append("--ignore-noqa")
        command.append(self._MOUNT_TARGET)
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=command,
            mounts=[mount, *masks, *config_mounts],
            network=container.NETWORK_NONE,
        )

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _config_overlays(target: Path, scope: ScanScope, workdir: Path) -> tuple[list[tuple[Path, str]], int]:
    """Writes a ForePass copy of each Ruff config file in the scan scope.

    Each copy keeps only the target version. A file that does not parse gets an
    empty copy, so Ruff still runs. A link to a file in the target gets its copy
    over the file it points to, which is what Ruff reads through the link. A
    link out of the target points to nothing in the container, so Ruff reads
    nothing through it.

    Returns:
        Each copy with the target-relative path that it lies over, and how many
        copies set a target version.
    """
    overlays: list[tuple[Path, str]] = []
    versions = 0
    for index, (relative, resolved) in enumerate(_config_files(target, scope)):
        path = target / relative
        text = tool_settings.read_text(target / resolved)
        sibling = None
        if path.name != "pyproject.toml":
            sibling_path = (path.parent / "pyproject.toml").resolve()
            if sibling_path.is_relative_to(target):
                sibling = tool_settings.read_text(sibling_path)
        content, review = tool_settings.ruff_settings(path.name, text or "", sibling)
        if text is None:
            content = ""
        if "target-version" in review.kept:
            versions += 1
        copy = workdir / f"{index}-{path.name}"
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(content, encoding="utf-8")
        overlays.append((copy, resolved))
    return overlays, versions


def _config_files(target: Path, scope: ScanScope) -> list[tuple[str, str]]:
    """Finds the Ruff config files in the scan scope.

    Returns:
        Each config file's target-relative path, with the target-relative path
        of the file that Ruff reads for it. The two differ for a link. Each
        file that Ruff reads appears once.
    """
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    excluded_dirs = set(exclusions.DEFAULT_EXCLUDE_DIRS)
    for directory, subdirectories, files in os.walk(target, followlinks=False):
        relative_dir = Path(directory).relative_to(target)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in excluded_dirs and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if name not in tool_settings.RUFF_NAMES or scope.hides_setting(relative):
                continue
            resolved_path = path.resolve()
            if not resolved_path.is_relative_to(target) or not resolved_path.is_file():
                continue
            resolved = resolved_path.relative_to(target).as_posix()
            if scope.hides_setting(resolved) or resolved in seen:
                continue
            seen.add(resolved)
            found.append((relative, resolved))
    return found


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
