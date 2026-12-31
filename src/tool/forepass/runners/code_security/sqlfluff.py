# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d66f1c07-3193-4c08-abbf-f925806e907a
# Created: 2026

# COMPONENT: ForePassSqlfluffRunner
# PURPOSE: Runs the pinned SQLFluff image on the target's SQL files and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassSqlfluffConverter]] [[ForePassToolSettings]]
# FLOW: code track -> SqlfluffRunner.run -> scratch copy -> container -> converter -> SARIF
# SECURITY: Scans offline in a hardened container, over a scratch copy of the SQL files. The raw
#           templater runs no template code. A target's SQLFluff settings reach the tool only
#           as copies that keep the dialect and the placeholder templater. The copy is removed.

"""The SQLFluff runner for SQL files.

SQLFluff checks SQL. ForePass runs it for row T19-01, a query that does not do
what it reads as, such as `WHERE x = NULL`, which is never true. The runner
selects only the rules in SQLFLUFF_LOGIC_RULES and the two redundancy rules in
SQLFLUFF_MAINTAINABILITY_RULES, each listed from the pinned image.

The runner copies each `.sql` file in the scan scope to a scratch folder in
the run, and scans the copy. SQLFluff reads its settings from a file in each
folder, such as `.sqlfluff`. Per decision D36, the runner writes a copy of
each such file of the target beside the copied SQL, with only the dialect and
the `placeholder` templater. It drops the rule lists, which hide findings, and
the `jinja` and `python` templaters, which run template code. A folder with no
dialect gets the setting `sql_dialect`, which is "postgres" by default. A
`.sqlfluffignore` file is not copied, so it hides nothing.

The setting `inline_suppressions` decides whether SQLFluff honors its `-- noqa`
comments and the `-- sqlfluff:` directives in a file, such as
`-- sqlfluff:exclude_rules:AM09`. In the two stricter modes, the runner passes
`--disable-noqa` and removes each directive but the dialect from the copy,
since a directive can also turn noqa back on or skip the whole file. Each line
keeps its number.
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
from forepass.runners.code_security import sqlfluff_json
from forepass.runners.scan_scope import ScanScope


_SQL_SUFFIX = ".sql"
_MAX_FILE_BYTES = 2 * 1024 * 1024
# A directive in a SQL file that sets anything but the dialect, such as
# `-- sqlfluff:exclude_rules:AM09`, `-- sqlfluff:disable_noqa:False`, or
# `-- sqlfluff:large_file_skip_char_limit:1`. Each can hide findings, so the
# runner removes it in a strict mode.
_HIDING_DIRECTIVE = re.compile(r"--\s*sqlfluff\s*:\s*(?!dialect\s*:)[\w.]+\s*:.*$")


def sql_files(root: Path, scope: ScanScope) -> list[str]:
    """Finds the SQL files in the scan scope, as sorted target-relative paths."""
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
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if not name.lower().endswith(_SQL_SUFFIX) or scope.excludes(relative):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            found.append(relative)
    return found


def strip_directives(text: str) -> str:
    """Removes each SQLFluff directive but the dialect, and keeps each line in place."""
    return "".join(_HIDING_DIRECTIVE.sub("--", line) for line in text.splitlines(keepends=True))


def default_config(dialect: str, templater: str = "") -> str:
    """Returns the SQLFluff settings at the top of the scan, under each folder's own.

    The raw templater reads the SQL as it is, unless the target root keeps a
    placeholder templater, which only the top settings can set. A limit of 0
    turns off the default skip of files over 20,000 bytes, since ForePass caps
    each file. RF07 is off in SQLFluff unless a setting turns it on.
    """
    templater_lines = templater or "templater = raw\n"
    return (
        f"[sqlfluff]\ndialect = {dialect}\nlarge_file_skip_byte_limit = 0\n{templater_lines}\n"
        "[sqlfluff:rules:references.window_alias]\nforce_enable = True\n"
    )


class SqlfluffRunner:
    """Runs SQLFluff on the target's SQL files, from the pinned official image."""

    _TOOL_ID = "sqlfluff"
    _MOUNT_TARGET = "/work"
    _SOURCE_DIR = "src"
    _INFO_URI = "https://github.com/sqlfluff/sqlfluff"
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
        """Runs SQLFluff on a scratch copy of the target's SQL files and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
            dialect = self._config.sql_dialect()
        except ForePassError as error:
            return self._skipped(f"SQLFluff did not run: {error}")
        if dialect not in tool_settings.SQLFLUFF_DIALECTS:
            return self._failed(f"The setting 'sql_dialect' names {dialect!r}, which SQLFluff 4.6.0 does not know.")

        target = context.target_path.resolve()
        files = sql_files(target, context.scope)
        if not files:
            return base.no_input(self._skipped("The target has no SQL file, so SQLFluff did not run."))

        workdir = context.layout.ensure_inside(context.layout.run_dir / "scratch" / self._TOOL_ID)
        # On macOS, a container can see a folder that the host deleted and made again at the same path as empty (#533).
        # So the scan without the kept settings copies the files to a folder of its own.
        defaults = context.layout.ensure_inside(workdir.with_name(f"{self._TOOL_ID}-defaults"))
        strip = not base.honors_tool_comments(context)
        rejected = False
        try:
            copied, used = self._prepare(target, files, workdir, dialect, strip=strip)
            if copied is None:
                return self._skipped("SQLFluff could not copy the SQL files to a scratch folder, so it did not run.")
            if not copied:
                return self._skipped("Each SQL file was too large, so SQLFluff did not run.")
            result = self._command_runner.run(self._build_argv(locked, context, copied, workdir),
                                              timeout=self._TIMEOUT_SECONDS)
            if used and (result.exit_code != 0 or not sqlfluff_json.is_json_list(result.stdout)):
                # A kept setting that SQLFluff rejects stops every file. Scan with the ForePass defaults alone.
                copied, _ = self._prepare(target, files, defaults, dialect, strip=strip, use_settings=False)
                result = self._command_runner.run(self._build_argv(locked, context, copied or [], defaults),
                                                  timeout=self._TIMEOUT_SECONDS)
                used = []
                rejected = True
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))
        finally:
            # The copy holds target source, so a leftover is both clutter and a leak.
            shutil.rmtree(workdir, ignore_errors=True)
            shutil.rmtree(defaults, ignore_errors=True)
            _remove_if_empty(workdir.parent)

        if result.exit_code != 0 or not sqlfluff_json.is_json_list(result.stdout):
            if _image_is_missing(result.stderr):
                return self._skipped(
                    f"The SQLFluff image is not present. Pull it with: docker pull {locked.source or locked.digest}"
                )
            detail = base.exit_detail(result.exit_code)
            return self._failed(f"SQLFluff did not run: {detail}")

        category_map = categories.CategoryMap()
        findings = sqlfluff_json.to_findings(
            result.stdout,
            path_prefix=f"{self._SOURCE_DIR}/",
            source_root=target,
            category_of=lambda rule_id: category_map.category_of(self._TOOL_ID, rule_id),
            note_categories=self._config.note_categories(),
        )
        message = f"SQLFluff checked {len(copied)} SQL file(s) and reported {len(findings)} finding(s)."
        unparsed = sqlfluff_json.unparsed_paths(result.stdout, f"{self._SOURCE_DIR}/")
        if unparsed:
            message += f" SQLFluff could not parse part of {len(unparsed)} file(s), so it checked them only in part."
        if len(files) > len(copied):
            message += f" {len(files) - len(copied)} file(s) over 2 MB were not checked."
        if used:
            message += f" ForePass used the SQLFluff settings of {', '.join(used)} that hide no finding."
        if rejected:
            message += " SQLFluff rejected the target's SQLFluff settings, so it ran with the ForePass defaults."
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        # A file that SQLFluff parsed only in part, or did not check for its size, may still hold an earlier finding.
        skipped = frozenset(unparsed) | frozenset(set(files) - set(copied))
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=skipped)

    def _prepare(
        self, target: Path, files: list[str], workdir: Path, dialect: str, *, strip: bool, use_settings: bool = True
    ) -> tuple[list[str] | None, list[str]]:
        """Copies the SQL files and the kept settings to the scratch folder.

        Returns:
            The files copied, or None when the scratch folder cannot be written,
            and the target settings files whose kept settings were used.
        """
        source_dir = workdir / self._SOURCE_DIR
        copied: list[str] = []
        try:
            source_dir.mkdir(parents=True, exist_ok=True)
            for relative in files:
                origin = target / relative
                if origin.stat().st_size > _MAX_FILE_BYTES:
                    continue
                text = origin.read_bytes().decode("utf-8", errors="surrogateescape")
                if strip:
                    text = strip_directives(text)
                destination = source_dir / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(text.encode("utf-8", errors="surrogateescape"))
                copied.append(relative)
            used, templater = _copy_settings(target, copied, source_dir) if use_settings else ([], "")
            (workdir / ".sqlfluff").write_text(default_config(dialect, templater), encoding="utf-8")
        except OSError:
            return None, []
        return copied, used

    def _build_argv(self, locked: tool_lock.LockedTool, context: base.RunnerContext, files: list[str],
                    workdir: Path) -> list[str]:
        """Builds the hardened, offline container command for the scan.

        SQLFluff reads the settings files from the working folder down to each
        file's folder. So the ForePass defaults at the top come first, and the
        kept settings of the target's folders apply over them.
        """
        mount = container.Mount(source=workdir, target=self._MOUNT_TARGET, read_only=True)
        rules = sorted(categories.SQLFLUFF_LOGIC_RULES | categories.SQLFLUFF_MAINTAINABILITY_RULES)
        command = [
            "lint",
            "--format",
            "json",
            "--nofail",
            "--disable-progress-bar",
            "--processes",
            "4",
            "--rules",
            ",".join(rules),
        ]
        if not base.honors_tool_comments(context):
            # A stricter inline mode reports the lines that a noqa comment hides.
            command.append("--disable-noqa")
        command += [f"{self._SOURCE_DIR}/{relative}" for relative in files]
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=command,
            mounts=[mount],
            network=container.NETWORK_NONE,
            workdir=self._MOUNT_TARGET,
        )

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _copy_settings(target: Path, files: list[str], source_dir: Path) -> tuple[list[str], str]:
    """Writes the kept settings of each target settings file in a folder of a copied file, or above one.

    Returns the target-relative paths of the files whose kept settings were
    used, and the templater lines of the target root's settings, which the
    runner moves to the top. SQLFluff ignores a templater in a lower folder.
    """
    templater = ""
    folders = {Path(relative).parent for relative in files}
    for folder in list(folders):
        folders.update(folder.parents)
    used: list[str] = []
    for folder in sorted(folders):
        for name in tool_settings.SQLFLUFF_NAMES:
            path = target / folder / name
            text = tool_settings.read_text(path)
            if text is None:
                continue
            content, review = tool_settings.sqlfluff_config(name, text)
            if review is None:
                continue
            destination = source_dir / folder / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")
            if review.kept:
                used.append((folder / name).as_posix())
            if folder == Path(".") and review.kept:
                templater = tool_settings.sqlfluff_templater(content) or templater
    return used, templater


def _remove_if_empty(directory: Path) -> None:
    """Removes a folder when it is empty, so the run history holds no empty scratch."""
    try:
        directory.rmdir()
    except OSError:
        pass


def _image_is_missing(stderr: str) -> bool:
    """Returns whether the runtime error means the image was not found."""
    lowered = stderr.lower()
    return base.image_missing(lowered)
