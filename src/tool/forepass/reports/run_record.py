# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 252d1182-d2fa-43a6-9227-f35b2ad371f8
# Created: 2026

# COMPONENT: ForePassRunRecord
# PURPOSE: Builds run.json: the time, the versions, the target identity, and a hash of each output.
# RELATES: [[ForePassRunWriter]] [[ForePassToolLock]]
# FLOW: run_writer -> run_record.build(inputs, ...) -> JSON text, written last
# SECURITY: Holds no finding text. Reads the target's Git data as files and runs no Git command.

"""The run record writer.

`run.json` lets a tool or an auditor check a run. It names when the run started,
which ForePass version and which pinned tools ran, what the target was, and a
sha256 hash of each other file in the run directory. The run writer writes it
last, so each hash covers a finished file. The record holds no finding text, so
no secret that a runner reported can reach it.
"""

import datetime as dt
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass import __version__
from forepass.core.configuration import ConfigFile
from forepass.core.tool_lock import ToolLock
from forepass.runners import base
from forepass.runners.scan_scope import ScanScope

SCHEMA = "forepass-run/1"
_RECORD_NAME = "run.json"
_COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_REF_PREFIX = "ref: "
_BRANCH_PREFIX = "refs/heads/"
_GITDIR_PREFIX = "gitdir: "


@dataclass(frozen=True)
class RunInputs:
    """The facts about a run that the reports alone do not hold.

    Attributes:
        started_at: The start time of the run, in Coordinated Universal Time.
        target_path: The folder that the run examined.
        lock: The pinned tools that the run used.
        inline_suppressions: The inline suppression mode of the run.
        config_files: The configuration files that the run read, widest first.
        unread_settings: The settings that a file set and that no command reads yet.
        note_categories: The categories whose findings were notes, per decision D33.
        scope: The paths the run left out, beyond the default exclusions.
        out_of_scope: How many findings the tools reported in those paths.
        outside_slice: How many findings the tools reported outside the slice of a code run.
        unmasked: How many paths out of the scope a container could not hide, past the cap of masks.
        track: The command that made the run, "code", "mutate", or "fuzz".
        run_slice: The slice that the run covered, or None for a code run of the whole target. A code run's slice
            holds paths, and a mutate or fuzz run's slice holds modules and classes.
    """

    started_at: dt.datetime
    target_path: Path
    lock: ToolLock
    inline_suppressions: str = "always"
    config_files: tuple[ConfigFile, ...] = ()
    unread_settings: tuple[str, ...] = ()
    note_categories: tuple[str, ...] = ("6", "8")
    scope: ScanScope = field(default_factory=ScanScope)
    out_of_scope: int = 0
    outside_slice: int = 0
    unmasked: int = 0
    track: str = "code"
    run_slice: Mapping[str, Sequence[str]] | None = None


def build(inputs: RunInputs, *, run_id: str, run_dir: Path, results: Sequence[base.RunnerResult]) -> str:
    """Builds the run record as JSON text.

    Args:
        inputs: The start time, the target, and the pinned tools.
        run_id: The run identifier.
        run_dir: The run directory. Each file in it, except run.json, is hashed.
        results: The result of each runner, for its status.

    Returns:
        The JSON text of run.json.
    """
    record = {
        "schema": SCHEMA,
        "run_id": run_id,
        "track": inputs.track,
        "started_at": _iso_utc(inputs.started_at),
        "forepass_version": __version__,
        "inline_suppressions": inputs.inline_suppressions,
        "config_files": [{"layer": item.layer.value, "path": item.path.as_posix()} for item in inputs.config_files],
        "unread_settings": list(inputs.unread_settings),
        "note_categories": list(inputs.note_categories),
        "scope": scope_record(inputs),
        "target": target_identity(inputs.target_path),
        "tools": _tools(inputs.lock),
        # No runner installs a package or uses a model yet. The lists stay in
        # the record, so a reader sees that nothing was used, not a gap.
        "packages": [],
        "models": [],
        "runners": [_runner(result) for result in results],
        "outputs": _output_hashes(run_dir),
    }
    if inputs.run_slice is not None:
        record["slice"] = {key: list(values) for key, values in inputs.run_slice.items()}
    return json.dumps(record, indent=2) + "\n"


def scope_record(inputs: RunInputs) -> dict:
    """Returns what the run left out: the configured exclusions, the ForePass patterns, and the ignored files."""
    return {
        "exclude_paths": list(inputs.scope.exclude_paths),
        "exclude_patterns": list(inputs.scope.exclude_patterns),
        "forepass_ignore_files": list(inputs.scope.ignore_files),
        "pattern_paths": len(inputs.scope.pattern_paths),
        "ignored_files": inputs.scope.ignored_state,
        "ignored_paths": len(inputs.scope.ignored_paths),
        "findings_out_of_scope": inputs.out_of_scope,
        "findings_outside_slice": inputs.outside_slice,
        "unmasked_paths": inputs.unmasked,
    }


def target_identity(target_path: Path) -> dict:
    """Returns the resolved target path, and its Git commit and branch when present.

    Args:
        target_path: The folder that the run examined.

    Returns:
        A mapping with "path", and "git" as None or a mapping with "commit"
        and "branch". Either value is None when Git data does not give it.
    """
    resolved = target_path.resolve()
    return {"path": str(resolved), "git": _git_identity(resolved)}


def _iso_utc(moment: dt.datetime) -> str:
    """Formats a time in Coordinated Universal Time with a trailing Z."""
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _runner(result: base.RunnerResult) -> dict:
    """Returns a runner's status, whether its check completed, and what it did not check (#503)."""
    entry: dict = {"tool": result.tool_id, "status": result.status.name, "complete": not base.incomplete(result)}
    if result.optional:
        entry["optional"] = True
    if result.declined:
        entry["declined"] = True
    if base.awaits_setting(result):
        entry["awaits_setting"] = True
    if result.no_input:
        entry["no_input"] = True
    if result.unchecked_paths:
        entry["unchecked_paths"] = sorted(result.unchecked_paths)
    if result.unchecked_units:
        entry["unchecked_units"] = sorted(result.unchecked_units)
    return entry


def _tools(lock: ToolLock) -> list[dict]:
    """Lists each pinned tool, sorted by identifier, so the record is stable."""
    return [
        {
            "id": tool.tool_id,
            "version": tool.version,
            "digest": tool.digest,
            "license_class": tool.license_class.value,
            "source": tool.source,
        }
        for tool in sorted(lock.tools.values(), key=lambda tool: tool.tool_id)
    ]


def _output_hashes(run_dir: Path) -> dict[str, str]:
    """Hashes each regular file in the run directory, except the record itself."""
    hashes: dict[str, str] = {}
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(run_dir).as_posix()
        if relative == _RECORD_NAME:
            continue
        hashes[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _git_identity(target: Path) -> dict | None:
    """Reads the commit and branch from the target's Git files, or returns None."""
    git_dir = _git_dir(target)
    if git_dir is None:
        return None
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return None

    if not head.startswith(_REF_PREFIX):
        # A detached head holds the commit itself.
        return {"commit": head if _COMMIT_PATTERN.match(head) else None, "branch": None}

    ref = head[len(_REF_PREFIX):].strip()
    branch = ref[len(_BRANCH_PREFIX):] if ref.startswith(_BRANCH_PREFIX) else None
    return {"commit": _resolve_ref(_common_dir(git_dir), ref), "branch": branch}


def _git_dir(target: Path) -> Path | None:
    """Finds the Git folder: .git itself, or the folder that a worktree's .git file names."""
    dot_git = target / ".git"
    if dot_git.is_dir():
        return dot_git
    if not dot_git.is_file():
        return None
    try:
        line = dot_git.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not line.startswith(_GITDIR_PREFIX):
        return None
    named = Path(line[len(_GITDIR_PREFIX):].strip())
    resolved = named if named.is_absolute() else (target / named)
    return resolved.resolve() if resolved.is_dir() else None


def _common_dir(git_dir: Path) -> Path:
    """Returns the folder that holds the shared references, for a worktree too."""
    try:
        named = (git_dir / "commondir").read_text(encoding="utf-8").strip()
    except OSError:
        return git_dir
    common = Path(named)
    return (common if common.is_absolute() else git_dir / common).resolve()


def _resolve_ref(common_dir: Path, ref: str) -> str | None:
    """Resolves a reference to a commit from its loose file or from packed-refs."""
    if ".." in Path(ref).parts:
        return None
    try:
        value = (common_dir / ref).read_text(encoding="utf-8").strip()
        return value if _COMMIT_PATTERN.match(value) else None
    except OSError:
        pass
    try:
        packed = (common_dir / "packed-refs").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in packed.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1].strip() == ref and _COMMIT_PATTERN.match(parts[0]):
            return parts[0]
    return None
