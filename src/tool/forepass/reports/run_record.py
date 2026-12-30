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
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass import __version__
from forepass.core import file_kinds, json_schema
from forepass.core.configuration import ConfigFile
from forepass.core.tool_lock import ToolLock
from forepass.reports import coverage
from forepass.runners import base
from forepass.runners.scan_scope import ScanScope

SCHEMA = "forepass-run/1"
# The JSON Schema of run.json, in src/tool/forepass/schemas.
SCHEMA_FILE = "forepass-run.schema.json"
_RECORD_NAME = "run.json"
_COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_REF_PREFIX = "ref: "
_BRANCH_PREFIX = "refs/heads/"
_GITDIR_PREFIX = "gitdir: "
# The form of a Git remote that scp uses, such as git@example.com:team/app.git, with no scheme.
_SCP_REMOTE = re.compile(r"^(?:[^@/\s]+@)?(?P<host>[A-Za-z0-9.-]+):(?!//)(?P<path>[^\s]+)$")
# The schemes of a remote on a host. A remote on the local disk names no host, so it gives no remote identity.
_HOST_SCHEMES = frozenset({"ssh", "git", "http", "https", "git+ssh", "ssh+git"})
# The section of the Git config that names the origin remote, and its url key.
_ORIGIN_SECTION = re.compile(r'^\[\s*remote\s+"origin"\s*\]\s*$')
_URL_KEY = re.compile(r"^url\s*=\s*(?P<url>.+?)\s*$")


# The SARIF levels at which a new finding fails the run, for each value of --finding-level (#516). The design
# brief's decision O2 names high as the default. Error is high, warning is medium, and note is low.
FINDING_LEVELS: dict[str, frozenset[str]] = {
    "high": frozenset({"error"}),
    "medium": frozenset({"error", "warning"}),
    "low": frozenset({"error", "warning", "note"}),
}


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
        baseline: The baseline that the run compared with, with "how". An "automatic" baseline has "run_id". An
            "explicit" baseline, from --baseline, or a "store" baseline, from the setting baseline_store, has "path"
            for a local file, or "location" for a Git ref, an HTTPS address with no query, or a bucket (#527,
            #528). None when the run had no baseline.
        suppressed: Each finding that a suppression removed: its fingerprint, rule, tool, path, origin, and the
            index of its entry. A later comparison then tells a suppressed finding from a fixed one (#505).
        suppression_entries: Each suppression entry of the configuration, with its source file.
        images: Each image that the run started: the reference, the image ID, and who started it, "scope" or a
            runner's tool (#512). The pins of tools.lock stay apart, under tools.
        finding_level: The lowest level of a new finding that fails the run: "high", "medium", or "low" (#516).
        files: The language and the kind of each file in the run's scope, or None when the track does not detect
            them (#305).
        opengrep_claims: The languages and the categories of the Opengrep rules, from coverage.opengrep_claims, for
            the not-tested report (#517).
        templates: The template engine of each template of the run, by path, for the not-tested report (#517).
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
    baseline: Mapping[str, str] | None = None
    suppressed: Sequence[Mapping[str, object]] = ()
    suppression_entries: Sequence[Mapping[str, object]] = ()
    images: Sequence[Mapping[str, object]] = ()
    finding_level: str = "high"
    files: file_kinds.Detection | None = None
    opengrep_claims: tuple = ()
    templates: Mapping[str, str] | None = None


def build(
    inputs: RunInputs,
    *,
    run_id: str,
    run_dir: Path,
    results: Sequence[base.RunnerResult],
    examined: coverage.Coverage | None = None,
) -> str:
    """Builds the run record as JSON text.

    Args:
        inputs: The start time, the target, and the pinned tools.
        run_id: The run identifier.
        run_dir: The run directory. Each file in it, except run.json, is hashed.
        results: The result of each runner, for its status.
        examined: What the run examined, from coverage.assess, or None to work it out from the results (#517).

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
        "finding_level": inputs.finding_level,
        "config_files": [{"layer": item.layer.value, "path": item.path.as_posix()} for item in inputs.config_files],
        "unread_settings": list(inputs.unread_settings),
        "note_categories": list(inputs.note_categories),
        "scope": scope_record(inputs),
        # The counts of the detected languages and kinds of the files in the scope, with no file name (#305).
        "files": inputs.files.record() if inputs.files is not None else None,
        # The categories that no check can report, and the counts of the files that no check read (#517).
        "coverage": (
            examined
            or coverage.assess(results, inputs.files, opengrep=inputs.opengrep_claims, templates=inputs.templates)
        ).record(),
        "target": target_identity(inputs.target_path),
        "tools": _tools(inputs.lock),
        "images": [dict(item) for item in inputs.images],
        # No runner installs a package or uses a model yet. The lists stay in
        # the record, so a reader sees that nothing was used, not a gap.
        "packages": [],
        "models": [],
        "runners": [_runner(result) for result in results],
        "outputs": _output_hashes(run_dir),
        "baseline": dict(inputs.baseline) if inputs.baseline is not None else None,
        "suppressed": [dict(item) for item in inputs.suppressed],
        "suppression_entries": [dict(item) for item in inputs.suppression_entries],
        # The run writer writes run.json last, so the marker says that each report is complete. A later run takes
        # only a finished run as its baseline (#504).
        "finished": True,
    }
    if inputs.run_slice is not None:
        record["slice"] = {key: list(values) for key, values in inputs.run_slice.items()}
    # A reader of run.json goes by the schema, so ForePass never writes a record that the schema does not allow (#529).
    json_schema.check(record, SCHEMA_FILE)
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
        # Each path prefix out of the scope, so a later comparison tells a finding that the run left out from a
        # fixed one (#505).
        "excluded": sorted(inputs.scope.excluded_prefixes()),
    }


def target_identity(target_path: Path) -> dict:
    """Returns the resolved target path, its Git commit and branch when present, and the identity of the target.

    The identity decides which earlier runs are of the same target, as the user chose on 29 December 2026 (#504).
    In a Git repository with an origin remote, it is the remote and the target's path in the repository, so two
    clones of one repository share their history. Otherwise it is the resolved folder.

    Args:
        target_path: The folder that the run examined.

    Returns:
        A mapping with "path", "git" as None or a mapping with "commit" and "branch", and "identity". Either value
        of "git" is None when Git data does not give it. "identity" has "kind", "git" or "folder", and "path", and
        a Git identity has "remote" too.
    """
    resolved = target_path.resolve()
    root = _repository_root(resolved)
    git = _git_identity(root) if root is not None else None
    remote = _origin_remote(root) if root is not None else None
    identity: dict = {"kind": "folder", "path": str(resolved)}
    if root is not None and remote is not None:
        identity = {"kind": "git", "remote": remote, "path": resolved.relative_to(root).as_posix()}
    return {"path": str(resolved), "git": git, "identity": identity}


def same_target(recorded: object, current: Mapping) -> bool:
    """Returns whether an earlier run's target is the target of the current run (#504).

    A run before the identity was recorded matches on the same resolved folder, of either kind, since it is the
    same folder. Otherwise, when unsure, the answer is no, since a wrong match can hide a new high finding, and a
    wrong miss only reports a finding as new.

    Args:
        recorded: The "target" mapping of the earlier run.json.
        current: The "target" mapping of the current run, from target_identity.
    """
    if not isinstance(recorded, Mapping):
        return False
    identity = recorded.get("identity")
    if identity is None:
        return recorded.get("path") == current["path"]
    return isinstance(identity, Mapping) and dict(identity) == current["identity"]


def normalized_remote(url: str) -> str | None:
    """Returns a remote as its host and path, with no scheme, user, password, port, or ".git", or None.

    The ssh, scp, and https forms of one repository give the same text, and no credential in the remote reaches
    the record. A remote on the local disk gives None.
    """
    text = url.strip()
    host, path = "", ""
    scp = _SCP_REMOTE.match(text) if "://" not in text else None
    if scp is not None:
        host, path = scp.group("host"), scp.group("path")
    else:
        try:
            parts = urllib.parse.urlsplit(text)
            if parts.scheme.lower() in _HOST_SCHEMES:
                host, path = parts.hostname or "", parts.path
        except ValueError:
            return None
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")].rstrip("/")
    if not host or not path:
        return None
    return f"{host.lower()}/{path}"


def _repository_root(target: Path) -> Path | None:
    """Returns the nearest folder at or above the target that holds a .git folder or file, or None."""
    for folder in (target, *target.parents):
        if (folder / ".git").exists():
            return folder
    return None


def _origin_remote(root: Path) -> str | None:
    """Reads the url of the origin remote from the repository's Git config, normalized, or None."""
    git_dir = _git_dir(root)
    if git_dir is None:
        return None
    try:
        text = (_common_dir(git_dir) / "config").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    inside = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            inside = bool(_ORIGIN_SECTION.match(stripped))
            continue
        url = _URL_KEY.match(stripped) if inside else None
        if url is not None:
            return normalized_remote(url.group("url"))
    return None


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
