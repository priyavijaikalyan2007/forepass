# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e1b27fd4-9e1a-4d12-932e-9fb740aef91c
# Created: 2026

# COMPONENT: ForePassDependabotCoverageCheck
# PURPOSE: Reports a manifest folder that the target's Dependabot file does not watch.
# RELATES: [[ForePassMavenPomReader]], [[ForePassHadolintRunner]]
# FLOW: .github/dependabot.yml + manifests -> watched folders -> findings
# SECURITY: Reads the target's files and runs nothing.

"""The Dependabot coverage check.

Dependabot opens update pull requests only for the folders that an entry of
`.github/dependabot.yml` names. A manifest in another folder gets no update,
so its dependencies can fall behind without notice. The check runs when the
target has a Dependabot file, and reports:

- `dependabot-coverage.unwatched-folder`, a warning: a folder with a manifest
  of an ecosystem that the file updates, which no entry of that ecosystem
  watches.
- `dependabot-coverage.unwatched-ecosystem`, a note: an ecosystem with
  manifests in the target and no entry. A project can update it another way,
  so this is one note for the ecosystem, in the Dependabot file.

It covers three ecosystems, and follows Dependabot's own file fetchers:

- `maven`: the `pom.xml` of each named folder, the modules that it lists,
  also in profiles, and their modules in turn. It also watches the parent poms
  of each of those through `<relativePath>`, but not the other modules of a
  parent.
- `docker`: each file of a named folder whose name holds `dockerfile` or
  `containerfile`, in any case. Dependabot does not read subfolders.
- `github-actions`: the workflows in `.github/workflows` when an entry names
  the root folder, and the YAML files of any other folder that an entry names,
  such as `.github/workflows` itself

`directories` takes globs, `*` for one folder level and `**` for any depth.
`exclude-paths` leaves files out on purpose, so the check does not report them.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from forepass.core import sarif
from forepass.runners import base
from forepass.runners.code_security import hadolint, maven_pom
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "dependabot-coverage"
RULE_PREFIX = "dependabot-coverage."
RULE_UNWATCHED = RULE_PREFIX + "unwatched-folder"
RULE_NO_ENTRY = RULE_PREFIX + "unwatched-ecosystem"

_INFO_URI = (
    "https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference"
)
_FILES = (".github/dependabot.yml", ".github/dependabot.yaml")
_MAX_FILE_BYTES = 1024 * 1024
_WORKFLOWS = ".github/workflows"
_MAX_MODULE_DEPTH = 50
ECOSYSTEMS = ("maven", "docker", "github-actions")


@dataclass
class Entry:
    """One update entry of a Dependabot file, for a covered ecosystem.

    Attributes:
        ecosystem: The package-ecosystem.
        patterns: The folders or folder globs that it names, without leading or trailing slashes.
        excludes: Its exclude-paths globs.
    """

    ecosystem: str
    patterns: list[str] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)


class DependabotCoverageRunner:
    """Checks which manifest folders the target's Dependabot file watches, in-process."""

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads the Dependabot file and the manifests, and returns the findings."""
        root = context.target_path.resolve()
        config = next((name for name in _FILES if (root / name).is_file()), None)
        if config is None:
            return _skipped(
                "The target has no .github/dependabot.yml, so the Dependabot coverage check did not run."
            )
        entries = read_entries(root / config)
        if entries is None:
            return _skipped(f"The Dependabot coverage check could not read {config} as a Dependabot file.")
        manifests = {
            "maven": maven_pom.pom_files(root, context.scope),
            "docker": hadolint.dockerfiles(root, context.scope),
            "github-actions": _workflows(root, context.scope),
        }
        findings = check(root, entries, manifests, config)
        count = sum(len(paths) for paths in manifests.values())
        message = (
            f"The Dependabot coverage check read {config} and {count} manifest(s) of {_join(list(ECOSYSTEMS))},"
            f" and reported {len(findings)} finding(s)."
        )
        log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)


def _skipped(message: str) -> base.RunnerResult:
    """Returns a skipped result."""
    return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)


def read_entries(path: Path) -> list[Entry] | None:
    """Reads the update entries of a Dependabot file, or returns None when it is not one."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("updates"), list):
        return None
    entries = []
    for update in document["updates"]:
        if not isinstance(update, dict) or update.get("package-ecosystem") not in ECOSYSTEMS:
            continue
        named = [update["directory"]] if isinstance(update.get("directory"), str) else []
        if isinstance(update.get("directories"), list):
            named.extend(item for item in update["directories"] if isinstance(item, str))
        excludes = update.get("exclude-paths")
        entries.append(
            Entry(
                ecosystem=update["package-ecosystem"],
                patterns=[item.strip().strip("/") for item in named],
                excludes=[item for item in excludes if isinstance(item, str)] if isinstance(excludes, list) else [],
            )
        )
    return entries


def check(root: Path, entries: list[Entry], manifests: dict[str, list[str]], config: str) -> list[sarif.Finding]:
    """Returns a finding for each folder whose manifests no entry watches.

    Args:
        root: The target root, resolved.
        entries: The update entries.
        manifests: The manifest paths of each ecosystem, relative to the root.
        config: The Dependabot file, relative to the root.
    """
    findings = []
    for ecosystem in ECOSYSTEMS:
        own = [entry for entry in entries if entry.ecosystem == ecosystem]
        if not own:
            if manifests[ecosystem]:
                findings.append(_no_entry(root, config, ecosystem, manifests[ecosystem]))
            continue
        watched = _watched(root, ecosystem, own, manifests[ecosystem])
        reported: set[str] = set()
        for relative in manifests[ecosystem]:
            folder = _folder_of(relative)
            if relative in watched or folder in reported or _excluded(relative, own):
                continue
            reported.add(folder)
            findings.append(_finding(root, ecosystem, relative, folder))
    return findings


def _watched(root: Path, ecosystem: str, entries: list[Entry], manifests: list[str]) -> set[str]:
    """Returns the manifests that the entries of one ecosystem watch."""
    folders = {_folder_of(relative) for relative in manifests} | {""}
    named = {folder for folder in folders for entry in entries if any(_matches(p, folder) for p in entry.patterns)}
    if ecosystem == "github-actions":
        # An entry for the root reads .github/workflows. An entry for another folder reads that folder.
        return {
            relative
            for relative in manifests
            if _folder_of(relative) in named or ("" in named and _folder_of(relative) == _WORKFLOWS)
        }
    if ecosystem == "docker":
        return {relative for relative in manifests if _folder_of(relative) in named}
    watched: set[str] = set()
    for folder in sorted(named):
        start = f"{folder}/pom.xml" if folder else "pom.xml"
        if (root / start).is_file():
            _follow_modules(root, start, watched, 0)
    for relative in sorted(watched):
        _follow_parents(root, relative, watched)
    return watched


def _follow_modules(root: Path, relative: str, watched: set[str], depth: int) -> None:
    """Adds a pom and its modules, in turn, to the watched set, as Dependabot's Maven fetcher does."""
    if relative in watched or depth > _MAX_MODULE_DEPTH:
        return
    watched.add(relative)
    path = root / relative
    try:
        pom = maven_pom.read(path)
    except maven_pom.PomError:
        return
    for module in _modules(pom):
        target = (path.parent / module).resolve()
        if not module.endswith(".xml"):
            target = target / "pom.xml"
        try:
            child = target.relative_to(root).as_posix()
        except ValueError:
            continue
        if target.is_file():
            _follow_modules(root, child, watched, depth + 1)


def _follow_parents(root: Path, relative: str, watched: set[str]) -> None:
    """Adds the parent poms of a pom through relativePath, but not their modules, as Dependabot does."""
    for _ in range(_MAX_MODULE_DEPTH):
        path = root / relative
        try:
            parent = maven_pom.parent_path(path, maven_pom.read(path))
            if parent is None:
                return
            resolved = parent.resolve()
            relative = resolved.relative_to(root).as_posix()
        except (maven_pom.PomError, OSError, ValueError):
            return
        if not resolved.is_file():
            return
        watched.add(relative)


def _modules(pom: maven_pom.Element) -> Iterator[str]:
    """Yields each `<module>` of a pom, in the project and in its profiles."""
    holders = [pom]
    profiles = pom.child("profiles")
    if profiles is not None:
        holders.extend(profiles.children_named("profile"))
    for holder in holders:
        block = holder.child("modules")
        for module in block.children_named("module") if block is not None else []:
            if module.text:
                yield module.text


def _matches(pattern: str, folder: str) -> bool:
    """Returns whether a directory or a directories glob names a folder."""
    if not any(char in pattern for char in "*?["):
        return pattern == folder
    return re.fullmatch(_glob(pattern), folder) is not None


def _glob(pattern: str) -> str:
    """Translates a glob to a regular expression: `**` for any depth, `*` and `?` within one level."""
    parts = []
    index = 0
    while index < len(pattern):
        if pattern.endswith("/**") and index == len(pattern) - 3:
            # A trailing `/**` also matches the folder itself.
            parts.append("(?:/.*)?")
            index += 3
        elif pattern.startswith("**/", index):
            parts.append("(?:.*/)?")
            index += 3
        elif pattern.startswith("**", index):
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            parts.append("[^/]")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return "".join(parts)


def _excluded(relative: str, entries: list[Entry]) -> bool:
    """Returns whether an entry whose folder holds a manifest leaves it out with exclude-paths."""
    for entry in entries:
        for pattern in entry.patterns:
            base_folder = "" if any(char in pattern for char in "*?[") else pattern
            if base_folder and not relative.startswith(base_folder + "/"):
                continue
            inside = relative[len(base_folder) + 1:] if base_folder else relative
            for exclude in entry.excludes:
                glob = _glob(exclude.strip().strip("/"))
                if re.fullmatch(glob, inside) or re.fullmatch(glob + "/.*", inside):
                    return True
    return False


def _finding(root: Path, ecosystem: str, relative: str, folder: str) -> sarif.Finding:
    """Returns the finding of one unwatched folder, at the first content line of its first manifest."""
    shown = f"/{folder}" if folder else "/"
    return sarif.Finding(
        rule_id=RULE_UNWATCHED,
        message=(
            f"No {ecosystem} entry of the Dependabot file watches {shown}, which holds {relative}. Dependabot"
            f" opens no update pull request for it, so its dependencies can fall behind. Add the folder to a"
            f" {ecosystem} entry, or leave it out with exclude-paths."
        ),
        uri=relative,
        start_line=_first_line(root / relative, ecosystem),
        fingerprint_key=f"{RULE_UNWATCHED}:{ecosystem}:{folder}",
    )


def _no_entry(root: Path, config: str, ecosystem: str, manifests: list[str]) -> sarif.Finding:
    """Returns the note for an ecosystem with manifests and no entry, at the file's `updates` key."""
    folders = sorted({_folder_of(relative) for relative in manifests})
    shown = f"/{folders[0]}" if folders[0] else "/"
    return sarif.Finding(
        rule_id=RULE_NO_ENTRY,
        message=(
            f"The Dependabot file has no {ecosystem} entry, so Dependabot updates none of the {len(folders)}"
            f" folder(s) with {ecosystem} manifests, such as {shown}. Add a {ecosystem} entry, unless another"
            " tool updates them."
        ),
        uri=config,
        start_line=_updates_line(root / config),
        level="note",
        fingerprint_key=f"{RULE_NO_ENTRY}:{ecosystem}",
    )


def _updates_line(path: Path) -> int:
    """Returns the line of the `updates` key of a Dependabot file, or 1."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 1
    return next((number for number, line in enumerate(lines, start=1) if line.startswith("updates:")), 1)


def _first_line(path: Path, ecosystem: str) -> int:
    """Returns the line where a ForePass comment above can sit: `<project>` in a pom, else the first content line."""
    if ecosystem == "maven":
        try:
            return maven_pom.read(path).line
        except maven_pom.PomError:
            return 1
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 1
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and stripped != "---":
            return number
    return 1


def _workflows(root: Path, scope: ScanScope) -> list[str]:
    """Returns the workflow files in .github/workflows."""
    folder = root / _WORKFLOWS
    if not folder.is_dir():
        return []
    found = []
    for path in sorted(folder.iterdir()):
        relative = f"{_WORKFLOWS}/{path.name}"
        if path.suffix in (".yml", ".yaml") and path.is_file() and not scope.excludes(relative):
            found.append(relative)
    return found


def _folder_of(relative: str) -> str:
    """Returns the folder of a relative path, or "" for the root."""
    return relative.rsplit("/", 1)[0] if "/" in relative else ""


def _join(items: list[str]) -> str:
    """Joins words with commas and "and"."""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]
