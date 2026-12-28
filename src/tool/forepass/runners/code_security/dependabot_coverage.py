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
- `dependabot-coverage.thinly-watched-ecosystem`, a note: an ecosystem whose
  entries watch under a quarter of its manifest folders, with at least 20
  unwatched. This is one note in place of a warning for each folder. The
  setting `dependabot_thin_coverage = "each"` reports each folder.

It follows Dependabot's own file fetchers, from dependabot-core at commit
f34ccb4 of 19 December 2026. An ecosystem whose manifests another ecosystem's
entry also reads, such as `npm` and `bun`, counts as watched when an entry of
either reaches the folder. It covers these ecosystems:

- `maven`: the `pom.xml` of each named folder, the modules that it lists,
  also in profiles, and their modules in turn. It also watches the parent poms
  of each of those through `<relativePath>`, but not the other modules of a
  parent.
- `docker`: each file of a named folder whose name holds `dockerfile` or
  `containerfile`, in any case. Dependabot does not read subfolders.
- `github-actions`: the workflows in `.github/workflows` when an entry names
  the root folder, and the YAML files of any other folder that an entry names,
  such as `.github/workflows` itself
- `npm` and `bun`: the `package.json` of each named folder, and the packages
  of its workspaces: `workspaces` in `package.json`, as a list or as the
  `packages` and `nohoist` keys, `packages` in `lerna.json`, and `packages` in
  `pnpm-workspace.yaml`. A path dependency, such as `file:../lib`, is fetched
  as a support file, whose dependencies Dependabot does not update, so it is
  not watched. A `package.json` counts as a manifest when `dependencies`,
  `devDependencies`, or `optionalDependencies` holds a package, the sections
  that Dependabot's parser reads.
- `pip` and `uv`: the folder's `pyproject.toml`, `setup.py`, `setup.cfg`,
  `Pipfile`, and requirement files, the requirement files of each folder one
  level down, and the files that a requirement file includes with `-r` or
  `-c`, in turn. A `uv` entry also reads the members of the folder's uv
  workspace. A path dependency is a support file, so it is not watched.
- `nuget`: Dependabot first moves each named folder to the folders of the
  solutions and `.proj` files that hold its projects, in turn. From each such
  folder it reads the solutions, `.proj` files, and project files there, the
  projects that they list, and the projects that those reference with
  `<ProjectReference>`, in turn. A project counts as a manifest when it has a
  `<PackageReference>` or a `packages.config` beside it. A
  `Directory.Packages.props` counts when it has a `<PackageVersion>`, and is
  watched when a watched project sits below it. A reference that names an
  MSBuild property, such as `$(Root)`, cannot be read without MSBuild, so each
  project below that root folder counts as watched.
- `gomod`: the `go.work` of the folder and the `go.mod` of each module that
  its `use` directives name, inside the folder. Without a `go.work`, the
  folder's `go.mod`. A `go.mod` counts as a manifest when it has a `require`
  directive.
- `gradle`: the folder's build and settings files, the build file of each
  subproject that the settings `include`, `buildSrc` and each `includeBuild`
  in turn, the version catalogs of the folder, and its build file's `apply
  from` scripts whose name holds `dependencies`. A settings file that builds
  an `include` argument in code cannot be read without Gradle, so each build
  file below that folder counts as watched.
- `docker-compose`: each file of the folder whose name matches Dependabot's
  pattern, such as `compose.yaml`, `docker-compose.yml`, or
  `docker-compose.prod.yaml`. Dependabot does not read subfolders. A file
  counts as a manifest when a service names an `image`.
- `cargo`: the folder's `Cargo.toml` and the `Cargo.toml` of each member of
  its `[workspace]`, less `exclude`. A workspace with no `members` reads its
  path dependencies instead. Other path dependencies are support files, so
  they are not watched. A `Cargo.toml` counts as a manifest when a
  dependency table lists a crate.

`directories` takes globs, `*` for one folder level and `**` for any depth.
`exclude-paths` leaves files out on purpose, so the check does not report them.

It does not report a manifest in a test fixture folder: one named `fixtures`,
`__fixtures__`, `test-fixtures`, `testdata`, or `snippets`, or a test source
set of Maven or Gradle, such as `src/test`, `src/it`, `src/integTest`, or
`src/testFixtures`. The setting `dependabot_test_fixtures` reports them too.
"""

import json
import os
import tomllib
import posixpath
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from forepass.core import safe_yaml, sarif
from forepass.core.configuration import Configuration
from forepass.runners import base, exclusions
from forepass.runners.code_security import hadolint, maven_pom
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "dependabot-coverage"
RULE_PREFIX = "dependabot-coverage."
RULE_UNWATCHED = RULE_PREFIX + "unwatched-folder"
RULE_NO_ENTRY = RULE_PREFIX + "unwatched-ecosystem"
RULE_THIN = RULE_PREFIX + "thinly-watched-ecosystem"
# An ecosystem is thinly watched when at least this many folders are unwatched and its entries watch under this
# share of its folders. The public runs of #465 placed the cut, which is a judgment: see research step 11.
THIN_MIN_UNWATCHED = 20
THIN_MAX_WATCHED_SHARE = 0.25

_INFO_URI = (
    "https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference"
)
_FILES = (".github/dependabot.yml", ".github/dependabot.yaml")
_MAX_FILE_BYTES = 1024 * 1024
_WORKFLOWS = ".github/workflows"
_MAX_MODULE_DEPTH = 50
_NPM_DEPENDENCY_KEYS = ("dependencies", "devDependencies", "optionalDependencies")
# A requirement file includes another with `-r` or constrains with `-c`, as Dependabot's Python fetcher reads it.
_REQUIREMENT_INCLUDE = re.compile(r"^-[rc]\s?(?P<path>.*\.(?:txt|in))", re.MULTILINE)
# The setup.py keys that Dependabot's setup file parser reads.
_SETUP_PY_KEYS = re.compile(r"(?:install_requires|setup_requires|tests_require)\s*=\s*\[|extras_require\s*=\s*\{")
_SETUP_CFG_KEYS = re.compile(r"^\s*(?:install_requires|setup_requires|tests_require|extras_require)\s*=", re.MULTILINE)
_PYTHON_NAMES = ("pyproject.toml", "setup.py", "setup.cfg", "Pipfile")
# A line of a requirement file that names a package: a name, extras, then a specifier, a marker, a URL, or the end.
_REQUIREMENT_LINE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*(?:[<>=!~]=?|===|@|;|$)")
# The use directives of a go.work, as Dependabot's GoWorkParser reads them: a block, or one path with a dot.
_GO_USE_BLOCK = re.compile(r"^use\s+\(([^)]+)\)", re.MULTILINE)
_GO_USE_LINE = re.compile(r"^use\s+(?!\()(\.[^\s]*)", re.MULTILINE)
_GO_REQUIRE = re.compile(r"^require\b", re.MULTILINE)
# Dependabot's Compose file name pattern, which it searches for anywhere in a name, in any case.
_COMPOSE_NAME = re.compile(r"(docker-)?compose(-\w+)?(?:\.[\w-]+)?\.ya?ml", re.IGNORECASE)
_CARGO_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
_GRADLE_BUILD = ("build.gradle", "build.gradle.kts")
_GRADLE_SETTINGS = ("settings.gradle", "settings.gradle.kts")
# Dependabot's SettingsFileParser: a function call and its arguments, and a projectDir override.
_GRADLE_APPLY_FROM = re.compile(r"""apply(\(| )\s*from(\s+=|:)\s+['"]([^'"]+)['"]""")
_GRADLE_CATALOG_FROM = re.compile(
    r"""\bfrom\s*\(?\s*files\s*\(?\s*(?:layout\s*\.\s*(?:rootDirectory|settingsDirectory)\s*\.\s*file\s*\(\s*)?"""
    r"""(?P<quote>["'])(?P<path>[^"']+)(?P=quote)"""
)
# A dependency that a Gradle build file pins itself: a "group:name:version" string, a map with a version, or a
# plugin with a version. A build file that names only projects and catalog aliases has nothing to update.
_GRADLE_VERSIONED = re.compile(
    r"""["'][\w.\-]+:[\w.\-]+:[^"'\s]+["']"""
    r"""|\bversion\s*[:=]\s*["'][^"']+["']"""
    r"""|\bid\s*[\( ]\s*["'][^"']+["']\s*\)?\s*version\b"""
)
_NUGET_PROJECTS = (".csproj", ".vbproj", ".fsproj")
_XML_MANIFESTS = (".csproj", ".vbproj", ".fsproj", ".props", ".config")
_NUGET_ENTRY_POINTS = (".sln", ".slnx", ".proj")
_NUGET_PROPS = "directory.packages.props"
# A project line of a .sln file: Project("{type}") = "name", "path", "{id}".
_SLN_PROJECT = re.compile(r'^Project\("\{[^}]*\}"\)\s*=\s*"[^"]*"\s*,\s*"([^"]+)"', re.MULTILINE)
_SLNX_PROJECT = re.compile(r"<Project\b[^>]*?\bPath\s*=\s*\"([^\"]+)\"", re.IGNORECASE)
_MSBUILD_ITEM = re.compile(r"<(ProjectFile|ProjectReference)\b[^>]*?\bInclude\s*=\s*\"([^\"]+)\"", re.IGNORECASE)
_PROJECT_REFERENCE = re.compile(r"<ProjectReference\b[^>]*?\bInclude\s*=\s*\"([^\"]+)\"", re.IGNORECASE)
# Test fixture folders: the common names, Go's `testdata`, which the go tool ignores, documentation snippets, and
# the test source sets of Maven and Gradle, such as `src/test`, `src/it`, `src/integTest`, and `src/testFixtures`.
_FIXTURE = re.compile(
    r"(?:^|/)(?:fixtures|__fixtures__|test-fixtures|testdata|snippets|src/(?:it|test|testFixtures|[A-Za-z]+Test))/"
)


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

    def __init__(self, config: Configuration | None = None) -> None:
        """Creates the runner.

        Args:
            config: The resolved configuration, for the setting dependabot_test_fixtures.
        """
        self._config = config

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
            return base.no_input(_skipped(
                "The target has no .github/dependabot.yml, so the Dependabot coverage check did not run."
            ))
        entries = read_entries(root / config)
        if entries is None:
            return _skipped(f"The Dependabot coverage check could not read {config} as a Dependabot file.")
        candidates = {ecosystem.name: ecosystem.find(root, context.scope) for ecosystem in ECOSYSTEMS}
        fixtures = self._config.dependabot_test_fixtures() if self._config else False
        thin = self._config.dependabot_thin_coverage() if self._config else "note"
        findings = check(root, entries, candidates, config, fixtures=fixtures, thin=thin)
        manifests = [
            relative
            for ecosystem in ECOSYSTEMS
            for relative in candidates[ecosystem.name]
            if ecosystem.counts(root / relative)
        ]
        left_out = 0 if fixtures else sum(1 for relative in manifests if _FIXTURE.search(relative))
        message = (
            f"The Dependabot coverage check read {config} and {len(manifests) - left_out} manifest(s) of"
            f" {_join([ecosystem.name for ecosystem in ECOSYSTEMS])}, and reported {len(findings)} finding(s)."
        )
        if left_out:
            message += (
                f" It left out {left_out} manifest(s) in test fixture folders. The setting dependabot_test_fixtures"
                " reports them."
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
        document = safe_yaml.load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("updates"), list):
        return None
    entries = []
    for update in document["updates"]:
        if not isinstance(update, dict) or update.get("package-ecosystem") not in _KNOWN_ENTRIES:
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


def check(
    root: Path,
    entries: list[Entry],
    candidates: dict[str, list[str]],
    config: str,
    fixtures: bool = False,
    thin: str = "note",
) -> list[sarif.Finding]:
    """Returns a finding for each folder whose manifests no entry watches.

    Args:
        root: The target root, resolved.
        entries: The update entries.
        candidates: The files that each ecosystem's fetcher can read, relative to the root, by ecosystem name.
        config: The Dependabot file, relative to the root.
        fixtures: Whether a manifest in a test fixture folder is reported too.
        thin: "note" to report a thinly watched ecosystem as one note, or "each" to report each folder.
    """
    findings = []
    for ecosystem in ECOSYSTEMS:
        files = candidates.get(ecosystem.name, [])
        manifests = [
            relative
            for relative in files
            if (fixtures or not _FIXTURE.search(relative)) and ecosystem.counts(root / relative)
        ]
        own = [entry for entry in entries if entry.ecosystem in ecosystem.entries]
        if not own:
            if manifests:
                findings.append(_no_entry(root, config, ecosystem, manifests))
            continue
        # An entry can name a folder that holds no manifest itself, such as one whose requirement files sit one
        # level down, so each folder above a file can be named.
        folders = {""}
        for relative in files:
            folder = _folder_of(relative)
            while folder and folder not in folders:
                folders.add(folder)
                folder = _folder_of(folder)
        watched: set[str] = set()
        for name in sorted({entry.ecosystem for entry in own}):
            named = {
                folder
                for folder in folders
                for entry in own
                if entry.ecosystem == name and any(_matches(p, folder) for p in entry.patterns)
            }
            watched |= ecosystem.reach(root, named, files, name)
        considered: set[str] = set()
        unwatched: dict[str, str] = {}
        for relative in manifests:
            if _excluded(relative, own):
                continue
            folder = _folder_of(relative)
            considered.add(folder)
            if relative not in watched:
                unwatched.setdefault(folder, relative)
        # A folder is unwatched when any manifest in it is, as the warning for each folder counts it.
        missing = unwatched
        share = (len(considered) - len(missing)) / len(considered) if considered else 1.0
        if thin == "note" and len(missing) >= THIN_MIN_UNWATCHED and share < THIN_MAX_WATCHED_SHARE:
            findings.append(_thin(root, config, ecosystem, len(considered), sorted(missing)))
            continue
        findings.extend(_finding(root, ecosystem, relative, folder) for folder, relative in missing.items())
    return findings


def _maven_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the poms that Dependabot's Maven fetcher reads from the named folders."""
    watched: set[str] = set()
    for folder in sorted(named):
        start = _in(folder, "pom.xml")
        if (root / start).is_file():
            _follow_modules(root, start, watched, 0)
    for relative in sorted(watched):
        _follow_parents(root, relative, watched)
    return watched


def _docker_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the Dockerfiles or Compose files of the named folders. Dependabot does not read subfolders."""
    return {relative for relative in files if _folder_of(relative) in named}


def _actions_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the workflows that an entry reads: `.github/workflows` for the root, else the named folder."""
    return {
        relative
        for relative in files
        if _folder_of(relative) in named or ("" in named and _folder_of(relative) == _WORKFLOWS)
    }


def _npm_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the `package.json` files that Dependabot's npm and bun fetchers read from the named folders.

    Each named folder's `package.json` is read, with the packages of its workspaces. Path dependencies are
    support files, whose dependencies Dependabot does not update, so they are left out.
    """
    present = set(files)
    folders = sorted({_folder_of(relative) for relative in files})
    watched: set[str] = set()
    for folder in sorted(named):
        manifest = _in(folder, "package.json")
        if manifest not in present:
            continue
        watched.add(manifest)
        patterns = _npm_workspaces(root / manifest)
        patterns += _workspace_list(_read_json(root / folder / "lerna.json"))
        patterns += _workspace_list(_read_yaml(root / folder / "pnpm-workspace.yaml"))
        for pattern in patterns:
            for member in _workspace_folders(folder, pattern, folders):
                if _in(member, "package.json") in present:
                    watched.add(_in(member, "package.json"))
    return watched


def _python_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the Python files that Dependabot's pip or uv fetcher reads from the named folders.

    It reads each named folder's files, the requirement files one level down, the files that a requirement file
    includes with `-r` or `-c`, in turn, and, for a `uv` entry, the `pyproject.toml` of each workspace member.
    """
    present = set(files)
    folders = sorted({_folder_of(relative) for relative in files})
    watched: set[str] = set()
    for relative in files:
        folder = _folder_of(relative)
        parent = _folder_of(folder) if folder else None
        if folder in named or (parent in named and _is_requirement_file(relative) and folder != parent):
            watched.add(relative)
    queue = [relative for relative in sorted(watched) if _is_requirement_file(relative)]
    while queue:
        relative = queue.pop()
        text = _read_small(root / relative) or ""
        for match in _REQUIREMENT_INCLUDE.finditer(text):
            target = posixpath.normpath(posixpath.join(_folder_of(relative), match.group("path").strip()))
            if target in present and target not in watched:
                watched.add(target)
                queue.append(target)
    if entry == "uv":
        for folder in sorted(named):
            document = _read_toml(root / _in(folder, "pyproject.toml"))
            # The uv parser drops a member that matches `exclude`, as uv does, so its dependencies are not updated.
            excludes = [_fnmatch(re.sub(r"^\./", "", item).rstrip("/")) for item in _uv_members(document, "exclude")]
            for pattern in _uv_members(document):
                for member in _uv_member_folders(folder, pattern, folders):
                    inside = _below(member, folder) if folder else member
                    if inside is not None and any(regex.fullmatch(inside) for regex in excludes):
                        continue
                    if _in(member, "pyproject.toml") in present:
                        watched.add(_in(member, "pyproject.toml"))
    return watched


def _nuget_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the NuGet files that Dependabot's NuGet discovery reads from the named folders.

    Paths match without regard to case, as Dependabot resolves them on a case-sensitive file system.
    """
    by_lower = {relative.lower(): relative for relative in files}
    # Dependabot maps the children of solutions and `.proj` files only, not a project's own references.
    children = {
        relative: _nuget_children(root, relative, by_lower) for relative in files if _nuget_entry_point(relative)
    }
    parents: dict[str, set[str]] = {}
    for parent, (found, _) in children.items():
        for child in found:
            parents.setdefault(child, set()).add(parent)
    roots: set[str] = set()
    for folder in named:
        here = [relative for relative in files if _folder_of(relative) == folder]
        starts = [relative for relative in here if relative.lower().endswith(_NUGET_PROJECTS)]
        starts = starts or [relative for relative in here if _nuget_entry_point(relative)]
        if not starts:
            roots.add(folder)
        for start in starts:
            roots |= {_folder_of(top) for top in _walk_to_roots(start, parents)}
    watched: set[str] = set()
    open_roots: set[str] = set()
    for folder in sorted(roots):
        queue = [relative for relative in files if _folder_of(relative) == folder and _nuget_entry(relative)]
        seen: set[str] = set()
        while queue:
            current = queue.pop()
            if current in seen:
                continue
            seen.add(current)
            found, unresolved = _nuget_children(root, current, by_lower)
            if unresolved:
                open_roots.add(folder)
            queue.extend(found)
            if current.lower().endswith(_NUGET_PROJECTS):
                watched.add(current)
    for folder in open_roots:
        watched |= {relative for relative in files if _below(relative, folder) is not None or not folder}
    for project in sorted(watched):
        config = by_lower.get(_in(_folder_of(project), "packages.config").lower())
        if config:
            watched.add(config)
        props = _nearest_props(project, by_lower)
        if props:
            watched.add(props)
    return watched


def _go_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the Go files that Dependabot's Go modules fetcher reads from the named folders."""
    present = set(files)
    watched: set[str] = set()
    for folder in sorted(named):
        work = _in(folder, "go.work")
        if work not in present:
            if _in(folder, "go.mod") in present:
                watched.add(_in(folder, "go.mod"))
            continue
        watched.add(work)
        for path in _go_use_paths(_read_small(root / work) or ""):
            clean = posixpath.normpath(path)
            if not path or path.startswith("/") or "\0" in path or clean == ".." or clean.startswith("../"):
                continue
            module = _in(folder, "go.mod") if clean == "." else _in(folder, f"{clean}/go.mod")
            if module in present:
                watched.add(module)
    return watched


def _go_use_paths(text: str) -> list[str]:
    """Returns the paths of a go.work's use directives, with a leading `./` removed."""
    paths: list[str] = []
    for block in _GO_USE_BLOCK.findall(text):
        for line in block.splitlines():
            path = line.split("//")[0].strip()
            if path:
                paths.append(re.sub(r"^\./", "", path))
    paths.extend(re.sub(r"^\./", "", path) for path in _GO_USE_LINE.findall(text))
    return list(dict.fromkeys(paths))


def _gradle_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the Gradle files that Dependabot's Gradle fetcher reads from the named folders."""
    present = set(files)
    watched: set[str] = set()
    for folder in sorted(named):
        first = _first_present(folder, _GRADLE_BUILD, present)
        name = first.rsplit("/", 1)[-1] if first else None
        _gradle_build(root, folder, folder, name, present, watched, set())
    return watched


def _gradle_build(
    root: Path,
    folder: str,
    job: str,
    build_name: str | None,
    present: set[str],
    watched: set[str],
    visited: set[str],
) -> None:
    """Adds the files of one Gradle build and its included builds, as Dependabot's `all_buildfiles_in_build`."""
    if folder in visited:
        return
    visited.add(folder)
    build = _first_present(folder, _GRADLE_BUILD, present)
    settings = _first_present(folder, _GRADLE_SETTINGS, present)
    watched.update(path for path in (build, settings) if path)
    text = _gradle_code(_read_small(root / settings) or "") if settings else ""
    if folder == job:
        catalogs = [_in(folder, "gradle/libs.versions.toml")]
        for match in _GRADLE_CATALOG_FROM.finditer(_read_small(root / settings) or "" if settings else ""):
            path = re.sub(r"\A\$(?:\{(?:rootDir|settingsDir)\}|rootDir|settingsDir)/", "", match.group("path"))
            if "$" not in path:
                catalogs.append(posixpath.normpath(_in(folder, path)))
        watched.update(path for path in catalogs if path in present)
    open_build = False
    for argument in _gradle_calls(text, "include"):
        if not re.search(r"[\"']", argument) or "$" in argument:
            open_build = True
            continue
        project = argument.strip().strip("\"'").strip()
        override = re.search(
            r"['\"]" + re.escape(":" + project.lstrip(":")) + r"['\"].*dir\s*=.*['\"](?P<path>.*?)['\"]",
            text,
            re.IGNORECASE,
        )
        path = override.group("path").lstrip("/") if override else project.replace(":", "/").lstrip("/")
        sub = posixpath.normpath(_in(folder, path))
        names = (build_name,) if build_name else _GRADLE_BUILD
        found = _first_present(sub, names, present)
        if found:
            watched.add(found)
    if open_build:
        watched.update(
            relative
            for relative in present
            if relative.rsplit("/", 1)[-1] in _GRADLE_BUILD and _inside(relative, folder)
        )
    if build:
        for path in (match[2] for match in _GRADLE_APPLY_FROM.findall(_read_small(root / build) or "")):
            if "://" in path or "dependencies" not in path or (path.count(".") > 2 and "/" not in path):
                continue
            script = posixpath.normpath(_in(folder, path.replace("$rootDir", ".")))
            if script in present:
                watched.add(script)
    included = [_in(folder, "buildSrc")] if (root / folder / "buildSrc").is_dir() else []
    included += [
        posixpath.normpath(_in(folder, argument.strip().strip("\"'").strip()))
        for argument in _gradle_calls(text, "includeBuild")
    ]
    for build_folder in included:
        _gradle_build(root, build_folder, job, build_name, present, watched, visited)


def _gradle_code(text: str) -> str:
    """Returns a settings file without its comments, as Dependabot's settings parser strips them."""
    text = re.sub(r"(?<=\s)//.*$|^//.*$", "\n", text, flags=re.MULTILINE)
    return re.sub(r"(?:(?<=\s)|^)/\*.*?\*/", "", text, flags=re.DOTALL)


def _gradle_calls(text: str, function: str) -> list[str]:
    """Returns the comma-separated arguments of each call of a settings function, as Dependabot reads them."""
    pattern = re.compile(
        r"(?:^|\s)" + re.escape(function) + r"(?:\s*\(|\s)(?P<args>\s*[^\s,\)]+(?:,\s*[^\s,\)]+)*)", re.MULTILINE
    )
    return [argument for match in pattern.finditer(text) for argument in match.group("args").split(",")]


def _first_present(folder: str, names: tuple[str, ...], present: set[str]) -> str | None:
    """Returns the first of these file names that exists in a folder."""
    return next((_in(folder, name) for name in names if _in(folder, name) in present), None)


def _inside(relative: str, folder: str) -> bool:
    """Returns whether a path lies in a folder or below it."""
    return not folder or relative.startswith(folder + "/")


def _gradle_candidate(relative: str) -> bool:
    """Returns whether a file is one that Dependabot's Gradle fetcher reads."""
    name = relative.rsplit("/", 1)[-1]
    if name in _GRADLE_BUILD + _GRADLE_SETTINGS or name.endswith(".versions.toml"):
        return True
    return name.endswith((".gradle", ".gradle.kts")) and "dependencies" in name


def _gradle_counts(path: Path) -> bool:
    """Returns whether a Gradle file pins a dependency or a plugin version, or a catalog lists an entry."""
    name = path.name
    if name in _GRADLE_SETTINGS:
        return False
    if name.endswith(".versions.toml"):
        document = _read_toml(path)
        return isinstance(document, dict) and any(
            isinstance(document.get(key), dict) and document[key] for key in ("libraries", "plugins")
        )
    return bool(_GRADLE_VERSIONED.search(_read_small(path) or ""))


def _cargo_reach(root: Path, named: set[str], files: list[str], entry: str) -> set[str]:
    """Returns the `Cargo.toml` files that Dependabot's cargo fetcher reads, and does not mark as support files."""
    present = set(files)
    folders = sorted({_folder_of(relative) for relative in files})
    watched: set[str] = set()
    for folder in sorted(named):
        manifest = _in(folder, "Cargo.toml")
        if manifest not in present:
            continue
        watched.add(manifest)
        document = _read_toml(root / manifest)
        workspace = document.get("workspace") if isinstance(document, dict) else None
        if not isinstance(workspace, dict):
            continue
        if "members" not in workspace:
            members = _cargo_path_dependencies(document)
        else:
            members = []
            for pattern in [item for item in workspace.get("members") or [] if isinstance(item, str)]:
                members += _cargo_members(folder, pattern, folders) if "*" in pattern else [pattern]
            excluded = {posixpath.normpath(item) for item in workspace.get("exclude") or [] if isinstance(item, str)}
            members = [member for member in members if posixpath.normpath(member) not in excluded]
        for member in members:
            target = posixpath.normpath(_in(folder, f"{member}/Cargo.toml"))
            if target in present:
                watched.add(target)
    return watched


def _cargo_members(folder: str, pattern: str, folders: list[str]) -> list[str]:
    """Expands a workspace member glob as Dependabot does: the folders one level under its base, by fnmatch.

    Dependabot calls `File.fnmatch` without `FNM_PATHNAME`, so `*` also matches `/`.
    """
    pattern = posixpath.normpath(pattern)
    base = re.sub(r"(?<=/)[^/]*$", "", pattern.split("*")[0]).rstrip("/")
    regex = re.compile(
        "".join("[^\0]*" if char == "*" else "." if char == "?" else re.escape(char) for char in pattern)
    )
    found = []
    for candidate in folders:
        inside = _below(candidate, folder) if folder else candidate
        if inside is None or _folder_of(inside) != base or not regex.fullmatch(inside):
            continue
        found.append(inside)
    return found


def _cargo_tables(document: dict) -> list[dict]:
    """Returns a manifest's dependency tables: its own, each target's, and `[workspace.dependencies]`."""
    tables = [document.get(name) for name in _CARGO_TABLES]
    workspace = document.get("workspace")
    if isinstance(workspace, dict):
        tables.append(workspace.get("dependencies"))
    targets = document.get("target")
    for target in targets.values() if isinstance(targets, dict) else []:
        if isinstance(target, dict):
            tables += [target.get(name) for name in _CARGO_TABLES]
    return [table for table in tables if isinstance(table, dict)]


def _cargo_path_dependencies(document: dict) -> list[str]:
    """Returns the `path` of each dependency in a manifest's dependency tables, as the cargo fetcher reads them."""
    return [
        details["path"]
        for table in _cargo_tables(document)
        for details in table.values()
        if isinstance(details, dict) and isinstance(details.get("path"), str)
    ]


def _cargo_counts(path: Path) -> bool:
    """Returns whether a `Cargo.toml` lists a crate in a dependency table, also of a target or the workspace."""
    document = _read_toml(path)
    return isinstance(document, dict) and any(_cargo_tables(document))


def _compose_counts(path: Path) -> bool:
    """Returns whether a Compose file has a service with an `image`, which Dependabot's Compose parser reads."""
    document = _read_yaml(path)
    services = document.get("services") if isinstance(document, dict) else None
    return isinstance(services, dict) and any(
        isinstance(service, dict) and isinstance(service.get("image"), str) for service in services.values()
    )


def _go_counts(path: Path) -> bool:
    """Returns whether a `go.mod` has a `require` directive. A `go.work` holds no dependency itself."""
    return path.name == "go.mod" and bool(_GO_REQUIRE.search(_read_small(path) or ""))


def _nuget_entry(relative: str) -> bool:
    """Returns whether a file is a solution, a `.proj` file, or a project, whose references the check follows."""
    return relative.lower().endswith(_NUGET_ENTRY_POINTS + _NUGET_PROJECTS)


def _nuget_entry_point(relative: str) -> bool:
    """Returns whether a file is a solution or a `.proj` file, and not a project such as a `.csproj`."""
    lower = relative.lower()
    return lower.endswith(_NUGET_ENTRY_POINTS) and not lower.endswith(_NUGET_PROJECTS)


def _nuget_children(root: Path, relative: str, by_lower: dict[str, str]) -> tuple[list[str], bool]:
    """Returns the files that a solution, `.proj` file, or project lists, and whether one could not be resolved.

    A solution lists its projects. A `.proj` file lists `ProjectFile` and `ProjectReference` items. A project
    lists its `ProjectReference` items. A path with an MSBuild property cannot be resolved without MSBuild.
    """
    text = _read_small(root / relative) or ""
    lower = relative.lower()
    if lower.endswith(".sln"):
        paths = _SLN_PROJECT.findall(text)
    elif lower.endswith(".slnx"):
        paths = _SLNX_PROJECT.findall(text)
    elif lower.endswith(".proj") and not lower.endswith(_NUGET_PROJECTS):
        paths = [item for _, include in _MSBUILD_ITEM.findall(text) for item in include.split(";")]
    else:
        paths = [item for include in _PROJECT_REFERENCE.findall(text) for item in include.split(";")]
    found: list[str] = []
    unresolved = False
    folder = _folder_of(relative)
    for path in paths:
        path = path.strip().replace("\\", "/")
        if not path:
            continue
        if "$(" in path or "@(" in path:
            unresolved = True
            continue
        joined = posixpath.normpath(posixpath.join(folder, path) if folder else path)
        if "*" in joined:
            regex = _fnmatch(joined.replace("**/", "\0").replace("\0", "**/"))
            found.extend(by_lower[key] for key in by_lower if regex.fullmatch(by_lower[key]))
        elif joined.lower() in by_lower:
            found.append(by_lower[joined.lower()])
    return found, unresolved


def _walk_to_roots(start: str, parents: dict[str, set[str]]) -> set[str]:
    """Returns the files at the top of a file's chain of parents, or the file itself when it has none."""
    roots: set[str] = set()
    seen: set[str] = set()
    queue = [start]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        above = parents.get(current)
        if above:
            queue.extend(above)
        else:
            roots.add(current)
    return roots


def _nearest_props(project: str, by_lower: dict[str, str]) -> str | None:
    """Returns the `Directory.Packages.props` that MSBuild imports for a project: the nearest one above it."""
    folder = _folder_of(project)
    while True:
        found = by_lower.get(_in(folder, _NUGET_PROPS))
        if found:
            return found
        if not folder:
            return None
        folder = _folder_of(folder)


def _nuget_candidate(relative: str) -> bool:
    """Returns whether a file is one that NuGet discovery reads."""
    lower = relative.lower()
    name = lower.rsplit("/", 1)[-1]
    return lower.endswith(_NUGET_ENTRY_POINTS + _NUGET_PROJECTS) or name in ("packages.config", _NUGET_PROPS)


def _nuget_counts(path: Path) -> bool:
    """Returns whether a NuGet file names a package: a project or `packages.config`, or central package versions."""
    lower = path.name.lower()
    text = _read_small(path) or ""
    if lower.endswith(_NUGET_PROJECTS):
        return "<packagereference" in text.lower() or (path.parent / "packages.config").is_file()
    if lower == _NUGET_PROPS:
        return "<packageversion" in text.lower()
    return False


def _uv_members(document: object, key: str = "members") -> list[str]:
    """Returns the `members`, or another list, of a pyproject's `[tool.uv.workspace]`."""
    tool = document.get("tool") if isinstance(document, dict) else None
    uv = tool.get("uv") if isinstance(tool, dict) else None
    workspace = uv.get("workspace") if isinstance(uv, dict) else None
    members = workspace.get(key) if isinstance(workspace, dict) else None
    return [item for item in members if isinstance(item, str)] if isinstance(members, list) else []


def _uv_member_folders(folder: str, pattern: str, folders: list[str]) -> list[str]:
    """Returns the folders that a uv workspace member pattern names, as Dependabot's uv fetcher expands it.

    A pattern without `*` names one folder. A glob matches with `File.fnmatch` and `FNM_PATHNAME` against the
    folders one level under the part of the pattern before its first `*`.
    """
    pattern = re.sub(r"^\./", "", pattern.strip())
    if not pattern:
        return []
    if "*" not in pattern:
        target = posixpath.normpath(posixpath.join(folder, pattern)) if folder else posixpath.normpath(pattern)
        return [] if target == ".." or target.startswith("../") else [target]
    base = re.sub(r"(?<=/)[^/]*$", "", pattern.split("*")[0]).rstrip("/")
    regex = _fnmatch(pattern)
    found = []
    for candidate in folders:
        inside = _below(candidate, folder)
        if inside is None or _folder_of(inside) != base or not regex.fullmatch(inside):
            continue
        found.append(candidate)
    return found


def _is_requirement_file(relative: str) -> bool:
    """Returns whether a file is a requirement file by its path, as Dependabot's Python fetcher accepts it.

    Dependabot accepts a `.txt` or `.in` file whose path holds "requirements", such as `requirements/base.txt`.
    It also accepts one whose every line parses as a requirement, which this check leaves to an include.
    """
    return relative.endswith((".txt", ".in")) and "requirements" in relative


def _python_candidate(relative: str) -> bool:
    """Returns whether a file is one that Dependabot's Python fetchers read."""
    return relative.rsplit("/", 1)[-1] in _PYTHON_NAMES or _is_requirement_file(relative)


def _python_counts(path: Path) -> bool:
    """Returns whether a Python manifest lists a dependency in a part that Dependabot's parser reads."""
    name = path.name
    if name.endswith((".txt", ".in")):
        text = _read_small(path) or ""
        return any(_REQUIREMENT_LINE.match(line.strip()) for line in text.splitlines() if line.strip())
    if name == "setup.py":
        return bool(_SETUP_PY_KEYS.search(_read_small(path) or ""))
    if name == "setup.cfg":
        return bool(_SETUP_CFG_KEYS.search(_read_small(path) or ""))
    document = _read_toml(path)
    if not isinstance(document, dict):
        return False
    if name == "Pipfile":
        return any(isinstance(document.get(key), dict) and document[key] for key in ("packages", "dev-packages"))
    project = document.get("project") if isinstance(document.get("project"), dict) else {}
    if project.get("dependencies") or project.get("optional-dependencies") or document.get("dependency-groups"):
        return True
    tool = document.get("tool") if isinstance(document.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    sections = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    groups = poetry.get("group") if isinstance(poetry.get("group"), dict) else {}
    sections += [group.get("dependencies") for group in groups.values() if isinstance(group, dict)]
    return any(isinstance(section, dict) and set(section) - {"python"} for section in sections)


def _read_toml(path: Path) -> object:
    """Returns a TOML file's content, or None when it is absent, too large, or not TOML."""
    text = _read_small(path)
    if text is None:
        return None
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        return None


def _npm_workspaces(path: Path) -> list[str]:
    """Returns the workspace patterns of a `package.json`: a list, or the `packages` and `nohoist` keys."""
    document = _read_json(path)
    value = document.get("workspaces") if isinstance(document, dict) else None
    if isinstance(value, dict):
        found: list[str] = []
        for key in ("packages", "nohoist"):
            items = value.get(key)
            if isinstance(items, list):
                found.extend(item for item in items if isinstance(item, str))
        return found
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _workspace_list(document: object) -> list[str]:
    """Returns the `packages` of a `lerna.json` or a `pnpm-workspace.yaml`, as Dependabot reads them."""
    if not isinstance(document, dict):
        return []
    value = document.get("packages")
    if isinstance(value, dict):
        items = [
            item for key in ("packages", "nohoist") if isinstance(value.get(key), list) for item in value[key]
        ]
    elif isinstance(value, list):
        items = value
    else:
        return []
    return [item for item in items if isinstance(item, str)]


def _workspace_folders(folder: str, pattern: str, folders: list[str]) -> list[str]:
    """Returns the folders that a workspace pattern names, relative to the target root.

    It follows Dependabot's npm fetcher. A pattern without `*` names one folder. A glob matches as Ruby's
    `File.fnmatch` with `FNM_PATHNAME`, a trailing `**` matches each folder below, and Yarn's `!(name)` leaves
    names out. A negated pattern, such as `!**/test`, names nothing.
    """
    pattern = re.sub(r"^\./", "", pattern.strip())
    if not pattern or pattern.startswith("!"):
        return []
    ignored = re.sub(r"!\(([^)]*)\)", r"\1", pattern) if re.search(r"!\([^)]*\)", pattern) else None
    if "*" not in pattern and ignored is None:
        target = posixpath.normpath(posixpath.join(folder, pattern)) if folder else posixpath.normpath(pattern)
        return [] if target == ".." or target.startswith("../") else [target]
    glob = re.sub(r"!\([^)]*\)", "*", pattern)
    if glob.endswith("**"):
        glob += "/*"
    regex = _fnmatch(glob)
    skip = _fnmatch(ignored) if ignored else None
    found = []
    for candidate in folders:
        inside = _below(candidate, folder)
        if inside is None or not regex.fullmatch(inside) or (skip is not None and skip.fullmatch(inside)):
            continue
        found.append(candidate)
    return found


def _fnmatch(glob: str) -> re.Pattern[str]:
    """Translates a glob as Ruby's `File.fnmatch` with `FNM_PATHNAME` reads it.

    `**/` matches any number of folders, `*` and `?` match within one name, and neither matches a leading dot.
    """
    parts = []
    index = 0
    start = True
    while index < len(glob):
        if glob.startswith("**/", index) and start:
            parts.append(r"(?:(?!\.)[^/]*/)*")
            index += 3
            continue
        char = glob[index]
        if char == "*":
            while index + 1 < len(glob) and glob[index + 1] == "*":
                index += 1
            parts.append(r"(?!\.)[^/]*" if start else "[^/]*")
        elif char == "?":
            parts.append(r"(?!\.)[^/]" if start else "[^/]")
        else:
            parts.append(re.escape(char))
        start = char == "/"
        index += 1
    return re.compile("".join(parts))


def _below(candidate: str, folder: str) -> str | None:
    """Returns a folder's path below another, or None when it is not below it."""
    if not folder:
        return candidate or None
    return candidate[len(folder) + 1:] if candidate.startswith(folder + "/") else None


def _npm_counts(path: Path) -> bool:
    """Returns whether a `package.json` lists a package in a section that Dependabot's parser reads."""
    document = _read_json(path)
    return isinstance(document, dict) and any(
        isinstance(document.get(key), dict) and document[key] for key in _NPM_DEPENDENCY_KEYS
    )


def _read_json(path: Path) -> object:
    """Returns a JSON file's content, or None when it is absent, too large, or not JSON."""
    text = _read_small(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _read_yaml(path: Path) -> object:
    """Returns a YAML file's content, or None when it is absent, too large, or not YAML."""
    text = _read_small(path)
    if text is None:
        return None
    try:
        return safe_yaml.load(text)
    except (yaml.YAMLError, RecursionError):
        return None


def _read_small(path: Path) -> str | None:
    """Returns a file's text, or None when it is absent, a link, or over the size limit."""
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _named_files(*names: str) -> Callable[[Path, ScanScope], list[str]]:
    """Returns a finder for the files with one of these names, outside the folders that ForePass leaves out."""
    wanted = frozenset(names)
    return _files_where(lambda relative: relative.rsplit("/", 1)[-1] in wanted)


def _files_where(accept: Callable[[str], bool]) -> Callable[[Path, ScanScope], list[str]]:
    """Returns a finder for the files whose relative path passes a test, outside the folders that ForePass skips."""

    def find(root: Path, scope: ScanScope) -> list[str]:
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
                if not accept(relative):
                    continue
                path = Path(directory) / name
                if not scope.excludes(relative) and path.is_file() and not path.is_symlink():
                    found.append(relative)
        return sorted(found)

    return find


def _always(path: Path) -> bool:
    """Counts each file as a manifest."""
    return True


def _in(folder: str, name: str) -> str:
    """Returns a file's path in a folder, relative to the target root."""
    return f"{folder}/{name}" if folder else name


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


def _finding(root: Path, ecosystem: "Ecosystem", relative: str, folder: str) -> sarif.Finding:
    """Returns the finding of one unwatched folder, at the first content line of its first manifest."""
    shown = f"/{folder}" if folder else "/"
    names = _join(list(ecosystem.entries), "or")
    return sarif.Finding(
        rule_id=RULE_UNWATCHED,
        message=(
            f"No {names} entry of the Dependabot file watches {shown}, which holds {relative}. Dependabot"
            f" opens no update pull request for it, so its dependencies can fall behind. Add the folder to a"
            f" {ecosystem.name} entry, or leave it out with exclude-paths."
        ),
        uri=relative,
        start_line=_first_line(root / relative, ecosystem.name),
        fingerprint_key=f"{RULE_UNWATCHED}:{ecosystem.name}:{folder}",
    )


def _no_entry(root: Path, config: str, ecosystem: "Ecosystem", manifests: list[str]) -> sarif.Finding:
    """Returns the note for an ecosystem with manifests and no entry, at the file's `updates` key."""
    folders = sorted({_folder_of(relative) for relative in manifests})
    shown = f"/{folders[0]}" if folders[0] else "/"
    names = _join(list(ecosystem.entries), "or")
    return sarif.Finding(
        rule_id=RULE_NO_ENTRY,
        message=(
            f"The Dependabot file has no {names} entry, so Dependabot updates none of the {len(folders)}"
            f" folder(s) with {ecosystem.name} manifests, such as {shown}. Add a {ecosystem.name} entry, unless"
            " another tool updates them."
        ),
        uri=config,
        start_line=_updates_line(root / config),
        level="note",
        fingerprint_key=f"{RULE_NO_ENTRY}:{ecosystem.name}",
    )


def _thin(root: Path, config: str, ecosystem: "Ecosystem", total: int, missing: list[str]) -> sarif.Finding:
    """Returns the note for an ecosystem whose entries watch only a small share of its folders.

    The fingerprint holds only the rule and the ecosystem, so the note stays the same finding when a folder is
    added or removed.
    """
    names = _join(list(ecosystem.entries), "or")
    shown = _join([f"/{folder}" if folder else "/" for folder in missing[:3]])
    return sarif.Finding(
        rule_id=RULE_THIN,
        message=(
            f"The {names} entries of the Dependabot file watch {total - len(missing)} of the {total} folder(s) with"
            f" {ecosystem.name} manifests. The other {len(missing)}, such as {shown}, get no update pull request."
            " With so few folders watched, this is one note in place of a warning for each folder. Add the folders"
            " to the directories of an entry, or suppress this note if another tool updates them. The setting"
            ' dependabot_thin_coverage = "each" reports each folder.'
        ),
        uri=config,
        start_line=_updates_line(root / config),
        level="note",
        fingerprint_key=f"{RULE_THIN}:{ecosystem.name}",
    )


def _updates_line(path: Path) -> int:
    """Returns the line of the `updates` key of a Dependabot file, or 1."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 1
    return next((number for number, line in enumerate(lines, start=1) if line.startswith("updates:")), 1)


def _first_line(path: Path, ecosystem: str) -> int:
    """Returns the line where a ForePass comment above can sit: the root element of an XML file, else the first
    content line."""
    if ecosystem == "maven":
        try:
            return maven_pom.read(path).line
        except maven_pom.PomError:
            return 1
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 1
    if path.name.lower().endswith(_XML_MANIFESTS):
        # The root element, so a comment can sit between the XML declaration and it.
        for number, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("<") and not stripped.startswith(("<?", "<!")):
                return number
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


def _join(items: list[str], word: str = "and") -> str:
    """Joins words with commas and a last "and" or "or"."""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + f" {word} " + items[-1]


@dataclass(frozen=True)
class Ecosystem:
    """One kind of manifest, and how Dependabot's fetcher reaches it.

    Attributes:
        name: The package-ecosystem name that the messages use.
        entries: The package-ecosystem names whose entries read these manifests.
        find: Returns the files that the fetcher can read, relative to the target root.
        counts: Says whether a file holds dependencies to update, so that an unwatched one is a finding.
        reach: Returns the files that the entries of one package-ecosystem name read, from the target root, the
            folders that they name, the ecosystem's files, and that name.
    """

    name: str
    entries: tuple[str, ...]
    find: Callable[[Path, ScanScope], list[str]]
    counts: Callable[[Path], bool]
    reach: Callable[[Path, set[str], list[str], str], set[str]]


ECOSYSTEMS: tuple[Ecosystem, ...] = (
    Ecosystem("maven", ("maven",), maven_pom.pom_files, _always, _maven_reach),
    Ecosystem("docker", ("docker",), hadolint.dockerfiles, _always, _docker_reach),
    Ecosystem("github-actions", ("github-actions",), _workflows, _always, _actions_reach),
    Ecosystem("npm", ("npm", "bun"), _named_files("package.json"), _npm_counts, _npm_reach),
    Ecosystem("pip", ("pip", "uv"), _files_where(_python_candidate), _python_counts, _python_reach),
    Ecosystem("nuget", ("nuget",), _files_where(_nuget_candidate), _nuget_counts, _nuget_reach),
    Ecosystem("gomod", ("gomod",), _named_files("go.mod", "go.work"), _go_counts, _go_reach),
    Ecosystem("gradle", ("gradle",), _files_where(_gradle_candidate), _gradle_counts, _gradle_reach),
    Ecosystem(
        "docker-compose",
        ("docker-compose",),
        _files_where(lambda relative: bool(_COMPOSE_NAME.search(relative.rsplit("/", 1)[-1]))),
        _compose_counts,
        _docker_reach,
    ),
    Ecosystem("cargo", ("cargo",), _named_files("Cargo.toml"), _cargo_counts, _cargo_reach),
)
_KNOWN_ENTRIES = frozenset(name for ecosystem in ECOSYSTEMS for name in ecosystem.entries)
