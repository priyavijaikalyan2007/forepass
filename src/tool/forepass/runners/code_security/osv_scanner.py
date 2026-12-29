# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6f7a2a20-a2a1-4dc1-a6a9-b674c56a9b2e
# Created: 2026

# COMPONENT: ForePassOsvScanner
# PURPOSE: Runs osv-scanner 2.7.1 on copies of the target's dependency files, for row T02-01: a dependency with a
#   known vulnerability. A Maven module that the Java build resolved also gets its exact coordinates scanned.
# RELATES: [[ForePassJavaBuild]], [[ForePassMavenBuildCheck]]
# FLOW: dependency files -> ecosystems -> database download from seed files, with the grant -> scratch copies,
#   sanitized osv-scanner.toml, resolved coordinates -> scan with no network -> findings
# SECURITY: The container with the network sees only seed files that ForePass writes, one package per ecosystem, so
#   nothing of the target leaves the machine. The scan container sees only copies of the dependency files, with no
#   network.

"""The osv-scanner runner, for row T02-01.

ForePass runs osv-scanner 2.7.1, from the self-built image `forepass/osv-scanner:2.7.1`, on copies of the target's
dependency files: lock files, such as `package-lock.json` and `Cargo.lock`, and manifests, such as `pom.xml`. The
user chose on 23 December 2026 that the OSV database downloads only with the grant `[network] osv = "download"` in
the target's `forepass.toml`. Without it, the runner skips.

Each run has two steps, each in a hardened container:

1. With the grant and the network, osv-scanner downloads the database of each ecosystem that the target uses, into
   `osv-db/` of the output folder. Its container sees only seed files that ForePass writes, one well-known package
   per ecosystem, so no name or version of the target leaves the machine. osv-scanner fetches each database from
   `osv-vulnerabilities.storage.googleapis.com`, and fetches it again only when the server's CRC32C hash differs.
2. With no network, osv-scanner scans copies of the target's dependency files against that database.

OSV publishes no database for ConanCenter, so a `conan.lock` is named as not checked.

Offline, osv-scanner reads only the direct dependencies of a `pom.xml`, and drops one whose version a BOM manages.
So for each Maven module that the Java build resolved, the runner writes the versions that the build
listed, transitive ones included, to a `gradle.lockfile` that osv-scanner reads. A finding of those versions names
the module's `pom.xml`, and its scope when that is not `compile`.

Per decision D36, an `osv-scanner.toml` of the target keeps `GoVersionOverride` and `ScanGoModVersion`, which
describe the target. `IgnoredVulns` and `PackageOverrides` hide findings, so the copy omits them, and the note names
each file that set them.
"""

import datetime as dt
import json
import os
import re
import shutil
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions, tool_settings
from forepass.runners.code_security import gradle_build, java_build, maven_pom
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "osv-scanner"
RULE = "osv-scanner.vulnerable-dependency"
ROW = "T02-01"
NETWORK_GRANT = "osv"
DATABASE_FOLDER = "osv-db"
RESOLVED_FOLDER = "forepass-resolved"

_INFO_URI = "https://google.github.io/osv-scanner/"
_SCAN = "/scan"
_CACHE = "/cache"
_TIMEOUT_SECONDS = 1800.0
_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_SUMMARY = 200
_HIGH_SEVERITY = 7.0
_EXIT_FOUND = 1
_EXIT_NO_PACKAGES = 128
_CONFIG_NAME = tool_settings.OSV_SCANNER_NAMES[0]
_EXIT_NO_DATABASE = 127
_UNIT = "forepass/unit"
_ISSUE = "forepass/issue"
# osv-scanner's stderr line for an ecosystem whose database it could not load, and for a file it could not read.
# An ecosystem name is plain, such as Maven or crates.io, so the pattern takes no other text of the tool (#513).
_DATABASE_FAILED = re.compile(r"could not load db for (?P<ecosystem>[A-Za-z][A-Za-z0-9.:_-]{0,40}) ecosystem")
_UNPARSED = re.compile(r"Error during extraction: \(extracting as [^)]*\) (?P<path>scan/[^:\n]+): ")
_IMAGE_MISSING_MARKERS = ("unable to find image", "no such image", "manifest unknown", "pull access denied",
                          "image not known")
# The dependency files that osv-scanner 2.7.1 reads in a source scan, from its supported_languages_and_lockfiles.md,
# with the OSV ecosystem of each.
ECOSYSTEMS = {
    "package_config.json": "Pub", "pubspec.lock": "Pub", "mix.lock": "Hex", "go.mod": "Go",
    "cabal.project.freeze": "Hackage", "stack.yaml.lock": "Hackage", "buildscript-gradle.lockfile": "Maven",
    "gradle.lockfile": "Maven", "verification-metadata.xml": "Maven", "pom.xml": "Maven", "bun.lock": "npm",
    "package-lock.json": "npm", "pnpm-lock.yaml": "npm", "yarn.lock": "npm", "packages.config": "NuGet",
    "packages.lock.json": "NuGet", "composer.lock": "Packagist", "Pipfile.lock": "PyPI", "poetry.lock": "PyPI",
    "requirements.txt": "PyPI", "pdm.lock": "PyPI", "pylock.toml": "PyPI", "uv.lock": "PyPI", "renv.lock": "CRAN",
    "Gemfile.lock": "RubyGems", "gems.locked": "RubyGems", "Cargo.lock": "crates.io",
}
# A dependency file that osv-scanner reads, but for whose ecosystem OSV publishes no database.
NO_DATABASE = frozenset({"conan.lock"})
_DEPS_JSON = re.compile(r".+\.deps\.json$")
# One seed file per ecosystem, each naming one well-known package, so osv-scanner downloads that ecosystem's database.
# On 24 December 2026, osv-scanner 2.7.1 downloaded each ecosystem's database from these files.
SEEDS = {
    "Maven": ("gradle.lockfile", "junit:junit:4.13.2=compileClasspath\n"),
    "npm": ("package-lock.json", '{"name":"seed","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":'
            '{"":{"name":"seed","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.21"}}}\n'),
    "PyPI": ("requirements.txt", "pip==23.0\n"),
    "Go": ("go.mod", "module seed\n\ngo 1.21\n\nrequire golang.org/x/text v0.14.0\n"),
    "crates.io": ("Cargo.lock", 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
                  'source = "registry+https://github.com/rust-lang/crates.io-index"\n'),
    "RubyGems": ("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.0)\n\nPLATFORMS\n"
                 "  ruby\n\nDEPENDENCIES\n  rake\n"),
    "Packagist": ("composer.lock", '{"packages":[{"name":"monolog/monolog","version":"2.0.0"}],"packages-dev":[]}\n'),
    "NuGet": ("packages.lock.json", '{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct",'
              '"requested":"[13.0.1, )","resolved":"13.0.1"}}}}\n'),
    "Pub": ("pubspec.lock", 'packages:\n  http:\n    dependency: "direct main"\n    description:\n      name: http\n'
            '      url: "https://pub.dev"\n    source: hosted\n    version: "1.0.0"\nsdks:\n'
            '  dart: ">=3.0.0 <4.0.0"\n'),
    "Hex": ("mix.lock", '%{\n  "plug": {:hex, :plug, "1.14.0", '
            '"b6d22ea4c3b59d60b9a2d1e7f5e8c1b9a0f3c4d5e6f7a8b9c0d1e2f3a4b5c6d7", [:mix], [], "hexpm", '
            '"e4d5c6b7a8f9e0d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5a6f7e8d9c0b1a2f3e4d5"},\n}\n'),
    "Hackage": ("cabal.project.freeze", "constraints: any.aeson ==2.0.0.0\n"),
    "CRAN": ("renv.lock", '{"R":{"Version":"4.2.0","Repositories":[{"Name":"CRAN",'
             '"URL":"https://cran.r-project.org"}]},"Packages":{"jsonlite":{"Package":"jsonlite",'
             '"Version":"1.8.0","Source":"Repository","Repository":"CRAN"}}}\n'),
}


@dataclass(frozen=True)
class Prepared:
    """The copies that the containers scan.

    Attributes:
        files: The target-relative path of each copied dependency file.
        resolved: For each resolved Maven module, its folder, with "" for the root.
        hidden: Each `osv-scanner.toml` whose keys that hide findings the copy omits.
        unreadable: Each `osv-scanner.toml` that ForePass could not read, so the copy omits it.
        skipped: Each dependency file over the size limit, which was not copied.
        no_database: Each dependency file of an ecosystem that OSV has no database for, which was not copied.
        built: The folder of each Maven project whose dependencies the Java build read, by its list or by the
            classpath of a compiled module.
        failed: The folder of each Maven module that the Java build could not compile.
        unlisted: The folder of each resolved module whose scopes the build did not list, so its coordinates come
            from its classpath.
        scopes: For each module folder, the Maven scope of each group:artifact:version that the build listed.
        own: The group:artifact:version of each Maven module of the target itself.
        build_files: For each module folder that the build read, the build file that its findings name.
        gradle_unread: Each Gradle settings file and build file of a Gradle build that the Java build did not read.
        partial: The folder of each module whose classpaths the Java build could not all resolve.
    """

    files: tuple[str, ...]
    resolved: tuple[str, ...]
    hidden: tuple[str, ...]
    unreadable: tuple[str, ...]
    skipped: tuple[str, ...]
    no_database: tuple[str, ...] = ()
    built: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    unlisted: tuple[str, ...] = ()
    scopes: dict[str, dict[str, str]] = field(default_factory=dict)
    own: frozenset[str] = frozenset()
    build_files: dict[str, str] = field(default_factory=dict)
    gradle_unread: tuple[str, ...] = ()
    partial: tuple[str, ...] = ()


def own_modules(root: Path, files: Iterable[str]) -> frozenset[str]:
    """Returns the group:artifact:version of each Maven module of the target, from its pom.xml and its parents."""
    found: set[str] = set()
    for relative in files:
        if Path(relative).name != "pom.xml":
            continue
        path = root / relative
        try:
            pom = maven_pom.read(path)
        except maven_pom.PomError:
            continue
        chain, _complete = maven_pom.parent_chain(root, path, pom)
        defined = maven_pom.properties(chain)
        parts = []
        for key in ("project.groupId", "project.artifactId", "project.version"):
            value = maven_pom.resolve(defined[key].value, defined) if key in defined else None
            if value is None:
                break
            parts.append(value[0])
        if len(parts) == 3:
            found.add(":".join(parts))
    return frozenset(found)


def issue_key(ecosystem: str, name: str, version: str, advisory: str) -> str:
    """Returns the issue property of an advisory of one package version, shared with Dependency-Check.

    The merged view joins the findings of osv-scanner and Dependency-Check only when this key matches, so each tool's
    advisories of one dependency join their own twins and no others.
    """
    return f"{ecosystem.lower()}:{name}@{version}#{advisory}"


def unit_of(folder: str) -> str:
    """Returns the unit of the coordinates that the Java build resolved for the module in a folder."""
    return f"resolved:{(Path(folder) / 'pom.xml').as_posix()}"


def ecosystem_of(relative: str) -> str | None:
    """Returns the OSV ecosystem of a dependency file, or None for a file of an ecosystem with no database."""
    name = Path(relative).name
    if _DEPS_JSON.fullmatch(name):
        return "NuGet"
    return ECOSYSTEMS.get(name)


def dependency_files(root: Path, scope: ScanScope) -> list[str]:
    """Returns the target-relative path of each dependency file that osv-scanner reads, sorted."""
    found: list[str] = []
    excluded = set(exclusions.DEFAULT_EXCLUDE_DIRS)
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name for name in subdirectories
            if name not in excluded and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            relative = (relative_dir / name).as_posix()
            known = name in ECOSYSTEMS or name in NO_DATABASE or _DEPS_JSON.fullmatch(name)
            if known and not scope.excludes(relative):
                if name == "verification-metadata.xml" and relative_dir.name != "gradle":
                    continue
                path = Path(directory) / name
                if path.is_file() and not path.is_symlink():
                    found.append(relative)
    return sorted(found)


def coordinates(module: java_build.JavaModule, build: java_build.JavaBuild) -> list[str]:
    """Returns the group:artifact:version of each jar of a module's classpath that the build resolved.

    A class folder, such as a sibling module's, has no coordinates.
    """
    return sorted({found for entry in module.classpath if (found := build.coordinates_of(entry)) is not None})


def sanitized_config(text: str) -> tuple[str, bool]:
    """Returns an osv-scanner.toml with only the keys that describe the target, and whether a key hid findings.

    Raises:
        ValueError: If the text is not TOML.
    """
    config, review = tool_settings.osv_scanner_config(text)
    if review.unreadable:
        raise ValueError("The osv-scanner.toml is not TOML.")
    return config, bool(review.hiding)


def findings(stdout: str, root: Path, scopes: dict[str, dict[str, str]] | None = None,
             own: frozenset[str] = frozenset(), build_files: dict[str, str] | None = None) -> list[sarif.Finding]:
    """Converts osv-scanner's JSON output into one finding per vulnerability group of each package and file.

    A package that a pom.xml names, and that the Java build also resolved, gives one finding, from the pom.xml.
    The same package in two files gives a finding in each.
    """
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise base.UnreadableOutput("The output is not JSON.") from error
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise base.UnreadableOutput("The output has no list of results.")
    read: list[tuple[str, str | None, list]] = []
    for result in results if isinstance(results, list) else []:
        source = result.get("source", {}).get("path", "") if isinstance(result, dict) else ""
        uri, module = _target_path(str(source), build_files or {})
        if uri is not None:
            read.append((uri, module, result.get("packages") or []))
    found: dict[tuple[str, str], sarif.Finding] = {}
    # The files of the target come first, so a package that they name keeps their message.
    for uri, module, packages in sorted(read, key=lambda item: item[1] is not None):
        for entry in packages:
            for finding in _package_findings(entry, uri, module, root, (scopes or {}).get(module or "", {}), own):
                found.setdefault((finding.uri, finding.fingerprint_key or ""), finding)
    return list(found.values())


def _target_path(source: str, build_files: dict[str, str]) -> tuple[str | None, str | None]:
    """Returns the target-relative file of a scanned copy, and the module folder of resolved coordinates, or None.

    A finding of resolved coordinates names the module's build file: its pom.xml, or a Gradle build file.
    """
    prefix = _SCAN.lstrip("/") + "/"
    relative = source.lstrip("/")
    if not relative.startswith(prefix):
        return None, None
    relative = relative[len(prefix):]
    marker = f"{RESOLVED_FOLDER}/gradle.lockfile"
    if relative == marker or relative.endswith("/" + marker):
        folder = relative[: -len(marker)]
        return build_files.get(folder.rstrip("/"), f"{folder}pom.xml"), folder.rstrip("/")
    return relative, None


def _package_findings(entry: dict, uri: str, module: str | None, root: Path, scopes: dict[str, str],
                      own: frozenset[str] = frozenset()) -> Iterable[sarif.Finding]:
    package = entry.get("package") if isinstance(entry, dict) else None
    if not isinstance(package, dict):
        return
    name, version = str(package.get("name", "")), str(package.get("version", ""))
    ecosystem = str(package.get("ecosystem", ""))
    by_id = {str(item.get("id")): item for item in entry.get("vulnerabilities") or [] if isinstance(item, dict)}
    for group in entry.get("groups") or []:
        ids = sorted(str(item) for item in group.get("ids") or [])
        if not ids:
            continue
        aliases = sorted({str(item) for item in group.get("aliases") or []} - set(ids))
        cves = [alias for alias in aliases if alias.startswith("CVE-")]
        severity = _score(group.get("max_severity"))
        details = [by_id[item] for item in ids if item in by_id]
        summary = next((str(item.get("summary")).strip() for item in details if item.get("summary")), "")
        fixed, unfixed = _fixed_versions(details, name)
        named = ", ".join(ids + cves)
        message = f"{name} {version} has a known vulnerability, {named}"
        if severity is not None:
            message += f", of CVSS score {severity:g}"
        message += "."
        if summary:
            message += f" {summary[:_MAX_SUMMARY]}{'...' if len(summary) > _MAX_SUMMARY else ''}"
            message += "" if message.endswith((".", "...")) else "."
        if fixed and unfixed:
            message += f" Fixed in {', '.join(fixed)}, but one affected range has no fixed version."
        elif fixed:
            message += f" Fixed in {', '.join(fixed)}."
        else:
            message += " No fixed version is known."
        groups = [str(item) for item in entry.get("dependency_groups") or [] if item]
        scope = scopes.get(f"{name}:{version}", "") if module is not None else ""
        if scope and scope != "compile":
            groups = [scope]
        if groups:
            message += f" It is a {'/'.join(groups)} dependency."
        if ecosystem == "Maven" and f"{name}:{version}" in own:
            message += " It is a module of this project, at the project's own version."
        properties = {"forepass/row": ROW, _ISSUE: issue_key(ecosystem, name, version, (cves or ids)[0])}
        if module is not None:
            message += " The Java build resolved this version, so it may come through another dependency."
            properties[_UNIT] = unit_of(module)
        yield sarif.Finding(
            rule_id=RULE,
            message=message,
            uri=uri,
            start_line=line_of(root / uri, name, ecosystem),
            level="error" if severity is not None and severity >= _HIGH_SEVERITY else "warning",
            fingerprint_key=f"{ecosystem}:{name}:{version}:{ids[0]}",
            properties=properties,
        )


def _score(value: object) -> float | None:
    try:
        return float(str(value)) if value not in (None, "") else None
    except ValueError:
        return None


def _fixed_versions(details: Sequence[dict], name: str) -> tuple[list[str], bool]:
    """Returns the versions that fix the package, and whether an affected range has no fix, from each advisory."""
    fixed: list[str] = []
    unfixed = False
    for item in details:
        for affected in item.get("affected") or []:
            if not isinstance(affected, dict) or affected.get("package", {}).get("name") != name:
                continue
            for span in affected.get("ranges") or []:
                events = [event for event in span.get("events") or [] if isinstance(event, dict)]
                values = [event["fixed"] for event in events if isinstance(event.get("fixed"), str)]
                if events and not values and not any(event.get("last_affected") for event in events):
                    unfixed = True
                fixed += [value for value in values if value not in fixed]
    return fixed[:5], unfixed


def line_of(path: Path, name: str, ecosystem: str) -> int | None:
    """Returns the first line of a dependency file that names the package, or None."""
    needle = name.rsplit(":", 1)[-1] if ecosystem == "Maven" else name
    if not needle:
        return None
    try:
        if path.is_symlink() or path.stat().st_size > _MAX_FILE_BYTES:
            return None
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    pattern = re.compile(rf"(?<![\w.-]){re.escape(needle)}(?![\w.-])")
    preferred = f"<artifactId>{needle}</artifactId>" if ecosystem == "Maven" else None
    for number, line in enumerate(lines, start=1):
        if preferred is not None and preferred in line:
            return number
    for number, line in enumerate(lines, start=1):
        if pattern.search(line):
            return number
    return None


class OsvScannerRunner:
    """Runs osv-scanner on copies of the target's dependency files."""

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
        build: java_build.JavaBuildStage | None = None,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner
        self._build = build

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Downloads the OSV database with the grant, scans the copies offline, and returns the result."""
        try:
            locked = self._lock.get(TOOL_ID)
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"osv-scanner is not pinned in tools.lock: {error}")
        root = context.target_path.resolve()
        files = dependency_files(root, context.scope)
        gradle_files = gradle_build.build_files(root, context.scope)
        if not files and not gradle_files:
            message = "The target has no dependency file that osv-scanner reads, so it did not run."
            return base.no_input(_result(base.RunnerStatus.SKIPPED, message))
        if not self._config.network_granted(NETWORK_GRANT):
            return base.optional(_result(
                base.RunnerStatus.SKIPPED,
                "osv-scanner needs the OSV database, which needs the network once. Grant it in the target's"
                ' forepass.toml with [network] osv = "download". ForePass then downloads the database and scans with'
                " no network.",
            ), declined=self._config.network_declined(NETWORK_GRANT))
        layout = context.layout
        cache = layout.ensure_inside(layout.output_root / DATABASE_FOLDER)
        if cache.is_symlink():
            return _result(base.RunnerStatus.FAILED, f"The folder {DATABASE_FOLDER} of the output folder is a link.")
        scratch = layout.ensure_inside(layout.run_dir / "scratch" / TOOL_ID)
        try:
            shutil.rmtree(scratch, ignore_errors=True)
            prepared = self._prepare(root, files, scratch / "copies", context, gradle_files)
            ecosystems = sorted({eco for name in prepared.files if (eco := ecosystem_of(name)) is not None})
            if prepared.resolved:
                ecosystems = sorted({*ecosystems, "Maven"})
            if not ecosystems:
                return _result(base.RunnerStatus.RAN, _summary(prepared, [], cache), prepared)
            seeds = scratch / "seeds"
            for ecosystem in ecosystems:
                name, text = SEEDS[ecosystem]
                (seeds / ecosystem).mkdir(parents=True, exist_ok=True)
                (seeds / ecosystem / name).write_text(text, encoding="utf-8")
            cache.mkdir(parents=True, exist_ok=True)
            # The output folder may sit in the target's repository, so git ignores the database of a few hundred MB.
            ignore = cache / ".gitignore"
            if not ignore.is_symlink():
                ignore.write_text("*\n", encoding="utf-8")
            return self._scan(locked, root, scratch, cache, prepared)
        except OSError as error:
            return _result(base.RunnerStatus.FAILED, f"ForePass could not copy the dependency files: {error}")
        finally:
            # The scratch folder holds copies of the target's files, so it never outlives the run.
            shutil.rmtree(scratch, ignore_errors=True)

    def _prepare(self, root: Path, files: Sequence[str], scratch: Path, context: base.RunnerContext,
                 gradle_files: Sequence[str] = ()) -> Prepared:
        """Copies each dependency file and each sanitized osv-scanner.toml, and writes the resolved coordinates."""
        copied: list[str] = []
        skipped: list[str] = []
        no_database: list[str] = []
        scratch.mkdir(parents=True, exist_ok=True)
        for relative in files:
            if Path(relative).name in NO_DATABASE:
                no_database.append(relative)
                continue
            source = root / relative
            if source.stat().st_size > _MAX_FILE_BYTES:
                skipped.append(relative)
                continue
            destination = scratch / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
            copied.append(relative)
        hidden: list[str] = []
        unreadable: list[str] = []
        for folder in sorted({str(Path(relative).parent) for relative in copied}):
            config = root / folder / _CONFIG_NAME
            if not config.is_file() or config.is_symlink():
                continue
            relative = (Path(folder) / _CONFIG_NAME).as_posix().removeprefix("./")
            try:
                text, hides = sanitized_config(config.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError):
                unreadable.append(relative)
                continue
            if hides:
                hidden.append(relative)
            (scratch / folder / _CONFIG_NAME).write_text(text, encoding="utf-8")
        resolved: list[str] = []
        built: list[str] = []
        unlisted: list[str] = []
        scopes: dict[str, dict[str, str]] = {}
        build = self._build.result(context) if self._build is not None else None
        ran = build is not None and build.workdir is not None
        modules = build.modules if build is not None and ran else ()
        found_by_folder: dict[str, list[str]] = {}
        for folder, dependencies in build.listed if build is not None and ran else ():
            scopes[folder] = dict(dependencies)
            found_by_folder[folder] = sorted(scopes[folder])
        for module in modules:
            if not module.built or module.folder in found_by_folder or build is None or build.workdir is None:
                continue
            if module.dependencies:
                scopes[module.folder] = dict(module.dependencies)
                found_by_folder[module.folder] = sorted(scopes[module.folder])
            else:
                found_by_folder[module.folder] = coordinates(module, build)
                unlisted.append(module.folder)
        for module_folder, found in sorted(found_by_folder.items()):
            built.append(module_folder)
            if not found:
                continue
            folder = scratch / module_folder / RESOLVED_FOLDER
            folder.mkdir(parents=True, exist_ok=True)
            text = "# The coordinates that ForePass's Java build resolved.\n"
            text += "".join(f"{item}=compileClasspath\n" for item in found)
            (folder / "gradle.lockfile").write_text(text, encoding="utf-8")
            resolved.append(module_folder)
        failed = tuple(module.folder for module in modules
                       if not module.built and module.folder not in found_by_folder)
        build_files = {folder: java_build.module_build_file(root, folder) for folder in built}
        gradle_unread = gradle_build.unread_files(root, context.scope, gradle_files,
                                                  build.gradle_read if build is not None and ran else ())
        return Prepared(tuple(copied), tuple(resolved), tuple(hidden), tuple(unreadable), tuple(skipped),
                        tuple(no_database), tuple(built), failed, tuple(unlisted), scopes, own_modules(root, copied),
                        build_files, gradle_unread,
                        tuple(folder for folder, _kinds in build.unresolved) if build is not None and ran else ())

    def _scan(self, locked: tool_lock.LockedTool, root: Path, scratch: Path, cache: Path,
              prepared: Prepared) -> base.RunnerResult:
        image = locked.source or locked.digest
        download = self._argv(image, scratch / "seeds", cache, download=True)
        scan = self._argv(image, scratch / "copies", cache, download=False)
        expected = (0, _EXIT_FOUND, _EXIT_NO_DATABASE, _EXIT_NO_PACKAGES)
        try:
            fetched = self._command_runner.run(download, timeout=_TIMEOUT_SECONDS)
            not_refreshed = _failed_databases(fetched.stderr)
            if fetched.exit_code not in expected or (fetched.exit_code == _EXIT_NO_DATABASE and not not_refreshed):
                if _image_missing(fetched.stderr):
                    return _result(base.RunnerStatus.SKIPPED,
                                   "The osv-scanner image is not built. Build it with containers/osv-scanner/build.sh.")
                return _result(base.RunnerStatus.FAILED,
                               "osv-scanner could not download the OSV database:"
                               f" {base.exit_detail(fetched.exit_code)}.")
            result = self._command_runner.run(scan, timeout=_TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return _result(base.RunnerStatus.FAILED, str(error))
        not_loaded = _failed_databases(result.stderr)
        if result.exit_code not in expected or (result.exit_code == _EXIT_NO_DATABASE and not not_loaded):
            return _result(base.RunnerStatus.FAILED,
                           f"osv-scanner did not finish: {base.exit_detail(result.exit_code)}.")
        outcome = Outcome(
            not_loaded=tuple(sorted(not_loaded)),
            stale=tuple(sorted(not_refreshed - not_loaded)),
            unparsed=tuple(sorted({match["path"][len("scan/"):] for match in _UNPARSED.finditer(result.stderr)})),
            no_packages=result.exit_code == _EXIT_NO_PACKAGES,
        )
        try:
            # With no package, osv-scanner 2.7.1 writes nothing. Each other exit writes its JSON report, even with no
            # database or no finding. Both were checked on the image on 29 December 2026.
            if result.exit_code == _EXIT_NO_PACKAGES and not result.stdout.strip():
                found = []
            else:
                found = findings(result.stdout, root, prepared.scopes, prepared.own, prepared.build_files)
        except base.UnreadableOutput as error:
            return base.unreadable(TOOL_ID, "osv-scanner", error)
        return _result(base.RunnerStatus.RAN, _summary(prepared, found, cache, outcome), prepared, found, outcome)

    def _argv(self, image: str, folder: Path, cache: Path, *, download: bool) -> list[str]:
        command = ["scan", "source", "--offline", "--format", "json", "--recursive", _SCAN]
        if download:
            command.insert(3, "--download-offline-databases")
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=image,
            command=command,
            mounts=[
                container.Mount(source=folder, target=_SCAN, read_only=True),
                container.Mount(source=cache, target=_CACHE, read_only=not download),
            ],
            # The download opens the runtime's default network, and sees only the seed files. Offline mode also turns
            # off each feature that sends package data, so only the database is fetched. The scan has no network.
            network=None if download else container.NETWORK_NONE,
            env={"HOME": container.CONTAINER_TMP, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": _CACHE},
            workdir=container.CONTAINER_TMP,
        )


@dataclass(frozen=True)
class Outcome:
    """What the scan could not check.

    Attributes:
        not_loaded: Each ecosystem whose database osv-scanner could not load, so its files were not checked.
        stale: Each ecosystem whose database osv-scanner could not refresh, so it used the copy it had.
        unparsed: Each scanned file that osv-scanner could not read, relative to the scan folder.
        no_packages: Whether osv-scanner found no package at all.
    """

    not_loaded: tuple[str, ...] = ()
    stale: tuple[str, ...] = ()
    unparsed: tuple[str, ...] = ()
    no_packages: bool = False


def _failed_databases(stderr: str) -> set[str]:
    return {match["ecosystem"] for match in _DATABASE_FAILED.finditer(stderr)}


def _unchecked(prepared: Prepared, outcome: Outcome) -> tuple[frozenset[str], frozenset[str]]:
    """Returns the paths and the units that the run could not check."""
    paths = {*prepared.skipped, *prepared.no_database, *prepared.gradle_unread}
    if set(outcome.not_loaded) - set(ECOSYSTEMS.values()):
        # An ecosystem that no file name maps to, such as one inside a lock file, can sit in any file.
        paths |= set(prepared.files)
    paths |= {name for name in prepared.files if ecosystem_of(name) in outcome.not_loaded}
    poms = {str(Path(name).parent) for name in prepared.files if Path(name).name == "pom.xml"}
    units = {unit_of(folder) for folder in poms} - {unit_of(folder) for folder in prepared.built}
    units |= {unit_of(folder) for folder in (*prepared.failed, *prepared.partial)}
    if "Maven" in outcome.not_loaded or set(outcome.not_loaded) - set(ECOSYSTEMS.values()):
        units |= {unit_of(folder) for folder in prepared.resolved}
    for relative in outcome.unparsed:
        uri, module = _target_path(f"{_SCAN}/{relative}", prepared.build_files)
        if module is not None:
            units.add(unit_of(module))
        elif uri is not None:
            paths.add(uri)
    return frozenset(paths), frozenset(units)


def _unread_poms(prepared: Prepared) -> list[str]:
    """Returns each pom.xml whose project the Java build neither read nor reported as failed."""
    known = {unit_of(folder) for folder in (*prepared.built, *prepared.failed)}
    return [name for name in prepared.files
            if Path(name).name == "pom.xml" and unit_of(str(Path(name).parent)) not in known]


def _summary(prepared: Prepared, found: Sequence[sarif.Finding], cache: Path, outcome: Outcome | None = None) -> str:
    outcome = outcome or Outcome()
    message = (
        f"osv-scanner 2.7.1 read {len(prepared.files)} dependency file(s) and reported {len(found)} vulnerable"
        " version(s)."
    )
    if outcome.no_packages:
        message += " It found no package in them."
    if outcome.not_loaded:
        message += (
            f" It could not load the database of {', '.join(outcome.not_loaded)}, so it did not check those files."
        )
    if outcome.stale:
        message += f" It could not refresh the database of {', '.join(outcome.stale)}, so it used its earlier copy."
    if outcome.unparsed:
        # The message names only a file that ForePass copied, so no other text of the tool reaches it (#513).
        named = [path for path in outcome.unparsed if path in prepared.files]
        message += f" It could not read {len(outcome.unparsed)} file(s), so it did not check them"
        message += f": {', '.join(named[:5])}." if named else "."
    if prepared.resolved:
        names = ", ".join(folder or "the root module" for folder in prepared.resolved[:5])
        message += (
            f" It also read the versions that the Java build resolved for {len(prepared.resolved)} module(s):"
            f" {names}."
        )
    if any(Path(name).name == "pom.xml" for name in prepared.files):
        message += (
            " Offline, osv-scanner reads only the direct dependencies of a pom.xml, and drops one whose version a BOM"
            " manages."
        )
        if not prepared.built:
            message += " The Java build resolved no module, so transitive Maven dependencies were not read."
    if prepared.built and prepared.failed:
        names = ", ".join(folder or "the root module" for folder in prepared.failed[:5])
        message += (
            f" The Java build did not compile {len(prepared.failed)} module(s), so their transitive dependencies were"
            f" not read: {names}."
        )
    unread = _unread_poms(prepared)
    if prepared.built and unread:
        message += (
            f" The Java build did not read the dependencies of {len(unread)} other pom.xml file(s), so their"
            f" transitive dependencies were not read: {', '.join(unread[:5])}."
        )
    if prepared.partial:
        message += (
            f" The Java build could not resolve each classpath of {len(prepared.partial)} module(s), so their"
            f" dependencies were not all checked: {', '.join(prepared.partial[:5])}."
        )
    if prepared.gradle_unread:
        message += (
            f" The Java build did not read {len(prepared.gradle_unread)} Gradle build file(s), so their dependencies"
            f" were not checked: {', '.join(prepared.gradle_unread[:5])}."
        )
    if prepared.unlisted:
        message += (
            f" The build did not list the scopes of {len(prepared.unlisted)} module(s), so their versions come from"
            " the classpath, test dependencies included."
        )
    downloaded = _downloaded(cache)
    if downloaded:
        message += f" osv-scanner last downloaded the OSV database on {downloaded}, UTC."
    if prepared.hidden:
        message += (
            f" Per decision D36, ForePass did not use IgnoredVulns or PackageOverrides of {', '.join(prepared.hidden)},"
            " which hide findings."
        )
    if prepared.unreadable:
        message += f" ForePass could not read {', '.join(prepared.unreadable)}, so it used none of its settings."
    if prepared.skipped:
        message += f" {len(prepared.skipped)} dependency file(s) over 16 MB were not read."
    if prepared.no_database:
        message += (
            f" OSV publishes no database for ConanCenter, so {len(prepared.no_database)} conan.lock file(s) were not"
            " checked."
        )
    return message


def _downloaded(cache: Path) -> str:
    """Returns the date of the newest database file in the cache, or an empty string."""
    times = [path.stat().st_mtime for path in cache.glob("osv-scalibr/*/all.zip") if path.is_file()]
    if not times:
        return ""
    return dt.datetime.fromtimestamp(max(times), tz=dt.timezone.utc).strftime("%d %B %Y").lstrip("0")



def _image_missing(stderr: str) -> bool:
    lowered = stderr.lower()
    return any(marker in lowered for marker in _IMAGE_MISSING_MARKERS)


def _result(status: base.RunnerStatus, message: str, prepared: Prepared | None = None,
            found: Sequence[sarif.Finding] = (), outcome: Outcome | None = None) -> base.RunnerResult:
    if prepared is None:
        return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
    log = sarif.build_log(TOOL_ID, list(found), information_uri=_INFO_URI)
    paths, units = _unchecked(prepared, outcome or Outcome())
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=log, message=message, unchecked_paths=paths,
                             unchecked_units=units)
