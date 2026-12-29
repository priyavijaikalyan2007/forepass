# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 06620179-1bfc-4192-9bf5-76edd0ec00ca
# Created: 2026

# COMPONENT: ForePassDependencyCheck
# PURPOSE: Runs OWASP Dependency-Check 13.1.0 on the jars that the Java build resolved, and on the jar, war, ear, and
#   aar files of the target, for row T02-01: a dependency with a known vulnerability. It is the second opinion after
#   osv-scanner, with the NVD as its data.
# RELATES: [[ForePassOsvScanner]], [[ForePassJavaBuild]]
# FLOW: Java build classpaths + archives of the target -> NVD data refresh in a staging folder, with the grant ->
#   scan with no network on a copy of the data -> findings at each module's build file
# SECURITY: The container with the network gets no file of the target, only the data folder. The scan container has
#   no network. An NVD API key comes only from the environment, by name, and never shows in a command line or a
#   report.

"""The Dependency-Check runner, for row T02-01.

ForePass runs OWASP Dependency-Check 13.1.0, from the self-built image `forepass/dependency-check:13.1.0`. The user
chose on 24 December 2026 that it downloads the NVD data only with the grant `[network] nvd = "download"` in the
target's `forepass.toml`, from the project's own mirror on `dependency-check.github.io`. The grant's value can choose
another source: "nvd-feeds" for the NVD's own feeds, or "nvd-api" for the NVD API with a key in `NVD_API_KEY`.

Each run has two steps, each in a hardened container:

1. With the grant and the network, Dependency-Check refreshes the data in a staging copy of `nvd-db/` in the output
   folder. It also fetches the CISA list of known exploited vulnerabilities and the project's own list of false
   positives. Its container sees no file of the target. Only a refresh that finishes replaces the database, so a
   refresh that fails or stops leaves the earlier database whole.
2. With no network, Dependency-Check scans the jars on a copy of the database. The jars are those on the classpath
   of each module that the Java build resolved, and the jar, war, ear, and aar files of the target.

The command line reads jars, not a `pom.xml`, so a Maven module needs the Java build. A finding of a resolved jar
names the module's `pom.xml`, and its scope when that is not `compile`. A finding of an archive of the target names
the archive.

Per decision D36, a Dependency-Check hints file of the target adds evidence, so ForePass passes its `add` entries.
Its `remove` entries can hide findings, so ForePass drops them and names the file.
"""

import json
import os
import re
import shutil
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions
from forepass.runners.code_security import gradle_build, java_build, osv_scanner
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "dependency-check"
RULE = "dependency-check.vulnerable-dependency"
ROW = "T02-01"
NETWORK_GRANT = "nvd"
DATABASE_FOLDER = "nvd-db"
API_KEY_ENV = "NVD_API_KEY"
# The NVD sources that the grant's value chooses. "download", and a grant of true, choose the project's mirror.
MIRROR_FEED = "https://dependency-check.github.io/DependencyCheck_Builder/nvd_cache/nvdcve-{0}.json.gz"
NVD_FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{0}.json.gz"
SOURCES = {"download": MIRROR_FEED, "true": MIRROR_FEED, "nvd-feeds": NVD_FEED, "nvd-api": None}
# The files of Dependency-Check's data folder that a scan needs. The database holds the NVD data and the CISA list.
DATABASE_FILE = "odc.mv.db"
DATA_FILES = (DATABASE_FILE, "publishedSuppressions.xml", "publishedSuppressions.xml.properties")
ARCHIVE_SUFFIXES = (".jar", ".war", ".ear", ".aar")
HINTS_NAMESPACE = "https://jeremylong.github.io/DependencyCheck/dependency-hint.1.4.xsd"

_INFO_URI = "https://dependency-check.github.io/DependencyCheck/"
_DATA = "/data"
_OUT = "/out"
_ARCHIVES = "/archives"
_HINTS = "/hints"
_WORK = "/work"
_REPORT = "dependency-check-report.json"
_TIMEOUT_SECONDS = 1800.0
_MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
_MAX_HINTS_BYTES = 1024 * 1024
_MAX_SUMMARY = 200
_HIGH_SEVERITY = 7.0
_EXIT_ERRORS = 14
_UNIT = "forepass/unit"
_ISSUE = "forepass/issue"
# The analyzers that need the network, which the scan turns off. The Central analyzer looks up each jar's SHA-1 on
# Maven Central, so it would send data of the target off the machine.
_OFFLINE_FLAGS = ("--disableCentral", "--disableOssIndex", "--disableRetireJs", "--disableNodeAudit",
                  "--disableYarnAudit", "--disablePnpmAudit", "--disableVersionCheck")
_ANALYSIS_FAILED = re.compile(r"An error occurred while analyzing '(?P<path>[^']+)'")
_DOCTYPE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
_HINTS_MARKER = re.compile(r"jeremylong\.github\.io/DependencyCheck/dependency-hint")
_PURL = re.compile(r"^pkg:(?P<type>[a-z]+)/(?P<name>[^@]+)@(?P<version>[^?#]+)")
_IMAGE_MISSING_MARKERS = ("unable to find image", "no such image", "manifest unknown", "pull access denied",
                          "image not known")


@dataclass(frozen=True)
class Jar:
    """One file that the scan reads.

    Attributes:
        container: Its path inside the scan container.
        coordinates: Its group:artifact:version in a local Maven repository, or None.
        uri: Its target-relative path, for an archive of the target, or None for a jar that the build resolved.
    """

    container: str
    coordinates: str | None = None
    uri: str | None = None


@dataclass(frozen=True)
class Hints:
    """What ForePass did with the target's Dependency-Check hints files.

    Attributes:
        text: The merged hints file that ForePass passes, or "" when there is none.
        used: Each hints file whose `add` entries ForePass passes.
        removed: Each hints file whose `remove` entries ForePass dropped, because they can hide findings.
        unreadable: Each hints file that ForePass could not read, so it used none of it.
    """

    text: str = ""
    used: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    unreadable: tuple[str, ...] = ()


@dataclass(frozen=True)
class Prepared:
    """The files that the scan reads, and what the Java build could not give it.

    Attributes:
        jars: Each file that the scan reads.
        modules: For each module folder, the scope of each group:artifact:version on its classpath, with "" when the
            build did not list the scope.
        build_files: For each module folder, the target-relative build file that a finding names.
        poms: Each pom.xml of the target.
        built: The folder of each module whose dependencies the Java build read.
        failed: The folder of each module that the Java build could not compile.
        unlisted: The folder of each module whose scopes the build did not list.
        skipped: Each archive of the target over the size limit, which the scan did not read.
        hints: The target's hints files.
        build_message: Why the Java build gave no module, or "".
        workdir: The Java build's work folder, which the scan mounts at /work, or None.
        gradle_files: Each Gradle settings file and build file of the target.
        gradle_unread: Each Gradle file of a Gradle build that the Java build did not read.
        partial: The folder of each module whose classpaths the Java build could not all resolve.
    """

    jars: tuple[Jar, ...] = ()
    modules: dict[str, dict[str, str]] = field(default_factory=dict)
    build_files: dict[str, str] = field(default_factory=dict)
    poms: tuple[str, ...] = ()
    built: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    unlisted: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    hints: Hints = field(default_factory=Hints)
    build_message: str = ""
    workdir: Path | None = None
    gradle_files: tuple[str, ...] = ()
    gradle_unread: tuple[str, ...] = ()
    partial: tuple[str, ...] = ()


@dataclass(frozen=True)
class Outcome:
    """What the scan found and could not check.

    Attributes:
        unreadable: The container path of each file that Dependency-Check could not read.
        stale: Whether the refresh failed, so the scan used the earlier database.
        modified: When the NVD data was last modified, as Dependency-Check reports it, or "".
    """

    unreadable: tuple[str, ...] = ()
    stale: bool = False
    modified: str = ""


def target_files(root: Path, scope: ScanScope) -> tuple[list[str], list[str], list[str]]:
    """Returns the target-relative pom.xml files, archives, and XML files of the target, each sorted."""
    poms: list[str] = []
    archives: list[str] = []
    xml_files: list[str] = []
    excluded = set(exclusions.DEFAULT_EXCLUDE_DIRS)
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name for name in subdirectories
            if name not in excluded and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if scope.excludes(relative) or path.is_symlink() or not path.is_file():
                continue
            lowered = name.lower()
            if name == "pom.xml":
                poms.append(relative)
            if lowered.endswith(ARCHIVE_SUFFIXES):
                archives.append(relative)
            elif lowered.endswith(".xml"):
                xml_files.append(relative)
    return sorted(poms), sorted(archives), sorted(xml_files)


def hints(root: Path, xml_files: Iterable[str]) -> Hints:
    """Merges the target's Dependency-Check hints files into one, without their `remove` entries.

    A hints file adds evidence, so Dependency-Check finds a dependency that it would miss. A `remove` entry takes
    evidence away, so it can hide a finding, and ForePass drops it, per decision D36.
    """
    entries: list[ElementTree.Element] = []
    used: list[str] = []
    removed: list[str] = []
    unreadable: list[str] = []
    for relative in xml_files:
        path = root / relative
        try:
            if path.stat().st_size > _MAX_HINTS_BYTES:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if not _HINTS_MARKER.search(text[:4096]):
            continue
        if _DOCTYPE.search(text):
            # A document type can declare entities: an external one reads a file, and nested ones blow up in memory.
            # A hints file needs none, so ForePass reads no file that has one.
            unreadable.append(relative)
            continue
        try:
            document = ElementTree.fromstring(text)
        except ElementTree.ParseError:
            unreadable.append(relative)
            continue
        if _local(document.tag) != "hints":
            unreadable.append(relative)
            continue
        dropped = False
        kept = 0
        for entry in list(document):
            for element in entry.iter():
                for child in [item for item in element if _local(item.tag) == "remove"]:
                    element.remove(child)
                    dropped = True
            if _local(entry.tag) == "hint" and not any(_local(item.tag) == "add" for item in entry):
                continue
            entries.append(_renamed(entry))
            kept += 1
        if dropped:
            removed.append(relative)
        if kept:
            used.append(relative)
    if not entries:
        return Hints(removed=tuple(removed), unreadable=tuple(unreadable))
    merged = ElementTree.Element(f"{{{HINTS_NAMESPACE}}}hints")
    merged.extend(entries)
    ElementTree.register_namespace("", HINTS_NAMESPACE)
    text = ElementTree.tostring(merged, encoding="unicode", xml_declaration=True)
    return Hints(text, tuple(used), tuple(removed), tuple(unreadable))


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _renamed(element: ElementTree.Element) -> ElementTree.Element:
    """Returns an element with each tag in the namespace of hints version 1.4, which reads the earlier versions."""
    for item in element.iter():
        item.tag = f"{{{HINTS_NAMESPACE}}}{_local(item.tag)}"
    return element


def findings(report: Mapping, prepared: Prepared, root: Path, level: str = "kev") -> list[sarif.Finding]:
    """Converts Dependency-Check's JSON report into findings.

    With the level "kev", a finding is an error only when the CISA catalog lists its CVE. With "score", a CVSS score
    of 7.0 or more is an error too.

    A vulnerability of a jar that the build resolved gives one finding at the build file of each module whose
    classpath holds the jar. A vulnerability of an archive of the target gives one finding at the archive.
    """
    by_path = {jar.container: jar for jar in prepared.jars}
    found: dict[tuple[str, str], sarif.Finding] = {}
    for dependency in report.get("dependencies") or []:
        if not isinstance(dependency, dict):
            continue
        jar = _owner(str(dependency.get("filePath", "")), by_path)
        if jar is None:
            continue
        nested = str(dependency.get("filePath", "")) != jar.container
        name, version, ecosystem = _package(dependency, jar)
        for vulnerability in dependency.get("vulnerabilities") or []:
            if not isinstance(vulnerability, dict) or not vulnerability.get("name"):
                continue
            for finding in _placed(vulnerability, dependency, jar, name, version, ecosystem, nested, prepared, root,
                                   level):
                found.setdefault((finding.uri, finding.fingerprint_key or ""), finding)
    return list(found.values())


def _owner(path: str, by_path: Mapping[str, Jar]) -> Jar | None:
    """Returns the scanned file that holds a reported path: the file itself, or the archive that a nested jar is in."""
    while path and path not in by_path:
        path = path.rpartition("/")[0]
    return by_path.get(path)


def _package(dependency: Mapping, jar: Jar) -> tuple[str, str, str]:
    """Returns the name, the version, and the ecosystem of a reported dependency."""
    for package in dependency.get("packages") or []:
        match = _PURL.match(str(package.get("id", ""))) if isinstance(package, dict) else None
        if match is None:
            continue
        name = match["name"]
        if match["type"] == "maven":
            name = name.replace("/", ":", 1)
        return name, match["version"], match["type"]
    if jar.coordinates and str(dependency.get("filePath", "")) == jar.container:
        group, artifact, version = jar.coordinates.split(":")
        return f"{group}:{artifact}", version, "maven"
    return str(dependency.get("fileName", "")), "", "file"


def _placed(vulnerability: Mapping, dependency: Mapping, jar: Jar, name: str, version: str, ecosystem: str,
            nested: bool, prepared: Prepared, root: Path, levels: str) -> Iterable[sarif.Finding]:
    """Yields the finding of one vulnerability at each place that holds the dependency."""
    advisory = str(vulnerability["name"])
    score = _score(vulnerability)
    exploited = bool(vulnerability.get("knownExploitedVulnerability"))
    message = f"{name} {version}".rstrip() + f" has a known vulnerability, {advisory}"
    if score is not None:
        message += f", of CVSS score {score:g}"
    message += "."
    summary = " ".join(str(vulnerability.get("description") or "").split())
    if summary:
        message += f" {summary[:_MAX_SUMMARY]}{'...' if len(summary) > _MAX_SUMMARY else ''}"
        message += "" if message.endswith((".", "...")) else "."
    fixed, unfixed = _fixed_versions(vulnerability)
    if fixed and unfixed:
        message += f" Fixed in {', '.join(fixed)}, but one affected range has no fixed version."
    elif fixed:
        message += f" Fixed in {', '.join(fixed)}."
    else:
        message += " The NVD record names no fixed version."
    if exploited:
        message += " CISA lists it as exploited in the wild."
    product, confidence = _matched(vulnerability, dependency)
    if product:
        message += f" Dependency-Check matched the jar to the NVD product {product}"
        message += f", with {confidence.lower()} confidence." if confidence else "."
    if nested:
        message += f" It is inside {jar.uri or jar.coordinates}."
    high = levels == "score" and score is not None and score >= _HIGH_SEVERITY
    level = "error" if exploited or high else "warning"
    issue = osv_scanner.issue_key(ecosystem, name, version, advisory)
    properties: dict[str, object] = {"forepass/row": ROW, _ISSUE: issue}
    if jar.uri is not None:
        yield sarif.Finding(rule_id=RULE, message=message, uri=jar.uri, level=level, fingerprint_key=issue,
                            properties=properties)
        return
    for folder, scopes in sorted(prepared.modules.items()):
        if jar.coordinates is None or jar.coordinates not in scopes:
            continue
        uri = prepared.build_files.get(folder, (Path(folder) / "pom.xml").as_posix())
        text = message
        scope = scopes[jar.coordinates]
        if scope and scope != "compile":
            text += f" It is a {scope} dependency."
        text += " The Java build resolved this version, so it may come through another dependency."
        line = osv_scanner.line_of(root / uri, ":".join(jar.coordinates.split(":")[:2]), "Maven")
        yield sarif.Finding(rule_id=RULE, message=text, uri=uri, start_line=line, level=level,
                            fingerprint_key=issue, properties={**properties, _UNIT: osv_scanner.unit_of(folder)})


def _score(vulnerability: Mapping) -> float | None:
    """Returns the highest CVSS base score of a vulnerability, of versions 2, 3, and 4, or None."""
    scores: list[float] = []
    for key, field_name in (("cvssv2", "score"), ("cvssv3", "baseScore"), ("cvssv4", "baseScore")):
        data = vulnerability.get(key)
        value = data.get(field_name) if isinstance(data, dict) else None
        try:
            if value not in (None, ""):
                scores.append(float(str(value)))
        except ValueError:
            continue
    return max(scores) if scores else None


def _fixed_versions(vulnerability: Mapping) -> tuple[list[str], bool]:
    """Returns the versions that fix the matched product, and whether a matched range names no fix."""
    fixed: list[str] = []
    unfixed = False
    for entry in vulnerability.get("vulnerableSoftware") or []:
        software = entry.get("software") if isinstance(entry, dict) else None
        if not isinstance(software, dict) or str(software.get("vulnerabilityIdMatched", "")).lower() != "true":
            continue
        end = software.get("versionEndExcluding")
        if isinstance(end, str) and end:
            if end not in fixed:
                fixed.append(end)
        else:
            unfixed = True
    return fixed[:5], unfixed


def _matched(vulnerability: Mapping, dependency: Mapping) -> tuple[str, str]:
    """Returns the vendor:product of the matched CPE, and the confidence of the jar's identifier for it."""
    product = ""
    for entry in vulnerability.get("vulnerableSoftware") or []:
        software = entry.get("software") if isinstance(entry, dict) else None
        if isinstance(software, dict) and str(software.get("vulnerabilityIdMatched", "")).lower() == "true":
            parts = str(software.get("id", "")).split(":")
            if len(parts) > 4:
                product = f"{parts[3]}:{parts[4]}"
                break
    if not product:
        return "", ""
    for identifier in dependency.get("vulnerabilityIds") or []:
        parts = str(identifier.get("id", "")).split(":") if isinstance(identifier, dict) else []
        if len(parts) > 4 and f"{parts[3]}:{parts[4]}" == product:
            return product, str(identifier.get("confidence", ""))
    return product, ""


class DependencyCheckRunner:
    """Runs Dependency-Check on the jars that the Java build resolved, and on the archives of the target."""

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
        build: java_build.JavaBuildStage | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner
        self._build = build
        self._environ = os.environ if environ is None else environ

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Refreshes the NVD data with the grant, scans the jars offline, and returns the result."""
        try:
            locked = self._lock.get(TOOL_ID)
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"Dependency-Check is not pinned in tools.lock: {error}")
        root = context.target_path.resolve()
        poms, archives, xml_files = target_files(root, context.scope)
        gradle_files = gradle_build.build_files(root, context.scope)
        if not poms and not gradle_files and not archives:
            message = (
                "The target has no pom.xml, no Gradle build, and no jar, war, ear, or aar file, so Dependency-Check"
                " did not run."
            )
            return base.no_input(_result(base.RunnerStatus.SKIPPED, message))
        mode = self._config.network_mode(NETWORK_GRANT)
        if not mode:
            return base.optional(_result(
                base.RunnerStatus.SKIPPED,
                "Dependency-Check needs the NVD data, which needs the network. Grant it in the target's forepass.toml"
                ' with [network] nvd = "download". ForePass then downloads the data and scans with no network.',
            ), declined=self._config.network_declined(NETWORK_GRANT))
        if mode not in SOURCES:
            return _result(
                base.RunnerStatus.FAILED,
                f'The grant nvd = "{mode[:40]}" names no NVD source. Use "download", "nvd-feeds", or "nvd-api".',
            )
        if mode == "nvd-api" and not self._environ.get(API_KEY_ENV):
            return _result(
                base.RunnerStatus.SKIPPED,
                f'The grant nvd = "nvd-api" needs an NVD API key in the environment variable {API_KEY_ENV}, which is'
                " not set.",
            )
        layout = context.layout
        cache = layout.ensure_inside(layout.output_root / DATABASE_FOLDER)
        if cache.is_symlink():
            return _result(base.RunnerStatus.FAILED, f"The folder {DATABASE_FOLDER} of the output folder is a link.")
        scratch = layout.ensure_inside(layout.run_dir / "scratch" / TOOL_ID)
        try:
            shutil.rmtree(scratch, ignore_errors=True)
            prepared = self._prepare(root, poms, archives, xml_files, scratch, context, gradle_files)
            if not prepared.jars:
                return _result(base.RunnerStatus.RAN, _summary(prepared, []), prepared)
            cache.mkdir(parents=True, exist_ok=True)
            # The output folder may sit in the target's repository, so git ignores the data of a few hundred MB.
            ignore = cache / ".gitignore"
            if not ignore.is_symlink():
                ignore.write_text("*\n", encoding="utf-8")
            return self._scan(locked, root, scratch, cache, prepared, mode)
        except OSError as error:
            return _result(base.RunnerStatus.FAILED, f"ForePass could not prepare the Dependency-Check scan: {error}")
        finally:
            # The scratch folder holds copies of the target's archives and of the data, so it never outlives the run.
            shutil.rmtree(scratch, ignore_errors=True)

    def _prepare(self, root: Path, poms: Sequence[str], archives: Sequence[str], xml_files: Sequence[str],
                 scratch: Path, context: base.RunnerContext, gradle_files: Sequence[str] = ()) -> Prepared:
        """Collects the jars of the Java build, copies the archives of the target, and merges the hints files."""
        jars: list[Jar] = []
        skipped: list[str] = []
        copies = scratch / "archives"
        for relative in archives:
            source = root / relative
            if source.stat().st_size > _MAX_ARCHIVE_BYTES:
                skipped.append(relative)
                continue
            destination = copies / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
            jars.append(Jar(container=f"{_ARCHIVES}/{relative}", uri=relative))
        modules: dict[str, dict[str, str]] = {}
        build_files: dict[str, str] = {}
        built: list[str] = []
        unlisted: list[str] = []
        failed: tuple[str, ...] = ()
        build_message = ""
        workdir: Path | None = None
        build = self._build.result(context) if self._build is not None and (poms or gradle_files) else None
        if build is not None and build.workdir is not None:
            workdir = build.workdir
            listed = dict(build.listed)
            resolved: dict[str, Jar] = {}
            for module in build.modules:
                if not module.built:
                    continue
                for entry in module.classpath:
                    jar = _resolved_jar(entry, build)
                    if jar is not None:
                        resolved.setdefault(jar.container, jar)
            for folder, dependencies in listed.items():
                for coordinates, _scope in dependencies:
                    path = build.jar_of(coordinates)
                    jar = _resolved_jar(path, build) if path is not None else None
                    if jar is not None:
                        resolved.setdefault(jar.container, jar)
            jars.extend(resolved[key] for key in sorted(resolved))
            for folder, dependencies in sorted(listed.items()):
                modules[folder] = dict(dependencies)
            for module in build.modules:
                if not module.built or module.folder in modules:
                    continue
                if module.dependencies:
                    modules[module.folder] = dict(module.dependencies)
                else:
                    found = {jar.coordinates for entry in module.classpath
                             if (jar := _resolved_jar(entry, build)) is not None and jar.coordinates}
                    modules[module.folder] = dict.fromkeys(sorted(found), "")
                    unlisted.append(module.folder)
            built = sorted(modules)
            failed = tuple(module.folder for module in build.modules
                           if not module.built and module.folder not in modules)
            for folder in built:
                build_files[folder] = java_build.module_build_file(root, folder)
        elif build is not None:
            build_message = build.message
        read = build.gradle_read if build is not None and build.workdir is not None else ()
        gradle_unread = gradle_build.unread_files(root, context.scope, gradle_files, read)
        scratch.mkdir(parents=True, exist_ok=True)
        merged = hints(root, xml_files)
        if merged.text:
            (scratch / "hints").mkdir(parents=True, exist_ok=True)
            (scratch / "hints" / "hints.xml").write_text(merged.text, encoding="utf-8")
        return Prepared(tuple(jars), modules, build_files, tuple(poms), tuple(built), failed, tuple(unlisted),
                        tuple(skipped), merged, build_message, workdir, tuple(gradle_files), gradle_unread,
                        tuple(folder for folder, _kinds in build.unresolved) if workdir is not None and build else ())

    def _scan(self, locked: tool_lock.LockedTool, root: Path, scratch: Path, cache: Path, prepared: Prepared,
              mode: str) -> base.RunnerResult:
        image = locked.source or locked.digest
        stale = False
        try:
            stale = not self._refresh(image, scratch / "update", cache, mode)
        except _ImageMissing:
            return _result(
                base.RunnerStatus.SKIPPED,
                "The Dependency-Check image is not built. Build it with containers/dependency-check/build.sh.",
            )
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            stale = True
            if not (cache / DATABASE_FILE).is_file():
                return _result(base.RunnerStatus.FAILED, f"The NVD data download did not finish in time: {error}")
        if not (cache / DATABASE_FILE).is_file():
            return _result(base.RunnerStatus.FAILED,
                           "Dependency-Check could not download the NVD data, and no earlier copy exists.")
        data = scratch / "data"
        out = scratch / "out"
        data.mkdir(parents=True, exist_ok=True)
        out.mkdir(parents=True, exist_ok=True)
        # The scan writes to its data folder, so it gets a copy. A lock file is never copied, since a stale one would
        # make the scan wait without end.
        for name in DATA_FILES:
            if (cache / name).is_file() and not (cache / name).is_symlink():
                shutil.copyfile(cache / name, data / name)
        try:
            result = self._command_runner.run(self._scan_argv(image, scratch, data, out, prepared),
                                              timeout=_TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return _result(base.RunnerStatus.FAILED, str(error))
        report_path = out / _REPORT
        if result.exit_code not in (0, _EXIT_ERRORS) or not report_path.is_file() or report_path.is_symlink():
            return _result(base.RunnerStatus.FAILED,
                           f"Dependency-Check did not finish: {base.exit_detail(result.exit_code)}, or it wrote no"
                           " report.")
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            return _result(base.RunnerStatus.FAILED, f"ForePass could not read Dependency-Check's report: {error}")
        if not isinstance(report, dict):
            return _result(base.RunnerStatus.FAILED, "Dependency-Check's report is not a JSON object.")
        found = findings(report, prepared, root, self._config.dependency_check_level())
        unreadable = sorted({match["path"] for match in _ANALYSIS_FAILED.finditer(result.stdout + result.stderr)})
        outcome = Outcome(tuple(unreadable), stale, _modified(report))
        return _result(base.RunnerStatus.RAN, _summary(prepared, found, outcome), prepared, found, outcome)

    def _refresh(self, image: str, staging: Path, cache: Path, mode: str) -> bool:
        """Refreshes the data in a staging copy, and replaces the cached files only when the refresh finishes.

        Returns:
            True when the refresh finished.
        """
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True)
        for name in DATA_FILES:
            if (cache / name).is_file() and not (cache / name).is_symlink():
                shutil.copyfile(cache / name, staging / name)
        command = ["--updateonly", "--data", _DATA, *_OFFLINE_FLAGS]
        feed = SOURCES[mode]
        if feed is not None:
            command += ["--nvdDatafeed", feed]
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=image,
            command=command,
            mounts=[container.Mount(source=staging, target=_DATA, read_only=False)],
            # The refresh opens the runtime's default network, and sees only the data folder.
            network=None,
            env=container.TMP_HOME_ENV,
            workdir=container.CONTAINER_TMP,
            pass_env=(API_KEY_ENV,) if feed is None else (),
        )
        result = self._command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
        if result.exit_code != 0:
            if _image_missing(result.stderr):
                raise _ImageMissing
            return False
        if not (staging / DATABASE_FILE).is_file():
            return False
        for name in DATA_FILES:
            if (staging / name).is_file():
                shutil.copyfile(staging / name, cache / f".{name}.new")
        for name in DATA_FILES:
            if (cache / f".{name}.new").is_file():
                os.replace(cache / f".{name}.new", cache / name)
        return True

    def _scan_argv(self, image: str, scratch: Path, data: Path, out: Path, prepared: Prepared) -> list[str]:
        command = ["--noupdate", "--data", _DATA, "--format", "JSON", "--out", _OUT, "--project", "forepass",
                   *_OFFLINE_FLAGS]
        for jar in prepared.jars:
            command += ["--scan", jar.container]
        mounts = [
            container.Mount(source=data, target=_DATA, read_only=False),
            container.Mount(source=out, target=_OUT, read_only=False),
        ]
        if any(jar.uri is not None for jar in prepared.jars):
            mounts.append(container.Mount(source=scratch / "archives", target=_ARCHIVES))
        if prepared.workdir is not None and any(jar.uri is None for jar in prepared.jars):
            mounts.append(container.Mount(source=prepared.workdir, target=_WORK))
        if prepared.hints.text:
            mounts.append(container.Mount(source=scratch / "hints", target=_HINTS))
            command += ["--hints", f"{_HINTS}/hints.xml"]
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=image,
            command=command,
            mounts=mounts,
            network=container.NETWORK_NONE,
            env=container.TMP_HOME_ENV,
            workdir=container.CONTAINER_TMP,
        )


class _ImageMissing(Exception):
    """The Dependency-Check image is not built."""


def _resolved_jar(entry: Path, build: java_build.JavaBuild) -> Jar | None:
    """Returns a classpath entry as a scanned jar, with the coordinates that the build gives it."""
    if build.workdir is None:
        return None
    try:
        resolved = entry.resolve()
        workdir = build.workdir.resolve()
    except OSError:
        return None
    if resolved.suffix != ".jar" or not resolved.is_file() or not resolved.is_relative_to(workdir):
        return None
    relative = resolved.relative_to(workdir).as_posix()
    return Jar(container=f"{_WORK}/{relative}", coordinates=build.coordinates_of(resolved))


def _modified(report: Mapping) -> str:
    """Returns when the NVD data was last modified, from the report's data sources, or ""."""
    info = report.get("scanInfo")
    sources = info.get("dataSource") if isinstance(info, dict) else None
    stamps = {str(item.get("name")): str(item.get("timestamp", "")) for item in sources or []
              if isinstance(item, dict)}
    stamp = stamps.get("NVD Cache Last Modified") or stamps.get("NVD API Last Modified") or ""
    return stamp[:10] if re.fullmatch(r"\d{4}-\d{2}-\d{2}T.*", stamp) else ""


def _unchecked(prepared: Prepared, outcome: Outcome) -> tuple[frozenset[str], frozenset[str]]:
    """Returns the paths and the units that the run could not check."""
    paths = {*prepared.skipped, *prepared.gradle_unread}
    built = {osv_scanner.unit_of(folder) for folder in prepared.built}
    units = {osv_scanner.unit_of(str(Path(name).parent)) for name in prepared.poms} - built
    units |= {osv_scanner.unit_of(folder) for folder in (*prepared.failed, *prepared.partial)}
    by_path = {jar.container: jar for jar in prepared.jars}
    for path in outcome.unreadable:
        jar = _owner(path, by_path)
        if jar is None:
            continue
        if jar.uri is not None:
            paths.add(jar.uri)
            continue
        units |= {osv_scanner.unit_of(folder) for folder, scopes in prepared.modules.items()
                  if jar.coordinates in scopes}
    return frozenset(paths), frozenset(units)


def _summary(prepared: Prepared, found: Sequence[sarif.Finding], outcome: Outcome | None = None) -> str:
    outcome = outcome or Outcome()
    archives = sum(1 for jar in prepared.jars if jar.uri is not None)
    resolved = len(prepared.jars) - archives
    message = (
        f"Dependency-Check 13.1.0 scanned {resolved} jar(s) that the Java build resolved and {archives} archive(s) of"
        f" the target, and reported {len(found)} vulnerable version(s)."
    )
    if outcome.unreadable:
        by_path = {jar.container: jar for jar in prepared.jars}
        names = []
        for path in outcome.unreadable:
            jar = _owner(path, by_path)
            # A path that is no scanned file is not named, so no other text of the tool reaches the message (#513).
            if jar is not None and (jar.uri or jar.coordinates):
                names.append(jar.uri or jar.coordinates)
        message += (
            f" It could not read {len(outcome.unreadable)} file(s), so it did not check them"
            + (f": {', '.join(sorted(set(names))[:5])}." if names else ".")
        )
    if outcome.modified:
        message += f" The NVD data was last modified on {outcome.modified}, UTC."
    if outcome.stale:
        message += " The refresh of the NVD data failed, so it used the earlier copy."
    if (prepared.poms or prepared.gradle_files) and not prepared.built:
        reason = f" {prepared.build_message}" if prepared.build_message else ""
        kinds = " or ".join(kind for kind, present in (("Maven", prepared.poms), ("Gradle", prepared.gradle_files))
                            if present)
        message += f" The Java build resolved no module, so no {kinds} dependency was checked.{reason}"
    if prepared.built and prepared.failed:
        names = ", ".join(folder or "the root module" for folder in prepared.failed[:5])
        message += (
            f" The Java build did not compile {len(prepared.failed)} module(s), so their dependencies were not"
            f" checked: {names}."
        )
    known = {osv_scanner.unit_of(folder) for folder in (*prepared.built, *prepared.failed)}
    unread = [name for name in prepared.poms if osv_scanner.unit_of(str(Path(name).parent)) not in known]
    if prepared.built and unread:
        message += (
            f" The Java build did not read the dependencies of {len(unread)} other pom.xml file(s), so they were not"
            f" checked: {', '.join(unread[:5])}."
        )
    if prepared.partial:
        message += (
            f" The Java build could not resolve each classpath of {len(prepared.partial)} module(s), so their"
            f" dependencies were not all checked: {', '.join(prepared.partial[:5])}."
        )
    if prepared.built and prepared.gradle_unread:
        message += (
            f" The Java build did not read {len(prepared.gradle_unread)} Gradle build file(s), so their dependencies"
            f" were not checked: {', '.join(prepared.gradle_unread[:5])}."
        )
    if prepared.unlisted:
        message += (
            f" The build did not list the scopes of {len(prepared.unlisted)} module(s), so their findings name no"
            " scope."
        )
    if prepared.hints.used:
        message += f" It used the hints of {', '.join(prepared.hints.used)}."
    if prepared.hints.removed:
        message += (
            f" Per decision D36, ForePass did not use the remove entries of {', '.join(prepared.hints.removed)},"
            " which can hide findings."
        )
    if prepared.hints.unreadable:
        message += f" ForePass could not read {', '.join(prepared.hints.unreadable)}, so it used none of its hints."
    if prepared.skipped:
        message += f" {len(prepared.skipped)} archive(s) over 256 MB were not read."
    return message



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
