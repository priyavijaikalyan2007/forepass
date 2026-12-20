# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2a973d0b-c76e-479c-a822-c725981b2dc5
# Created: 2026

# COMPONENT: ForePassMavenBuildCheck
# PURPOSE: Reports Maven build settings that weaken the supply chain: moving versions, plugins without a version,
#   downloads over plain HTTP or with TLS or checksum checks off, an unchecked wrapper download, and build
#   extensions.
# RELATES: [[ForePassMavenPom]], [[ForePassKeycloakVersionCheck]], [[ForePassDependabotCoverage]]
# FLOW: pom.xml, settings.xml, .mvn files, build scripts -> parse -> findings
# SECURITY: Reads the target's files as text. It runs no Maven, no build, and no network call.

"""The Maven build check.

It reads the target's Maven files without Maven, and reports:

- `maven-build.unpinned-version`, a warning: a dependency, parent, plugin, or
  extension version that can change between builds. That is a range such as
  `[1.0,2.0)`, `LATEST`, `RELEASE`, or a `-SNAPSHOT` version of an artifact
  that the target does not build. `[1.0]` is an exact version.
- `maven-build.plugin-without-version`, a warning: a build plugin that no pom
  of its parent chain gives a version, in `<plugins>` or `<pluginManagement>`.
  Maven then picks a version for each build and warns. A pom whose parent
  chain leaves the target is skipped, because its parent may manage the
  version.
- `maven-build.plain-http`, a warning: a repository, a plugin repository, a
  distribution repository, a mirror, or a wrapper download over `http://`, or
  a settings file that turns off Maven's HTTP blocker. `localhost` and
  `127.0.0.1` are exempt, as in Maven.
- `maven-build.tls-check-off`, a warning: a Maven property that turns off TLS
  certificate checks, in a settings file, `.mvn/maven.config`,
  `.mvn/jvm.config`, a script, a CI file, or an image file. A pom's own
  properties reach neither Maven's resolver nor a system property, so the rule
  does not read poms.
- `maven-build.checksums-ignored`, a warning: a repository with
  `checksumPolicy` set to `ignore`.
- `maven-build.wrapper-without-checksum`, a note: a Maven wrapper that
  downloads Maven with no `distributionSha256Sum`.
- `maven-build.build-extension`, a note: a build extension, from a pom's
  `<extensions>`, a plugin with `<extensions>true</extensions>`, or
  `.mvn/extensions.xml`. An extension loads into Maven itself and runs in each
  build.

It skips the files in `src/test` and `src/it`, which Maven's standard layout
keeps for test fixtures, unless the setting `maven_test_fixtures` is true.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from forepass.core import sarif
from forepass.core.configuration import Configuration
from forepass.runners import base, exclusions
from forepass.runners.code_security import java_properties, maven_pom
from forepass.runners.code_security.maven_pom import Element
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "maven-build"
RULE_PREFIX = "maven-build."
RULE_UNPINNED = RULE_PREFIX + "unpinned-version"
RULE_PLUGIN_VERSION = RULE_PREFIX + "plugin-without-version"
RULE_PLAIN_HTTP = RULE_PREFIX + "plain-http"
RULE_TLS_OFF = RULE_PREFIX + "tls-check-off"
RULE_CHECKSUMS = RULE_PREFIX + "checksums-ignored"
RULE_WRAPPER = RULE_PREFIX + "wrapper-without-checksum"
RULE_EXTENSION = RULE_PREFIX + "build-extension"

_INFO_URI = "https://maven.apache.org/pom.html"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_DEFAULT_PLUGIN_GROUP = "org.apache.maven.plugins"
# Maven's mirror selector counts these hosts as local, so its HTTP blocker leaves them alone.
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1"})
_HTTP_BLOCKER = "maven-default-http-blocker"
_HTTP_EXTERNAL = "external:http:*"
_WRAPPER = ".mvn/wrapper/maven-wrapper.properties"
_EXTENSIONS = ".mvn/extensions.xml"
# A timestamped snapshot, such as 1.0-20260101.120000-3, names one exact build.
_TIMESTAMPED = re.compile(r"-\d{8}\.\d{6}-\d+$")
# The properties that turn off TLS checks: the Wagon transport's three, and the resolver's security mode, whose
# name is `aether.connector.https.securityMode` in resolver 1.9 (Maven 3.9) and `aether.transport.https.securityMode`
# in resolver 2 (Maven 3.10 and 4). Either may end in a repository id.
_TLS_OFF = re.compile(
    r"(?P<name>maven\.wagon\.http\.ssl\.(?:insecure|allowall|ignore\.validity\.dates))"
    r"(?:\s*=\s*|>\s*)true\b"
    r"|(?P<mode>aether\.(?:connector|transport)\.https\.securityMode(?:\.[\w.-]+)?)"
    r"(?:\s*=\s*|>\s*)insecure\b"
)
# The files where a build sets Maven properties: Maven's own configuration, build scripts, CI files, and images.
_TEXT_SUFFIXES = (
    ".config", ".xml", ".properties", ".yml", ".yaml", ".sh", ".bash", ".cmd", ".bat", ".ps1", ".toml", ".env",
)
_TEXT_NAMES = frozenset({"Dockerfile", "Containerfile", "Makefile", "Jenkinsfile", "mvnw", "Earthfile"})
# Maven's standard directory layout keeps test sources and resources in `src/test` and integration test projects
# in `src/it`. Their poms and settings are fixtures that the build does not use.
_FIXTURE = re.compile(r"(^|/)src/(?:test|it)/")


@dataclass
class Report:
    """The findings of a run, and what the run could not check."""

    findings: list[sarif.Finding] = field(default_factory=list)
    open_chains: int = 0
    unreadable: list[str] = field(default_factory=list)
    _seen: dict[str, int] = field(default_factory=dict)

    def add(self, rule: str, uri: str, line: int, message: str, key: str, level: str = "warning") -> None:
        """Adds a finding with a fingerprint keyed on what it names, and an index for repeats."""
        occurrence = self._seen.get(f"{rule}:{uri}:{key}", 0)
        self._seen[f"{rule}:{uri}:{key}"] = occurrence + 1
        self.findings.append(
            sarif.Finding(
                rule_id=rule,
                message=message,
                uri=uri,
                start_line=line,
                level=level,
                fingerprint_key=f"{rule}:{key}:{occurrence}",
            )
        )


class MavenBuildRunner:
    """Checks the target's Maven build files in-process."""

    def __init__(self, config: Configuration | None = None) -> None:
        """Creates the runner.

        Args:
            config: The resolved configuration, for the setting maven_test_fixtures.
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
        """Reads the target's Maven files and returns the findings."""
        root = context.target_path.resolve()
        every = _walk(root, context.scope)
        fixtures_read = self._config.maven_test_fixtures() if self._config else False
        files = every if fixtures_read else [relative for relative in every if not _FIXTURE.search(relative)]
        poms = [relative for relative in files if relative.rsplit("/", 1)[-1] == "pom.xml"]
        maven_files = [relative for relative in files if _is_maven_file(relative)]
        if not poms and not maven_files:
            return base.RunnerResult(
                tool_id=TOOL_ID,
                status=base.RunnerStatus.SKIPPED,
                sarif=None,
                message="The target has no Maven file, so the Maven build check did not run.",
            )
        report = check(root, files)
        message = (
            f"The Maven build check read {len(poms)} pom.xml file(s) and reported {len(report.findings)} finding(s)."
        )
        if report.open_chains:
            message += (
                f" For {report.open_chains} pom(s), a parent comes from a repository or lies outside the target, so"
                " the plugin version rule skipped them."
            )
        fixtures = sum(1 for relative in every if _FIXTURE.search(relative) and _is_maven_file(relative))
        if fixtures and not fixtures_read:
            message += (
                f" It skipped {fixtures} Maven file(s) in `src/test` and `src/it`, which are test fixtures. The"
                " setting maven_test_fixtures reads them."
            )
        if report.unreadable:
            message += f" It could not read {len(report.unreadable)} Maven file(s), which are over 2 MB or not XML."
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)


def check(root: Path, files: list[str]) -> Report:
    """Returns the findings of the target's Maven files.

    Args:
        root: The target folder, resolved.
        files: Each file in the scan scope, relative to the root.
    """
    report = Report()
    poms: dict[str, Element] = {}
    for relative in files:
        if relative.rsplit("/", 1)[-1] == "pom.xml":
            try:
                poms[relative] = maven_pom.read(root / relative)
            except maven_pom.PomError:
                report.unreadable.append(relative)
    own = {_coordinates(pom) for pom in poms.values()}
    for relative, pom in poms.items():
        chain, complete = maven_pom.parent_chain(root, root / relative, pom)
        defined = maven_pom.properties(chain)
        _check_pom(report, relative, pom, defined, own)
        if complete:
            _check_plugin_versions(report, relative, pom, chain)
        else:
            report.open_chains += 1
    for relative in files:
        name = relative.rsplit("/", 1)[-1]
        if relative == _EXTENSIONS or relative.endswith("/" + _EXTENSIONS):
            _check_core_extensions(report, root, relative)
        elif "settings" in name.lower() and name.lower().endswith(".xml"):
            _check_settings(report, root, relative)
        if relative == _WRAPPER or relative.endswith("/" + _WRAPPER):
            _check_wrapper(report, root, relative)
        # A pom's properties reach neither the resolver's configuration nor a system property, so a TLS
        # property there only configures a plugin, such as the system properties of surefire's tests.
        if name != "pom.xml" and (name in _TEXT_NAMES or name.lower().endswith(_TEXT_SUFFIXES)):
            _check_tls(report, root, relative)
    return report


def version_kind(version: str) -> str | None:
    """Returns how a version can move between builds: "range", "meta", "snapshot", or None when it is exact.

    A range starts with `[` or `(`. `[1.0]` is one exact version, as in Maven's resolver. A prefix such as
    `[1.*]`, or a list with a comma, is a range.
    """
    value = version.strip()
    if value in ("LATEST", "RELEASE"):
        return "meta"
    if value.startswith(("[", "(")):
        inner = value[1:-1].strip() if value.endswith("]") and value.startswith("[") else None
        if inner is not None and "," not in inner and "[" not in inner and not inner.endswith(".*"):
            return None
        return "range"
    if value.endswith("SNAPSHOT") and not _TIMESTAMPED.search(value):
        return "snapshot"
    return None


def _coordinates(pom: Element) -> tuple[str, str]:
    """Returns a pom's groupId, inherited from its parent when absent, and its artifactId."""
    parent = pom.child("parent")
    group = pom.text_of("groupId") or (parent.text_of("groupId") if parent is not None else "")
    return group, pom.text_of("artifactId")


def _check_pom(
    report: Report, relative: str, pom: Element, defined: dict[str, maven_pom.Property], own: set[tuple[str, str]]
) -> None:
    """Reports the versions, repositories, and extensions of one pom and of each of its profiles."""
    parent = pom.child("parent")
    if parent is not None:
        _version(report, relative, parent, "parent", defined, own)
    # A plugin often appears twice, once in `<pluginManagement>` and once in `<plugins>`. One note covers it.
    noted: set[str] = set()
    for container in [pom, *_profiles(pom)]:
        for holder in (container, container.child("dependencyManagement")):
            for dependency in maven_pom.dependencies(holder):
                _version(report, relative, dependency.element, "dependency", defined, own)
        build = container.child("build")
        for plugin in _plugins(build):
            _version(report, relative, plugin, "plugin", defined, own)
            for dependency in maven_pom.dependencies(plugin):
                _version(report, relative, dependency.element, "plugin dependency", defined, own)
            if plugin.text_of("extensions").strip() == "true" and _plugin_key(plugin) not in noted:
                noted.add(_plugin_key(plugin))
                _extension(report, relative, plugin, "The plugin", defined)
        extensions = build.child("extensions") if build is not None else None
        for extension in extensions.children_named("extension") if extensions is not None else []:
            _version(report, relative, extension, "extension", defined, own)
            _extension(report, relative, extension, "The extension", defined)
        _check_repositories(report, relative, container, defined)
        distribution = container.child("distributionManagement")
        for tag in ("repository", "snapshotRepository"):
            node = distribution.child(tag) if distribution is not None else None
            if node is not None:
                _url(report, relative, node.child("url"), f"The distribution {tag}", defined, upload=True)


def _profiles(pom: Element) -> list[Element]:
    """Returns the pom's profiles."""
    block = pom.child("profiles")
    return list(block.children_named("profile")) if block is not None else []


def _plugins(build: Element | None) -> list[Element]:
    """Returns the plugins of a build, in `<plugins>` and in `<pluginManagement>`."""
    if build is None:
        return []
    found = []
    for holder in (build, build.child("pluginManagement")):
        block = holder.child("plugins") if holder is not None else None
        found.extend(block.children_named("plugin") if block is not None else [])
    return found


def _version(
    report: Report,
    relative: str,
    element: Element,
    what: str,
    defined: dict[str, maven_pom.Property],
    own: set[tuple[str, str]],
) -> None:
    """Reports a version that can change between builds, unless the target builds the artifact itself."""
    node = element.child("version")
    if node is None or not node.text:
        return
    resolved = maven_pom.resolve(node.text, defined)
    if resolved is None:
        return
    value = resolved[0]
    kind = version_kind(value)
    if kind is None:
        return
    group = _resolved(element.text_of("groupId"), defined) or (_DEFAULT_PLUGIN_GROUP if what == "plugin" else "")
    artifact = _resolved(element.text_of("artifactId"), defined)
    if (group, artifact) in own:
        return
    reason = {
        "range": "is a range, so each build can resolve a different version",
        "meta": "asks for the newest version at each build. Maven has deprecated LATEST and RELEASE",
        "snapshot": "is a snapshot of an artifact that the target does not build, so its content can change",
    }[kind]
    shown = value if value == node.text else f"{node.text}, which is {value}"
    report.add(
        RULE_UNPINNED,
        relative,
        node.line,
        f"The {what} `{group}:{artifact}` has the version `{shown}`, which {reason}. A build then can take a"
        " version that no one reviewed. Pin one exact release version.",
        f"{what}:{group}:{artifact}",
    )


def _resolved(value: str, defined: dict[str, maven_pom.Property]) -> str:
    """Returns a value with its `${name}` references resolved, or the value as written when one stays open."""
    resolved = maven_pom.resolve(value, defined) if value else None
    return resolved[0] if resolved else value


def _extension(
    report: Report, relative: str, element: Element, what: str, defined: dict[str, maven_pom.Property]
) -> None:
    """Reports a build extension as a note."""
    group = element.text_of("groupId") or (_DEFAULT_PLUGIN_GROUP if what == "The plugin" else "")
    artifact = element.text_of("artifactId")
    resolved = maven_pom.resolve(element.text_of("version"), defined) if element.text_of("version") else None
    version = f":{resolved[0]}" if resolved else ""
    report.add(
        RULE_EXTENSION,
        relative,
        element.line,
        f"{what} `{group}:{artifact}{version}` is a build extension. It loads into Maven itself and runs in each"
        " build, before the build's own plugins, and it can change how Maven resolves and downloads artifacts."
        " Keep it only when the build needs it, from a source you trust, at an exact version.",
        f"{group}:{artifact}",
        level="note",
    )


def _check_repositories(
    report: Report, relative: str, container: Element, defined: dict[str, maven_pom.Property]
) -> None:
    """Reports the repositories and plugin repositories of a pom, a profile, or a settings profile."""
    for block_tag, item_tag, what in (
        ("repositories", "repository", "The repository"),
        ("pluginRepositories", "pluginRepository", "The plugin repository"),
    ):
        block = container.child(block_tag)
        for repository in block.children_named(item_tag) if block is not None else []:
            name = repository.text_of("id") or repository.text_of("url")
            _url(report, relative, repository.child("url"), f"{what} `{name}`", defined)
            for policy_tag in ("releases", "snapshots"):
                policy = repository.child(policy_tag)
                node = policy.child("checksumPolicy") if policy is not None else None
                if node is not None and node.text.strip().lower() == "ignore":
                    report.add(
                        RULE_CHECKSUMS,
                        relative,
                        node.line,
                        f"{what} `{name}` sets `checksumPolicy` to `ignore` for its {policy_tag}. Maven then takes"
                        " an artifact whose checksum does not match, which hides a corrupt or altered download."
                        " Use `fail`, or remove the setting to get Maven's default warning.",
                        f"{name}:{policy_tag}",
                    )


def _url(
    report: Report,
    relative: str,
    node: Element | None,
    what: str,
    defined: dict[str, maven_pom.Property],
    upload: bool = False,
) -> None:
    """Reports a URL over plain HTTP to a host that is not local."""
    if node is None or not node.text:
        return
    resolved = maven_pom.resolve(node.text, defined)
    if resolved is None or not _is_plain_http(resolved[0]):
        return
    effect = (
        "A deploy over it sends the artifacts and the credentials in clear text, and anyone on the path can change"
        " them."
        if upload
        else "Anyone on the network path can change what the build downloads. Maven 3.8.1 and later block it by"
        " default, but an older Maven or a settings file can allow it."
    )
    report.add(
        RULE_PLAIN_HTTP,
        relative,
        node.line,
        f"{what} uses plain HTTP: `{resolved[0]}`. {effect} Use its HTTPS address.",
        resolved[0],
    )


def _is_plain_http(url: str) -> bool:
    """Returns whether a URL uses plain HTTP to a host that Maven does not count as local."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    return parts.scheme.lower() == "http" and (parts.hostname or "") not in _LOCAL_HOSTS


def _check_plugin_versions(
    report: Report, relative: str, pom: Element, chain: list[tuple[Path, Element]]
) -> None:
    """Reports a build plugin of this pom that no pom of its chain gives a version, as Maven's model builder does.

    Maven checks the model after it adds the active profiles. ForePass cannot tell which profiles are active, so
    a version in any profile counts, and the plugins of a profile that is active by default are checked too.
    """
    versioned: set[str] = set()
    for _, ancestor in chain:
        for container in [ancestor, *_profiles(ancestor)]:
            for plugin in _plugins(container.child("build")):
                if plugin.text_of("version"):
                    versioned.add(_plugin_key(plugin))
    checked = []
    for container in [pom, *(profile for profile in _profiles(pom) if _active_by_default(profile))]:
        build = container.child("build")
        block = build.child("plugins") if build is not None else None
        checked.extend(block.children_named("plugin") if block is not None else [])
    for plugin in checked:
        key = _plugin_key(plugin)
        if plugin.text_of("version") or key in versioned:
            continue
        report.add(
            RULE_PLUGIN_VERSION,
            relative,
            plugin.line,
            f"The plugin `{key}` has no version, and no pom of its parent chain manages one. Maven then picks a"
            " version for each build, so a build can change with no change to the code. Maven warns about it too."
            " Give the plugin a version, here or in `<pluginManagement>`.",
            key,
        )


def _active_by_default(profile: Element) -> bool:
    """Says whether a profile has `<activeByDefault>true</activeByDefault>`."""
    activation = profile.child("activation")
    return activation is not None and activation.text_of("activeByDefault").strip() == "true"


def _plugin_key(plugin: Element) -> str:
    """Returns a plugin's groupId:artifactId, with Maven's default plugin group."""
    return f"{plugin.text_of('groupId') or _DEFAULT_PLUGIN_GROUP}:{plugin.text_of('artifactId')}"


def _check_settings(report: Report, root: Path, relative: str) -> None:
    """Reports the mirrors and repositories of a Maven settings file over plain HTTP."""
    settings = _read_xml(root / relative)
    if settings is None or settings.tag != "settings":
        return
    mirrors = settings.child("mirrors")
    for mirror in mirrors.children_named("mirror") if mirrors is not None else []:
        name = mirror.text_of("id") or mirror.text_of("url")
        # Maven merges the mirrors of its settings files by id, so this id replaces the blocker of Maven's own
        # settings. Unless it still blocks `external:http:*`, it turns the block off.
        blocks = mirror.text_of("blocked").strip() == "true" and mirror.text_of("mirrorOf").strip() == _HTTP_EXTERNAL
        if name == _HTTP_BLOCKER and not blocks:
            report.add(
                RULE_PLAIN_HTTP,
                relative,
                mirror.line,
                f"The mirror `{_HTTP_BLOCKER}` is redefined so that it no longer blocks `{_HTTP_EXTERNAL}`. This"
                " turns off Maven's block of repositories over plain HTTP. Anyone on the network path can then"
                " change what the build downloads. Remove this mirror, and move each repository to HTTPS.",
                _HTTP_BLOCKER,
            )
            continue
        if mirror.text_of("blocked").strip() == "true":
            continue
        _url(report, relative, mirror.child("url"), f"The mirror `{name}`", {})
    for profile in _profiles(settings):
        _check_repositories(report, relative, profile, {})


def _check_core_extensions(report: Report, root: Path, relative: str) -> None:
    """Reports each core extension of `.mvn/extensions.xml` as a note."""
    extensions = _read_xml(root / relative)
    if extensions is None or extensions.tag != "extensions":
        return
    for extension in extensions.children_named("extension"):
        _extension(report, relative, extension, "The core extension", {})


def _check_wrapper(report: Report, root: Path, relative: str) -> None:
    """Reports a Maven wrapper download over plain HTTP, and a distribution with no checksum."""
    text = _read_text(root / relative)
    if text is None:
        return
    entries = {entry.key: entry for entry in java_properties.parse(text).entries}
    for key in ("distributionUrl", "wrapperUrl"):
        entry = entries.get(key)
        if entry is not None and _is_plain_http(entry.value):
            report.add(
                RULE_PLAIN_HTTP,
                relative,
                entry.line,
                f"The wrapper's `{key}` uses plain HTTP: `{entry.value}`. Anyone on the network path can change the"
                " Maven that each build downloads and runs. Use its HTTPS address.",
                key,
            )
    distribution = entries.get("distributionUrl")
    if distribution is not None and "distributionSha256Sum" not in entries:
        report.add(
            RULE_WRAPPER,
            relative,
            distribution.line,
            "The Maven wrapper downloads Maven with no `distributionSha256Sum`, so it runs whatever the server"
            " sends. Add the SHA-256 sum of the distribution that `distributionUrl` names.",
            "distributionSha256Sum",
            level="note",
        )


def _check_tls(report: Report, root: Path, relative: str) -> None:
    """Reports a Maven property that turns off TLS certificate checks."""
    text = _read_text(root / relative)
    if text is None or ("maven.wagon.http.ssl" not in text and "https.securityMode" not in text):
        return
    name_only = relative.rsplit("/", 1)[-1].lower()
    # A settings file sets properties through its profiles. They reach the resolver's configuration, but only
    # `-D` options become the system properties where Wagon reads its switches.
    in_settings = "settings" in name_only and name_only.endswith(".xml")
    for match in _TLS_OFF.finditer(text):
        if in_settings and match.group("mode") is None:
            continue
        name = match.group("name") or match.group("mode")
        report.add(
            RULE_TLS_OFF,
            relative,
            text.count("\n", 0, match.start()) + 1,
            f"`{name}` turns off the check of the repository's TLS certificate. Anyone on the network path can then"
            " pose as the repository and change what the build downloads. Remove it, and trust the repository's"
            " certificate authority instead.",
            name,
        )


def _is_maven_file(relative: str) -> bool:
    """Returns whether a file is one of Maven's own, besides a pom."""
    name = relative.rsplit("/", 1)[-1]
    return (
        name == "pom.xml"
        or relative.endswith(_WRAPPER)
        or relative.endswith(_EXTENSIONS)
        or relative.endswith(".mvn/maven.config")
        or relative.endswith(".mvn/jvm.config")
        or ("settings" in name.lower() and name.lower().endswith(".xml"))
    )


def _read_xml(path: Path) -> Element | None:
    """Reads an XML file of Maven's, or returns None when it cannot."""
    try:
        return maven_pom.read(path)
    except maven_pom.PomError:
        return None


def _read_text(path: Path) -> str | None:
    """Reads a text file as UTF-8, or returns None when it is too large or binary."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _walk(root: Path, scope: ScanScope) -> list[str]:
    """Returns each regular file in the scope, as a sorted target-relative path."""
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
