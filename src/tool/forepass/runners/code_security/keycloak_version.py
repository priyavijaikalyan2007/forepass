# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b8c469d5-5eb4-4dd1-9562-20853ad0b292
# Created: 2026

# COMPONENT: ForePassKeycloakVersionCheck
# PURPOSE: Reports a Keycloak version that is behind its supported release, and a provider built against a
#   Keycloak version other than the base image's.
# RELATES: [[ForePassKeycloakReleaseData]], [[ForePassMavenPomReader]], [[ForePassJavaServicesCheck]]
# FLOW: pom.xml + Dockerfile -> Keycloak versions -> release data -> findings
# SECURITY: Reads the target's files and runs nothing. The release data is pinned, so the check is offline.

"""The Keycloak version check.

Keycloak fixes its own flaws in patch releases of its latest minor line, and
the advisory data that dependency scanners read does not list most of them
for Keycloak's Maven packages. So ForePass compares the Keycloak version of
the target with pinned release data. The check reports:

- `keycloak-version.behind`, a warning: a Keycloak version behind the latest
  release of its line, or on a line that Keycloak no longer supports.
- `keycloak-version.provider-mismatch`, a warning: a provider built against a
  Keycloak version other than the one that the Dockerfile's base image runs.

It reads the version of each Keycloak server artifact in a `pom.xml`, through
its properties and parent poms in the target, and the tag of each official
Keycloak base image in a Dockerfile. A version that it cannot tell, such as a
`SNAPSHOT`, a Red Hat build, or an image without a version tag, gives no
finding.

Keycloak's `RELEASES.md` says that the latest minor release receives patch
releases, and that the previous minor release is no longer supported when a
new one ships. After a new major release, the last minor line of the previous
major receives six months of patch releases.
"""

import datetime
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import sarif
from forepass.runners import base
from forepass.runners.code_security import hadolint, keycloak_releases, keycloak_spi, maven_pom
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "keycloak-version"
RULE_PREFIX = "keycloak-version."
RULE_BEHIND = RULE_PREFIX + "behind"
RULE_MISMATCH = RULE_PREFIX + "provider-mismatch"

_INFO_URI = "https://github.com/keycloak/keycloak/blob/main/RELEASES.md"
_KEYCLOAK_GROUP = "org.keycloak"
# The artifacts whose version is the server's: the artifacts that the server ships, and the poms that
# Keycloak versions with the server. The admin client and the other client libraries have their own versions.
VERSION_COORDINATES = frozenset({(_KEYCLOAK_GROUP, artifact) for artifact in keycloak_spi.SERVER_ARTIFACTS}) | {
    keycloak_spi.KEYCLOAK_ROOT,
    ("org.keycloak.bom", "keycloak-spi-bom"),
    ("org.keycloak.bom", "keycloak-bom-parent"),
}
# The official images, on Quay and on Docker Hub.
OFFICIAL_IMAGES = frozenset(
    {
        "quay.io/keycloak/keycloak",
        "keycloak/keycloak",
        "docker.io/keycloak/keycloak",
        "index.docker.io/keycloak/keycloak",
    }
)
# An image tag: `26.8.3`, an image rebuild such as `26.8.3-0`, or a line such as `26.8`.
_TAG = re.compile(r"^(?P<line>\d+\.\d+)(?:\.(?P<patch>\d+)(?:-\d+)?)?$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_ARG = re.compile(r"^ARG\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?:=(?P<value>\S*))?", re.IGNORECASE)
_FROM = re.compile(r"^FROM\s+(?P<rest>.*)$", re.IGNORECASE)
_VARIABLE = re.compile(r"\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?::-(?P<default>[^}]*))?\}|\$(?P<bare>[A-Za-z_]\w*)")
_MAJOR_OVERLAP_DAYS = 183
_STALE_DAYS = 45


@dataclass(frozen=True)
class Sighting:
    """One Keycloak version in the target.

    Attributes:
        version: The version, such as "26.8.3", or a line, such as "26.8", for a floating image tag.
        written: The text as the file writes it, for the fingerprint.
        uri: The file, relative to the target root.
        line: The line that holds the version's literal.
        source: "pom" or "image".
    """

    version: str
    written: str
    uri: str
    line: int
    source: str


@dataclass
class Scan:
    """What the check read.

    Attributes:
        sightings: Each version that it could tell.
        poms: The pom.xml files that name a Keycloak artifact.
        dockerfiles: The Dockerfiles that use an official Keycloak image.
        unknown: The versions that it could not tell.
        unreadable: The pom.xml files that the reader refused.
        places: The file and line of each sighting, so that a property that several poms use counts once.
    """

    sightings: list[Sighting] = field(default_factory=list)
    poms: int = 0
    dockerfiles: int = 0
    unknown: int = 0
    unreadable: list[str] = field(default_factory=list)
    places: set[tuple[str, int]] = field(default_factory=set)


class KeycloakVersionRunner:
    """Checks the target's Keycloak versions in-process."""

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads the target's Keycloak versions and returns the findings."""
        root = context.target_path.resolve()
        scan = Scan()
        for relative in maven_pom.pom_files(root, context.scope):
            _read_pom(root, relative, scan)
        for relative in hadolint.dockerfiles(root, context.scope):
            _read_dockerfile(root, relative, scan)
        if not scan.poms and not scan.dockerfiles:
            return base.no_input(base.RunnerResult(
                tool_id=TOOL_ID,
                status=base.RunnerStatus.SKIPPED,
                sarif=None,
                message=(
                    "The target names no Keycloak artifact and no Keycloak image, so the version check did not run."
                ),
            ))
        findings = check(scan.sightings)
        message = (
            f"The Keycloak version check read {len(scan.sightings)} Keycloak version(s) in {scan.poms} pom.xml"
            f" file(s) and {scan.dockerfiles} Dockerfile(s). It used the release data of"
            f" {keycloak_releases.DATA_DATE}, and reported {len(findings)} finding(s)."
        )
        if scan.unknown:
            message += (
                f" It could not tell {scan.unknown} version(s), such as a SNAPSHOT, a property it could not"
                " resolve, or an image without a version tag."
            )
        if scan.unreadable:
            message += f" It could not read {len(scan.unreadable)} pom.xml file(s)."
        age = (datetime.date.today() - datetime.date.fromisoformat(keycloak_releases.DATA_DATE)).days
        if age > _STALE_DAYS:
            message += f" The release data is {age} days old, so a newer Keycloak release may be missing from it."
        log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(scan.unreadable))


def target_versions(root: Path, scope: ScanScope) -> frozenset[str]:
    """Returns the exact Keycloak versions that the target's poms and base images name."""
    scan = Scan()
    for relative in maven_pom.pom_files(root, scope):
        _read_pom(root, relative, scan)
    for relative in hadolint.dockerfiles(root, scope):
        _read_dockerfile(root, relative, scan)
    return frozenset(sighting.version for sighting in scan.sightings if _VERSION.match(sighting.version))


def check(sightings: list[Sighting]) -> list[sarif.Finding]:
    """Returns the findings for the Keycloak versions of a target."""
    findings = []
    # Two stages of one Dockerfile can name the same image, so each repeat gets its own fingerprint.
    seen: dict[tuple[str, str, str], int] = {}
    for sighting in sightings:
        key = (sighting.source, sighting.uri, sighting.written)
        occurrence = seen.get(key, 0)
        seen[key] = occurrence + 1
        finding = _behind(sighting, occurrence)
        if finding is not None:
            findings.append(finding)
    findings.extend(_mismatch(sightings))
    return findings


def _key(version: str) -> tuple[int, ...]:
    """Returns a version's sort key."""
    return tuple(int(part) for part in version.split("."))


def _line_of(version: str) -> str:
    """Returns the major.minor line of a version."""
    return ".".join(version.split(".")[:2])


_RELEASES = sorted(
    ((_key(version), version, date, frozenset(cves)) for version, date, cves in keycloak_releases.RELEASES),
    reverse=True,
)
LATEST = _RELEASES[0][1]


def supported_lines() -> frozenset[str]:
    """Returns the lines that receive patch releases on the data date, per Keycloak's RELEASES.md."""
    lines = {_line_of(LATEST)}
    major = _key(LATEST)[0]
    first = [date for key, _, date, _ in _RELEASES if key == (major, 0, 0)]
    data_date = datetime.date.fromisoformat(keycloak_releases.DATA_DATE)
    if first and (data_date - datetime.date.fromisoformat(first[0])).days <= _MAJOR_OVERLAP_DAYS:
        previous = [version for key, version, _, _ in _RELEASES if key[0] == major - 1]
        if previous:
            lines.add(_line_of(previous[0]))
    return frozenset(lines)


def latest_of_line(line: str) -> str | None:
    """Returns the latest release of a line, or None when the data has none."""
    for _, version, _, _ in _RELEASES:
        if _line_of(version) == line:
            return version
    return None


def new_cves(version: str) -> int:
    """Counts the CVE ids that the notes of later releases list and the notes of this release and earlier do not."""
    key = _key(version)
    later: set[str] = set()
    earlier: set[str] = set()
    for release_key, _, _, cves in _RELEASES:
        (later if release_key > key else earlier).update(cves)
    return len(later - earlier)


def _behind(sighting: Sighting, occurrence: int = 0) -> sarif.Finding | None:
    """Returns the finding of a version that is behind, or None."""
    line = _line_of(sighting.version)
    newest = latest_of_line(line)
    if newest is None:
        return None
    exact = _VERSION.match(sighting.version) is not None
    if exact and all(version != sighting.version for _, version, _, _ in _RELEASES):
        # A version newer than the data, or one that Keycloak never released, cannot be told.
        return None
    version = sighting.version if exact else newest
    supported = supported_lines()
    if line in supported and version == newest:
        return None
    named = f"Keycloak {sighting.version}" if exact else f"The Keycloak image tag {sighting.version}"
    count = new_cves(version)
    cves = (
        f" The release notes of later releases list {count} CVE id(s) that the notes of {version} and earlier"
        " do not."
        if count
        else ""
    )
    if line in supported:
        text = (
            f"{named} is behind {newest}, the latest release of the {line} line, as of"
            f" {keycloak_releases.DATA_DATE}. Keycloak puts security fixes in patch releases.{cves}"
            f" Update to {newest}."
        )
    else:
        lines = sorted(supported, key=_key, reverse=True)
        noun = "line" if len(lines) == 1 else "lines"
        text = (
            f"{named} is on the {line} line, which Keycloak no longer supports. As of"
            f" {keycloak_releases.DATA_DATE}, Keycloak puts security fixes only in the {_join(lines)} {noun}."
            f" The latest release is {LATEST}.{cves} Update to {LATEST}."
        )
    return sarif.Finding(
        rule_id=RULE_BEHIND,
        message=text,
        uri=sighting.uri,
        start_line=sighting.line,
        fingerprint_key=f"{RULE_BEHIND}:{sighting.source}:{sighting.written}:{occurrence}",
    )


def _mismatch(sightings: list[Sighting]) -> list[sarif.Finding]:
    """Returns a finding at each pom version when the poms and the base images name one other version each.

    The pairing is clear only when all the poms name one version and all the images name one other version.
    """
    built = {sighting.version for sighting in sightings if sighting.source == "pom"}
    images = [
        sighting for sighting in sightings if sighting.source == "image" and _VERSION.match(sighting.version)
    ]
    runs = {sighting.version for sighting in images}
    if len(built) != 1 or len(runs) != 1 or built == runs:
        return []
    image = images[0]
    findings = []
    seen: set[tuple[str, int]] = set()
    for sighting in sightings:
        if sighting.source != "pom" or (sighting.uri, sighting.line) in seen:
            continue
        seen.add((sighting.uri, sighting.line))
        findings.append(
            sarif.Finding(
                rule_id=RULE_MISMATCH,
                message=(
                    f"The provider builds against Keycloak {sighting.version}, but the base image at"
                    f" {image.uri}:{image.line} runs Keycloak {image.version}. Keycloak's guide marks some SPIs as"
                    " internal, which any release can change without notice, so the provider can fail to load."
                    " Use one Keycloak version in both."
                ),
                uri=sighting.uri,
                start_line=sighting.line,
                fingerprint_key=f"{RULE_MISMATCH}:{sighting.written}:{image.version}",
            )
        )
    return findings


def _join(items: list[str]) -> str:
    """Joins words with commas and "and"."""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _read_pom(root: Path, relative: str, scan: Scan) -> None:
    """Adds the Keycloak versions of one pom.xml to the scan."""
    try:
        pom = maven_pom.read(root / relative)
    except maven_pom.PomError:
        scan.unreadable.append(relative)
        return
    entries = list(_keycloak_entries(pom))
    if not entries:
        return
    scan.poms += 1
    chain, _ = maven_pom.parent_chain(root, root / relative, pom)
    if keycloak_spi.builds_keycloak(chain):
        # A module of Keycloak itself takes the version of the build.
        return
    defined = maven_pom.properties(chain)
    for written, element in entries:
        resolved = maven_pom.resolve(written, defined)
        if resolved is None or not _VERSION.match(resolved[0]):
            scan.unknown += 1
            continue
        value, holder = resolved
        if holder is not None:
            uri, line = holder.path.relative_to(root).as_posix(), holder.line
        else:
            uri, line = relative, element.line
        if (uri, line) in scan.places:
            continue
        scan.places.add((uri, line))
        scan.sightings.append(Sighting(value, written, uri, line, "pom"))


def _keycloak_entries(pom: maven_pom.Element) -> Iterator[tuple[str, maven_pom.Element]]:
    """Yields the written version and the version element of each Keycloak server artifact in a pom."""
    candidates = [*maven_pom.dependencies(pom), *maven_pom.dependencies(pom.child("dependencyManagement"))]
    for dependency in candidates:
        if (dependency.group_id, dependency.artifact_id) in VERSION_COORDINATES:
            node = dependency.element.child("version")
            if node is not None and node.text:
                yield node.text, node
    parent = pom.child("parent")
    if parent is not None and (parent.text_of("groupId"), parent.text_of("artifactId")) in VERSION_COORDINATES:
        node = parent.child("version")
        if node is not None and node.text:
            yield node.text, node


def _read_dockerfile(root: Path, relative: str, scan: Scan) -> None:
    """Adds the Keycloak versions of one Dockerfile's official base images to the scan."""
    try:
        text = (root / relative).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    arguments: dict[str, str] = {}
    seen_from = False
    used = False
    for line, instruction in _instructions(text):
        argument = _ARG.match(instruction)
        if argument is not None and not seen_from:
            # Only an ARG before the first FROM can feed a FROM line.
            arguments[argument.group("name")] = (argument.group("value") or "").strip("\"'")
            continue
        found = _FROM.match(instruction)
        if found is None:
            continue
        seen_from = True
        image = _image_of(found.group("rest"), arguments)
        if image is None:
            continue
        name, tag = image
        if name.lower() not in OFFICIAL_IMAGES:
            continue
        used = True
        match = _TAG.match(tag or "")
        if match is None:
            scan.unknown += 1
            continue
        version = f"{match.group('line')}.{match.group('patch')}" if match.group("patch") else match.group("line")
        scan.sightings.append(Sighting(version, f"{name}:{tag}", relative, line, "image"))
    if used:
        scan.dockerfiles += 1


def _instructions(text: str) -> Iterator[tuple[int, str]]:
    """Yields each instruction of a Dockerfile with its first line, joining continued lines."""
    pending: list[str] = []
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not pending and (not stripped or stripped.startswith("#")):
            continue
        if not pending:
            start = number
        if stripped.endswith("\\"):
            pending.append(stripped[:-1])
            continue
        pending.append(stripped)
        yield start, " ".join(part for part in pending if part and not part.startswith("#"))
        pending = []
    if pending:
        yield start, " ".join(pending)


def _image_of(rest: str, arguments: dict[str, str]) -> tuple[str, str | None] | None:
    """Returns the image name and tag of a FROM line, or None when a variable stays unresolved."""
    words = [word for word in rest.split() if not word.startswith("--")]
    if not words:
        return None

    def substitute(match: re.Match[str]) -> str:
        name = match.group("braced") or match.group("bare")
        value = arguments.get(name, "")
        return value or (match.group("default") or "")

    reference = _VARIABLE.sub(substitute, words[0])
    if not reference or "$" in reference:
        return None
    reference = reference.split("@", 1)[0]
    slash = reference.rfind("/")
    colon = reference.rfind(":")
    if colon > slash:
        return reference[:colon], reference[colon + 1:]
    return reference, None
