# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 20bca80e-6557-4c6e-b7ec-59ed73423653
# Created: 2026

# COMPONENT: ForePassToolParts
# PURPOSE: Reads and writes tools.parts.toml, the record of each part of each tool that ForePass pins, with its
#   baseline at pin time: its repository, tag, commit, license, and owner (#489, #490).
# RELATES: [[ForePassToolLock]] [[ForePassToolsCheck]] [[ForePassRefreshToolParts]]
# FLOW: tools check or scripts/refresh_tool_parts.py -> load -> parts -> dumps -> tools.parts.toml

"""The record of each part of each tool that ForePass pins.

A part is a package or an image that a tool is made of. For a tool that runs
an upstream image, the parts are the image and the tool's own package. For a
self-built image, the parts are what its Dockerfile, build script, and
requirement files name: a base image, jars, and Python, npm, NuGet, or Ubuntu
packages. The user chose on 28 December 2026 that a package that npm or Ubuntu
brings in is not a part. A Python image pins every package that it holds, each
with its hash, so each one is a part, as the user chose on 30 December 2026
(#319).

Each part names its package by a package URL (purl), or its image by a
reference with a digest. Its baseline records what its source showed at pin
time, so that `forepass tools check` can report a change.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path

from forepass.core.errors import ForePassError

FILE_NAME = "tools.parts.toml"

# The purl types that a part may use, from the purl specification's list of types.
PURL_TYPES = ("maven", "pypi", "npm", "nuget", "golang", "hackage", "github", "deb")
_PURL = re.compile(r"^pkg:(?P<type>[a-z]+)/(?P<path>[^@?#]+)@(?P<version>[^?#]+)(?:\?(?P<qualifiers>[^#]*))?$")
_IMAGE = re.compile(r"^(?P<name>[a-z0-9][a-z0-9._/-]*)(?::(?P<tag>[A-Za-z0-9._-]+))?@(?P<digest>sha256:[0-9a-f]{64})$")
_REPOSITORY = re.compile(r"^https://[a-z0-9.-]+(?:/[A-Za-z0-9._-]+)+$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")

_HEADER = """\
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: cc5ad604-d0ca-4197-8ac4-c1c5a58b5680
# Created: 2026

# Each part of each tool in tools.lock, with its baseline at pin time (#489, #490).
# A part is a package, named by its package URL, or an image, named by its digest.
# For a self-built image, the parts are what its Dockerfile and build script name.
# ForePass's own runtime dependencies in pyproject.toml are parts that the user
# "forepass" uses (#499). A test checks that this file and those files agree.
#
# Edit the identity of a part by hand: name, package or image, used_by, main_of,
# named_in, and repository or tag when the refresh script cannot find them.
# scripts/refresh_tool_parts.py fills the rest from each part's own registry,
# git ls-remote, and GitHub's API. Review its diff, then commit.
"""


@dataclass(frozen=True)
class Part:
    """One part of one or more tools.

    Attributes:
        name: A short name, such as "pitest" or "eclipse-temurin 21".
        package: The package URL, such as "pkg:maven/org.pitest/pitest@1.31.0". Empty for an image.
        image: The image reference with its digest. Empty for a package. A tag in the reference, such as
            "21-jdk-noble", floats: its owner moves it to each new build.
        image_tag: For an image whose reference has no tag, the release's tag whose digest ForePass pinned, such
            as "v2.16.1". A person writes it after checking the digest. A release's tag should never move.
        used_by: The identifiers of the tools in tools.lock that hold the part.
        main_of: The tool whose version the part is, such as "pit" for pitest. Empty for another part.
        named_in: The files that name the part, relative to the repository root.
        bundles: For a release, the packages that it holds, as globs of the GitHub Advisory Database's names, such
            as "net.sourceforge.pmd:*". An advisory of the release's repository applies when it names one of them,
            or the repository itself.
        cpe: The part's names in NVD's dictionary, with no version, such as "cpe:2.3:a:palletsprojects:jinja".
            Handlebars has two, since NVD files its CVEs under two vendors. It is ("none",) when the dictionary has
            none, or when a search by CPE would mislead, as for an Ubuntu package. A person writes it from NVD's
            dictionary, and the search of NVD by CPE reads it.
        repository: The part's source repository, such as "https://github.com/hcoop/pitest". Empty when it has none.
        tag: The tag of the release in the repository.
        commit: The commit that the tag named at pin time. For an annotated tag, the commit that it points at.
        license: The SPDX license of the repository at the tag, from GitHub's API, or written by hand from the
            license file when GitHub names none.
        declared_license: The license that the part's registry declares, as the registry writes it.
        owner_id: The ID of the repository's owner on GitHub or GitLab, which stays the same when the owner is
            renamed.
        repository_id: The ID of the repository on GitHub or GitLab, which stays the same when it is renamed or
            moved.
        note: Why a field of the baseline is empty, such as "an Ubuntu package", or where a value of by_hand
            came from.
        by_hand: The fields that a person wrote, such as "license" from the license file at the tag. The refresh
            script never changes them, and it clears them when the part's version changes.
        maintainers: The names that may publish the package, from a registry that lists them: PyPI, npm, NuGet, or
            Hackage. The refresh script fills them. The first list is from 29 December 2026, not from pin time.
    """

    name: str
    used_by: tuple[str, ...]
    named_in: tuple[str, ...]
    package: str = ""
    image: str = ""
    main_of: str = ""
    repository: str = ""
    tag: str = ""
    commit: str = ""
    license: str = ""
    declared_license: str = ""
    owner_id: int = 0
    repository_id: int = 0
    note: str = ""
    by_hand: tuple[str, ...] = ()
    bundles: tuple[str, ...] = ()
    cpe: tuple[str, ...] = ()
    image_tag: str = ""
    maintainers: tuple[str, ...] = ()

    @property
    def purl_type(self) -> str:
        """Returns the purl type, such as "maven", or "image" for an image."""
        return purl(self.package)[0] if self.package else "image"

    @property
    def version(self) -> str:
        """Returns the pinned version, or the image's tag."""
        if self.package:
            return purl(self.package)[2]
        match = _IMAGE.fullmatch(self.image)
        return (match.group("tag") or "") if match else ""

    @property
    def floats(self) -> bool:
        """Returns whether the part is an image whose reference names a tag, which moves to each new build."""
        return bool(self.image) and bool(self.version)


# The fields that the refresh script fills, and that a person may write by hand.
BASELINE = ("repository", "tag", "commit", "license", "declared_license", "owner_id", "repository_id", "maintainers")
# The registries that list who may publish a package.
MAINTAINER_TYPES = ("pypi", "npm", "nuget", "hackage")
_ORDER = [item.name for item in fields(Part)]
_IDENTITY = ("name", "package", "image", "image_tag", "used_by", "main_of", "named_in", "bundles", "cpe")
_ORDER = [*_IDENTITY, *[name for name in _ORDER if name not in _IDENTITY]]
_CPE = re.compile(r"^cpe:2\.3:[aho]:[^:*]+:[^:*]+$")
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")


def purl(text: str) -> tuple[str, str, str, dict[str, str]]:
    """Returns the type, the path, the version, and the qualifiers of a package URL.

    Raises:
        ForePassError: If the text is not a package URL of a known type.
    """
    match = _PURL.fullmatch(text)
    if match is None or match.group("type") not in PURL_TYPES:
        raise ForePassError(f"'{text}' is not a package URL of a type that ForePass reads: {', '.join(PURL_TYPES)}.")
    qualifiers = {}
    for pair in filter(None, (match.group("qualifiers") or "").split("&")):
        key, _, value = pair.partition("=")
        qualifiers[key] = value
    return match.group("type"), match.group("path"), match.group("version"), qualifiers


def image_parts(reference: str) -> tuple[str, str, str]:
    """Returns the name, the tag, and the digest of an image reference.

    Raises:
        ForePassError: If the reference has no digest.
    """
    match = _IMAGE.fullmatch(reference)
    if match is None:
        raise ForePassError(f"'{reference}' is not an image reference with a sha256 digest.")
    return match.group("name"), match.group("tag") or "", match.group("digest")


def load(path: Path) -> list[Part]:
    """Reads and checks the record.

    Raises:
        ForePassError: If the file is missing, is not valid TOML, or a part breaks a rule.
    """
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ForePassError(f"ForePass could not read {path}: {error}.") from error
    except tomllib.TOMLDecodeError as error:
        raise ForePassError(f"{path} is not valid TOML: {error}.") from error
    extra = set(data) - {"part"}
    if extra:
        raise ForePassError(f"{path} has the table(s) {', '.join(sorted(extra))}. It holds only [[part]].")
    entries = data.get("part", [])
    if not isinstance(entries, list):
        raise ForePassError(f"{path} must hold its parts as [[part]] tables.")
    return check([_read(index, entry) for index, entry in enumerate(entries, start=1)])


def _read(index: int, entry: object) -> Part:
    """Returns one part from its table, or raises a literate error."""
    if not isinstance(entry, dict):
        raise ForePassError(f"Part {index} of {FILE_NAME} is not a table.")
    unknown = set(entry) - set(_ORDER)
    if unknown:
        raise ForePassError(f"Part {index} of {FILE_NAME} has the unknown key(s) {', '.join(sorted(unknown))}.")
    values: dict[str, object] = {}
    for item in fields(Part):
        if item.name not in entry:
            continue
        value = entry[item.name]
        if item.name in ("used_by", "named_in", "by_hand", "bundles", "cpe", "maintainers"):
            if not isinstance(value, list) or not all(isinstance(text, str) and text for text in value):
                raise ForePassError(f"Part {index} of {FILE_NAME}: '{item.name}' is a list of names.")
            value = tuple(value)
        elif item.name in ("owner_id", "repository_id"):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ForePassError(f"Part {index} of {FILE_NAME}: '{item.name}' is a whole number.")
        elif not isinstance(value, str):
            raise ForePassError(f"Part {index} of {FILE_NAME}: '{item.name}' is text.")
        values[item.name] = value
    for required in ("name", "used_by", "named_in"):
        if not values.get(required):
            raise ForePassError(f"Part {index} of {FILE_NAME} has no '{required}'.")
    return Part(**values)  # type: ignore[arg-type]


def check(parts: Sequence[Part]) -> list[Part]:
    """Checks the rules that span the fields of a part, and the parts as a whole.

    Raises:
        ForePassError: If a part breaks a rule.
    """
    seen: set[str] = set()
    for part in parts:
        label = f"The part '{part.name}' of {FILE_NAME}"
        if bool(part.package) == bool(part.image):
            raise ForePassError(f"{label} names a package or an image, and not both.")
        if part.package:
            purl(part.package)
        else:
            image_parts(part.image)
        identity = part.package or part.image
        if identity in seen:
            raise ForePassError(f"{label} repeats {identity}. Name each tool that uses it in used_by.")
        seen.add(identity)
        if part.main_of and part.main_of not in part.used_by:
            raise ForePassError(f"{label} is the main part of '{part.main_of}', which its used_by does not name.")
        if part.repository and not _REPOSITORY.fullmatch(part.repository):
            raise ForePassError(f"{label} has the repository '{part.repository}', which is not an HTTPS URL.")
        if part.commit and not _COMMIT.fullmatch(part.commit):
            raise ForePassError(f"{label} has the commit '{part.commit}', which is not a full SHA-1.")
        for name in part.by_hand:
            if name not in BASELINE or not getattr(part, name):
                raise ForePassError(f"{label} names '{name}' in by_hand, which is not a field of its baseline"
                                    " with a value.")
        if part.cpe != ("none",) and any(not _CPE.fullmatch(name) for name in part.cpe):
            raise ForePassError(f"{label} has the CPE {list(part.cpe)}, in which each name is not"
                                " cpe:2.3:a:vendor:product, or which is not [\"none\"].")
        if part.bundles and part.purl_type != "github":
            raise ForePassError(f"{label} names bundles, which only a release of a repository has.")
        if part.image and not part.floats and not part.image_tag:
            raise ForePassError(f"{label} is an image with no tag, so it needs image_tag, the release's tag whose"
                                " digest ForePass pinned.")
        if part.image_tag and (part.package or part.floats or not _TAG.fullmatch(part.image_tag)):
            raise ForePassError(f"{label} has an image_tag, which only an image with no tag in its reference has.")
        if part.maintainers and part.purl_type not in MAINTAINER_TYPES:
            raise ForePassError(f"{label} has maintainers, which only a package of {', '.join(MAINTAINER_TYPES)}"
                                " has.")
        if part.by_hand and not part.note:
            raise ForePassError(f"{label} has values written by hand, and no note that names their source.")
    return list(parts)


def _value(value: object) -> str:
    """Returns one TOML value: text, a whole number, or a list of text."""
    if isinstance(value, int):
        return str(value)
    if isinstance(value, tuple):
        return "[" + ", ".join(_value(item) for item in value) + "]"
    text = str(value)
    if any(ord(char) < 0x20 or char in '"\\' for char in text):
        raise ForePassError(f"The text '{text}' has a character that the record does not allow.")
    return f'"{text}"'


def dumps(parts: Iterable[Part]) -> str:
    """Returns the record as TOML, with the header and the keys in a fixed order. Empty fields are left out."""
    lines = [_HEADER]
    for part in parts:
        lines.append("[[part]]")
        for name in _ORDER:
            value = getattr(part, name)
            if value or name in ("used_by", "named_in"):
                lines.append(f"{name} = {_value(value)}")
        lines.append("")
    return "\n".join(lines)


def path_beside(lock: Path) -> Path:
    """Returns the record's path beside tools.lock."""
    return lock.parent / FILE_NAME


@dataclass
class Coverage:
    """How the record covers the tools of tools.lock.

    Attributes:
        missing: Each tool in tools.lock that no part names in used_by.
        unknown: Each tool that a part names in used_by, which tools.lock does not hold.
        mains: The main part of each tool, by tool.
    """

    missing: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    mains: dict[str, list[str]] = field(default_factory=dict)


def coverage(parts: Sequence[Part], tool_ids: Iterable[str], extra: Iterable[str] = ()) -> Coverage:
    """Returns how the parts cover the tools. Each name in extra is a known user of a part outside tools.lock."""
    known = set(tool_ids)
    used = {tool for part in parts for tool in part.used_by}
    result = Coverage(missing=sorted(known - used), unknown=sorted(used - known - set(extra)))
    for part in parts:
        if part.main_of:
            result.mains.setdefault(part.main_of, []).append(part.name)
    return result
