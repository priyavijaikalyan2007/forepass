# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5c64a16f-130b-494b-80f2-365cbf0ae969
# Created: 2026

# COMPONENT: ForePassToolsWatch
# PURPOSE: The source "watch" of `forepass tools check` (#492): compares each part of tools.parts.toml with its
#   baseline. It reads each repository's state, license, owner, and tag, each image tag's digest, and each
#   package's maintainers. It reads each notice of deprecation from the registries and the repository (#502).
# RELATES: [[ForePassToolsCheck]] [[ForePassToolParts]] [[ForePassHttpFetch]]
# FLOW: parts -> GitHub's API, git's ls-refs, each registry's manifest by HEAD, each registry's maintainers -> items
# SECURITY: Reads only fixed hosts, over HTTPS. A registry's token comes from that registry's own token host, which
#   ForePass names, and never from a host that an answer names. A manifest is read by HEAD, so no registry counts a
#   pull, and no layer or config is ever read.

"""The state of each part of ForePass's tools, against its baseline.

Each check gives items of one kind:

- `repository-archived`, `repository-inactive`, `repository-moved`,
  `repository-gone`, and `owner-changed`, from GitHub's API, by the
  repository's ID. An inactive repository is listed, not an item, unless the
  setting tools_check_inactive is "item", since no push can mean that a tool is
  complete.
- `repository-deprecated`, when the repository's description, or the README of
  an inactive repository, says that the project is deprecated, abandoned, or
  superseded.
- `package-deprecated`, when the package's registry marks it so in its own
  field, such as npm's `deprecated` or Maven's `<relocation>`.
- `license-changed`, when the default branch now has a definite SPDX license
  that is not the baseline's.
- `tag-moved` and `tag-gone`, from git's ls-refs on the repository.
- `image-newer-build`, when a floating tag such as `21-jdk-noble` names a new
  build, and `image-tag-moved` or `image-tag-gone`, when a release's tag such
  as `v2.16.1` changed.
- `maintainers-changed`, when the names that may publish a package changed.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime

from forepass.core import http_fetch, tool_parts
from forepass.tracks.tools_check import Item, Outcome, Unchecked, plain

# The hosts of this source. A registry's token host is fixed here, and never taken from an answer.
HOSTS = ("api.github.com", "github.com", "gitlab.ow2.org", "opendev.org", "registry-1.docker.io", "auth.docker.io",
         "ghcr.io", "gcr.io", "mcr.microsoft.com", "pypi.org", "registry.npmjs.org", "api.nuget.org",
         "azuresearch-usnc.nuget.org", "azuresearch-ussc.nuget.org", "hackage.haskell.org", "repo1.maven.org",
         "proxy.golang.org")
GITHUB = "https://api.github.com"
# The media types of an image index and of one manifest, OCI's and Docker's, so a registry answers with the stored
# manifest, whose digest is the pin's.
MANIFEST_TYPES = (
    "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
)
# Each registry that this source reads, with the URL of its token for one repository, or "" when it needs none.
_REGISTRIES = {
    "registry-1.docker.io": "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull",
    "ghcr.io": "https://ghcr.io/token?service=ghcr.io&scope=repository:{repo}:pull",
    "mcr.microsoft.com": "",
    "gcr.io": "https://gcr.io/v2/token?scope=repository:{repo}:pull",
}
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
# GitHub's answer for a license that it cannot name.
_NO_LICENSE = ("", "NOASSERTION", "NONE")
# A project's own notice that it is deprecated, abandoned, or superseded (#502). Each pattern names the project as
# its subject, as "This project is no longer maintained" does, or stands alone on its line, as "# Deprecated!"
# does, so that a deprecated option or a link to an archive does not count. Checked on request, tslint,
# golang/protobuf, and each README of the record on 29 December 2026.
_SUBJECT = (r"(this|the)\s+(project|repository|repo|library|package|tool|plugin|module|extension|analy[sz]ers?|"
            r"linter|action|software|code\s*base)")
_STATE = (r"(deprecated|unmaintained|abandoned|archived|obsolete|discontinued|superseded|end[- ]of[- ]life|"
          r"no\s+longer\s+(actively\s+)?(being\s+)?(maintained|developed|supported|updated))")
_NOTICES = (
    re.compile(rf"\b{_SUBJECT}\s+(is|has\s+been|was)\s+(now\s+|officially\s+)?{_STATE}", re.IGNORECASE),
    re.compile(r"^\W*(deprecated|unmaintained|archived|abandoned|discontinued|no\s+longer\s+maintained)\W*$",
               re.IGNORECASE),
    re.compile(r"^\W*(deprecat(ed|ion)(\s+(notice|warning))?)\s*[:!]", re.IGNORECASE),
)
# A Markdown link, whose text stays, and a bare URL or an HTML tag, which go. A URL holds words such as "archive"
# that are no notice.
_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_LINKS = re.compile(r"https?://\S+|<[^>]*>")
# Markdown's marks of emphasis: an asterisk, a backtick, and an underscore at the edge of a word, not inside a name.
_EMPHASIS = re.compile(r"[*`]|(?<![A-Za-z0-9])_+|_+(?![A-Za-z0-9])")
_INACTIVE_CLASSIFIER = "Development Status :: 7 - Inactive"
_NOTICE_LIMIT = 300


def notice(text: str, names: Sequence[str] = ()) -> str:
    """Returns the first line of a text that gives the project's own notice of deprecation, or empty.

    Args:
        text: A repository's description or README.
        names: The project's own names, such as "tslint", for a notice such as "TSLint is deprecated".
    """
    own = [re.compile(rf"\b{re.escape(name)}\s+(is|has\s+been|was)\s+(now\s+|officially\s+)?{_STATE}",
                      re.IGNORECASE) for name in names if name]
    for line in text.splitlines():
        line = re.sub(r"\s+", " ", _EMPHASIS.sub("", _LINKS.sub(" ", _LINK.sub(r"\1", line)))).strip()
        if line and any(pattern.search(line) for pattern in (*_NOTICES, *own)):
            return plain(line)[:_NOTICE_LIMIT]
    return ""


def go_deprecation(mod: str) -> str:
    """Returns the message of a `// Deprecated:` comment of a go.mod file, or empty.

    Go's reference says that the comment is a paragraph that starts with "Deprecated:", just before the module
    directive or on its line.
    """
    lines = mod.splitlines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not re.match(r"module(\s|\(|$)", stripped):
            continue
        comments: list[str] = []
        before = index - 1
        while before >= 0 and lines[before].strip().startswith("//"):
            comments.insert(0, lines[before].strip()[2:].strip())
            before -= 1
        paragraphs: list[list[str]] = [[]]
        for comment in comments:
            if comment:
                paragraphs[-1].append(comment)
            else:
                paragraphs.append([])
        if "//" in stripped:
            paragraphs.append([stripped.split("//", 1)[1].strip()])
        for paragraph in paragraphs:
            if paragraph and paragraph[0].startswith("Deprecated:"):
                return " ".join(paragraph).removeprefix("Deprecated:").strip() or "Deprecated."
        return ""
    return ""


def image_reference(part: tool_parts.Part) -> tuple[str, str, str, str]:
    """Returns the registry, the repository, the tag, and the pinned digest of an image part.

    A name with no registry is Docker Hub's, and a name with no owner is in Docker Hub's "library".
    """
    name, digest = part.image.split("@", 1)
    tag = part.version or part.image_tag
    if part.version:
        name = name.rsplit(":", 1)[0]
    first = name.split("/", 1)[0]
    if "." in first or ":" in first:
        return first, name.split("/", 1)[1], tag, digest
    return "registry-1.docker.io", name if "/" in name else f"library/{name}", tag, digest


def pkt_line(text: str) -> bytes:
    """Returns one line of git's pkt-line format: four hex digits of length, then the text."""
    data = text.encode("utf-8")
    return f"{len(data) + 4:04x}".encode() + data


def ls_refs_request(tag: str) -> bytes:
    """Returns the body of git's protocol v2 command ls-refs, which asks for one tag, peeled."""
    return pkt_line("command=ls-refs\n") + b"0001" + pkt_line("peel\n") + pkt_line(f"ref-prefix refs/tags/{tag}\n") \
        + b"0000"


def tag_commit(answer: bytes, tag: str) -> str | None:
    """Returns the commit that a tag names in an answer of ls-refs: the peeled commit of an annotated tag, else its
    object. Returns None when the answer has no ref of that exact name, since ref-prefix matches a prefix."""
    for line in answer.decode("utf-8", "replace").split("\n"):
        match = re.search(r"([0-9a-f]{40}) refs/tags/(\S+)(?: peeled:([0-9a-f]{40}))?$", line)
        if match and match.group(2) == tag:
            return match.group(3) or match.group(1)
    return None


@dataclass
class Watch:
    """Compares each part with its baseline.

    Attributes:
        client: Reads each host but GitHub's API.
        github_get: Reads GitHub's API, and stops after GitHub refuses a call for its limit.
        outcome: Where the items, the parts not checked, and the parts not covered go.
        today: The day of the run.
        inactive_days: The days with no push after which a repository counts as inactive.
        inactive: "list" lists an inactive repository that gives no notice, and "item" makes it an item.
    """

    client: http_fetch.Fetch
    github_get: Callable[[str], object]
    outcome: Outcome
    today: date = field(default_factory=date.today)
    inactive_days: int = 365
    inactive: str = "list"
    _checked: set[str] = field(default_factory=set)
    _deprecated: dict[str, set[str]] | None = None

    def run(self, parts: Sequence[tool_parts.Part]) -> None:
        """Runs each check over the parts."""
        self.repositories(parts)
        self.tags(parts)
        self.images(parts)
        self.maintainers(parts)
        self.notices(parts)
        self.outcome.checked["watch"] = len(self._checked)

    def _item(self, kind: str, parts: Sequence[tool_parts.Part], subject: str, detail: str, state: str = "") -> None:
        self.outcome.items.append(Item(kind=kind, subject=subject, detail=detail,
                                       parts=tuple(part.name for part in parts), state=state))

    def _unchecked(self, subject: str, error: Exception | str) -> None:
        self.outcome.unchecked.append(Unchecked(subject=subject, source="watch", reason=plain(str(error)).rstrip(".")))

    def _uncovered(self, part: tool_parts.Part, reason: str) -> None:
        self.outcome.uncovered.append(Unchecked(subject=part.name, source="watch", reason=reason))

    # Repositories -----------------------------------------------------------------------------------------------

    def repositories(self, parts: Sequence[tool_parts.Part]) -> None:
        """Reads each GitHub repository once, by its ID, and compares it with the baseline of each of its parts."""
        groups: dict[int, list[tool_parts.Part]] = {}
        for part in parts:
            if part.repository_id and part.repository.startswith("https://github.com/"):
                groups.setdefault(part.repository_id, []).append(part)
            elif part.repository:
                self._uncovered(part, "the repository is not on GitHub, whose API gives its state, owner, and license")
            elif part.package:
                self._uncovered(part, "the record names no repository of it")
        for repository_id, group in groups.items():
            first = group[0]
            subject = f"the repository of {', '.join(part.name for part in group)}"
            try:
                data = self.github_get(f"{GITHUB}/repositories/{repository_id}")
            except json.JSONDecodeError as error:
                self._unchecked(subject, f"GitHub's answer did not parse: {error}")
                continue
            except http_fetch.FetchError as error:
                if error.status == 404:
                    self._item("repository-gone", group, subject,
                               f"GitHub has no repository with the ID {repository_id}, which was {first.repository}."
                               " It may be deleted or private.")
                    self._checked.update(part.name for part in group)
                else:
                    self._unchecked(subject, error)
                continue
            if not isinstance(data, dict):
                self._unchecked(subject, "GitHub's answer was not an object")
                continue
            self._checked.update(part.name for part in group)
            # One item for each pin, so that an entry of tools.reviewed.toml, which names one version, can cover it.
            pins: dict[str, list[tool_parts.Part]] = {}
            for part in group:
                pins.setdefault(part.version, []).append(part)
            for same in pins.values():
                self._repository(same, f"the repository of {', '.join(part.name for part in same)}", data)

    def _repository(self, group: list[tool_parts.Part], subject: str, data: dict[str, object]) -> None:
        first = group[0]
        full_name = str(data.get("full_name", ""))
        current = f"https://github.com/{full_name}"
        if full_name and current != first.repository:
            self._item("repository-moved", group, subject,
                       f"GitHub now names the repository {plain(full_name)}, and the record holds {first.repository}."
                       " The ID is the same, so it was renamed or moved.", state=plain(full_name))
        owner = (data.get("owner") or {}).get("id") if isinstance(data.get("owner"), dict) else None
        if isinstance(owner, int) and owner != first.owner_id:
            self._item("owner-changed", group, subject,
                       f"The owner of the repository has the ID {owner}, not {first.owner_id} as at pin time, so"
                       " another account or organization owns it now.", state=str(owner))
        if data.get("archived") is True:
            self._item("repository-archived", group, subject,
                       "The repository is archived, so its project makes no more changes, such as fixes.")
        pushed = str(data.get("pushed_at", ""))
        try:
            day = datetime.fromisoformat(pushed).date()
        except ValueError:
            day = None
        inactive = day is not None and (self.today - day).days > self.inactive_days and data.get("archived") is not True
        names = (full_name.rsplit("/", 1)[-1], *[part.name for part in group])
        said, where = notice(str(data.get("description") or ""), names), "description"
        if not said and inactive:
            # A search of prose is a heuristic, so the README is read only when the repository is inactive.
            said, where = self._readme_notice(data, names, subject), "README"
        if said:
            self._item("repository-deprecated", group, subject,
                       f"The project's {where} says: \"{said}\". Check whether it names a successor, and plan to"
                       " replace the part.", state=said)
        if inactive and day is not None:
            text = ("It also gives the notice above." if said else
                    "Its description and README give no notice that it is deprecated, abandoned, or superseded, so"
                    " it may be complete.")
            entry = Item(kind="repository-inactive", subject=subject, parts=tuple(part.name for part in group),
                         detail=f"The repository had no push since {day.isoformat()}, which is more than"
                                f" {self.inactive_days} days, as the global setting tools_check_inactive_days"
                                f" allows. {text}")
            (self.outcome.items if self.inactive == "item" or said else self.outcome.listed).append(entry)
        license_data = data.get("license")
        spdx = str(license_data.get("spdx_id") or "") if isinstance(license_data, dict) else ""
        for part in group:
            # GitHub names no license for some repositories. Their baseline was written by hand from the license
            # file, so only a definite license from GitHub can differ from it.
            if spdx not in _NO_LICENSE and part.license and spdx != part.license:
                self._item("license-changed", [part], f"the license of {part.name}",
                           f"The default branch of {first.repository} now has the license {plain(spdx)}, and the"
                           f" baseline at the tag {part.tag} was {part.license}. A later release may have the new"
                           " license.", state=plain(spdx))

    def _readme_notice(self, data: dict[str, object], names: Sequence[str], subject: str) -> str:
        """Returns the notice in a repository's README, or empty when it has none or no README."""
        try:
            readme = self.github_get(f"{GITHUB}/repositories/{data.get('id')}/readme")
        except http_fetch.FetchError as error:
            if error.status != 404:
                self._unchecked(f"the README of {subject.removeprefix('the repository of ')}", error)
            return ""
        except json.JSONDecodeError as error:
            self._unchecked(f"the README of {subject.removeprefix('the repository of ')}", error)
            return ""
        content = readme.get("content") if isinstance(readme, dict) else None
        if not isinstance(content, str) or readme.get("encoding") != "base64":
            self._unchecked(f"the README of {subject.removeprefix('the repository of ')}",
                            "GitHub's answer held no README in base64")
            return ""
        try:
            text = base64.b64decode(content).decode("utf-8", "replace")
        except ValueError as error:
            self._unchecked(f"the README of {subject.removeprefix('the repository of ')}", error)
            return ""
        return notice(text, names)

    # Tags -------------------------------------------------------------------------------------------------------

    def tags(self, parts: Sequence[tool_parts.Part]) -> None:
        """Asks each repository, with git's ls-refs, for the commit of each part's tag."""
        answers: dict[tuple[str, str], str | None | Exception] = {}
        for part in parts:
            if not (part.tag and part.commit and part.repository):
                continue
            key = (part.repository, part.tag)
            if key not in answers:
                try:
                    answer = self.client.post(
                        f"{part.repository}.git/git-upload-pack", ls_refs_request(part.tag),
                        content_type="application/x-git-upload-pack-request",
                        accept="application/x-git-upload-pack-result", headers={"Git-Protocol": "version=2"})
                    answers[key] = tag_commit(answer, part.tag)
                except http_fetch.FetchError as error:
                    answers[key] = error
            found = answers[key]
            subject = f"the tag {part.tag} of {part.name}"
            if isinstance(found, Exception):
                self._unchecked(subject, found)
                continue
            self._checked.add(part.name)
            if found is None:
                self._item("tag-gone", [part], subject,
                           f"{part.repository} no longer has the tag {part.tag}, which ForePass pinned.")
            elif found != part.commit:
                self._item("tag-moved", [part], subject,
                           f"The tag {part.tag} now names the commit {found}, and at pin time it named {part.commit}."
                           " A release's tag should never move, so check who moved it and why.", state=found)

    # Images -----------------------------------------------------------------------------------------------------

    def images(self, parts: Sequence[tool_parts.Part]) -> None:
        """Reads each image tag's digest by HEAD, and compares it with the pinned digest."""
        tokens: dict[tuple[str, str], str] = {}
        for part in parts:
            if not part.image:
                continue
            registry, repo, tag, pinned = image_reference(part)
            if registry not in _REGISTRIES:
                self._uncovered(part, f"ForePass does not read the registry {registry}")
                continue
            shown = part.image.split("@", 1)[0] if part.floats else f"{part.image.split('@', 1)[0]}:{tag}"
            subject = f"the image tag {shown} of {part.name}"
            try:
                headers = {}
                if _REGISTRIES[registry]:
                    if (registry, repo) not in tokens:
                        answer = json.loads(self.client.get(_REGISTRIES[registry].format(repo=repo)))
                        tokens[(registry, repo)] = str(answer.get("token") or answer.get("access_token") or "")
                    headers["Authorization"] = f"Bearer {tokens[(registry, repo)]}"
                answer_headers = self.client.head(f"https://{registry}/v2/{repo}/manifests/{tag}",
                                                  accept=MANIFEST_TYPES, headers=headers)
            except http_fetch.FetchError as error:
                if error.status == 404:
                    self._checked.add(part.name)
                    self._item("image-tag-gone", [part], subject,
                               f"{registry} no longer has the tag {tag}, which ForePass pinned as {pinned}.")
                else:
                    self._unchecked(subject, error)
                continue
            except (json.JSONDecodeError, AttributeError) as error:
                self._unchecked(subject, f"the token answer of {registry} did not parse: {error}")
                continue
            digest = answer_headers.get("docker-content-digest", "")
            if not _DIGEST.fullmatch(digest):
                self._unchecked(subject, f"{registry} named no digest for the tag")
                continue
            self._checked.add(part.name)
            if digest == pinned:
                continue
            if part.floats:
                self._item("image-newer-build", [part], subject,
                           f"The tag {tag} now names the build {digest}, and ForePass pins {pinned}. Its owner moves"
                           " the tag to each new build, which often holds security fixes. A HEAD request gives no"
                           " build date, so check that the build meets the seven-day rule before ForePass pins it.",
                           state=digest)
            else:
                self._item("image-tag-moved", [part], subject,
                           f"The release's tag {tag} now names {digest}, and ForePass pinned {pinned}. A release's tag"
                           " should never move, so check who moved it and why.", state=digest)

    # Maintainers ------------------------------------------------------------------------------------------------

    def maintainers(self, parts: Sequence[tool_parts.Part]) -> None:
        """Compares the names that may publish each package with the baseline."""
        for part in parts:
            if not part.package or part.purl_type not in tool_parts.MAINTAINER_TYPES:
                continue
            if not part.maintainers:
                self._uncovered(part, "the record has no maintainers of it yet, so the refresh script must fill them")
                continue
            subject = f"the maintainers of {part.name}"
            try:
                names = maintainers(self.client, part)
            except (http_fetch.FetchError, json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
                self._unchecked(subject, error)
                continue
            if not names:
                self._unchecked(subject, "the registry named no maintainers")
                continue
            self._checked.add(part.name)
            added = sorted(set(names) - set(part.maintainers))
            removed = sorted(set(part.maintainers) - set(names))
            if added or removed:
                change = ", and ".join(text for text in (
                    f"added {', '.join(added)}" if added else "", f"removed {', '.join(removed)}" if removed else "")
                    if text)
                self._item("maintainers-changed", [part], subject,
                           f"The names that may publish it changed: {change}. A new name can publish a release, so"
                           " review the next upgrade of this part closely.", state=",".join(names))

    # Notices ----------------------------------------------------------------------------------------------------

    def notices(self, parts: Sequence[tool_parts.Part]) -> None:
        """Reads each registry's own field for a notice that the pinned package is deprecated."""
        reader = _Notices(self.client)
        for part in parts:
            if not part.package or part.purl_type == "github":
                # A release on GitHub has no registry, and its repository's description and README stand in.
                continue
            if part.purl_type not in _NOTICE_TYPES:
                self._uncovered(part, "the source reads no field of deprecation for this kind of package")
                continue
            subject = f"the package {part.name}"
            try:
                said = reader.read(part)
            except (http_fetch.FetchError, json.JSONDecodeError, KeyError, TypeError, ValueError,
                    AttributeError) as error:
                self._unchecked(subject, error)
                continue
            self._checked.add(part.name)
            if said:
                said = plain(said)[:_NOTICE_LIMIT]
                self._item("package-deprecated", [part], subject,
                           f"{said} Check what it names as a successor, and plan to replace the part.", state=said)


# The kinds of package whose registry has a field of deprecation that this source reads.
_NOTICE_TYPES = ("npm", "nuget", "maven", "pypi", "golang", "hackage")


def maintainers(client: http_fetch.Fetch, part: tool_parts.Part) -> tuple[str, ...]:
    """Returns the sorted names that may publish a package, from its registry.

    PyPI gives each role of the project, npm each collaborator with write access, NuGet the package's owners, and
    Hackage its maintainers group. A name that does not match a plain form is dropped, so no text from a registry
    reaches the report unchecked.

    Raises:
        http_fetch.FetchError: If the registry does not answer.
    """
    kind, path, _, _ = tool_parts.purl(part.package)
    path = urllib.parse.unquote(path)
    names: list[str] = []
    if kind == "pypi":
        data = json.loads(client.get(f"https://pypi.org/pypi/{path}/json", max_bytes=64 * 1024 * 1024))
        ownership = data.get("ownership") or {}
        names = [str(role.get("user", "")) for role in ownership.get("roles", []) or []]
        if ownership.get("organization"):
            names.append(f"organization:{ownership['organization']}")
    elif kind == "npm":
        data = json.loads(client.get(f"https://registry.npmjs.org/-/package/{path.replace('/', '%2F')}/collaborators"))
        names = [str(name) for name, access in data.items() if access == "write"]
    elif kind == "nuget":
        index = json.loads(client.get("https://api.nuget.org/v3/index.json"))
        search = next(str(entry["@id"]) for entry in index["resources"]
                      if str(entry.get("@type", "")).startswith("SearchQueryService")
                      and urllib.parse.urlsplit(str(entry["@id"])).hostname in HOSTS)
        query = urllib.parse.urlencode({"q": f"packageid:{path}", "prerelease": "false", "semVerLevel": "2.0.0"})
        data = json.loads(client.get(f"{search}?{query}"))
        names = [str(owner) for entry in data.get("data", []) if str(entry.get("id", "")).lower() == path.lower()
                 for owner in entry.get("owners", []) or []]
    elif kind == "hackage":
        data = json.loads(client.get(f"https://hackage.haskell.org/package/{path}/maintainers/"))
        names = [str(member.get("username", "")) for member in data.get("members", []) or []]
    return tuple(sorted({name for name in names if _NAME.fullmatch(name.removeprefix("organization:"))}))


class _Notices:
    """Reads each registry's own field for a notice of deprecation of one pinned package."""

    def __init__(self, client: http_fetch.Fetch) -> None:
        self.client = client
        self._hackage_list: dict[str, list[str]] | None = None

    def read(self, part: tool_parts.Part) -> str:
        """Returns the registry's notice for the part's pinned version, or empty.

        Raises:
            http_fetch.FetchError: If the registry does not answer.
        """
        kind, path, version, _ = tool_parts.purl(part.package)
        path = urllib.parse.unquote(path)
        return getattr(self, f"_{kind}")(path, version)

    def _npm(self, path: str, version: str) -> str:
        data = json.loads(self.client.get(f"https://registry.npmjs.org/{path.replace('/', '%2F')}/"
                                          f"{urllib.parse.quote(version, safe='')}"))
        said = data.get("deprecated")
        if said is True or (isinstance(said, str) and said.strip()):
            return f"npm marks {version} deprecated: {said if isinstance(said, str) else 'with no message'}"
        return ""

    def _nuget(self, path: str, version: str) -> str:
        leaf = json.loads(self.client.get(f"https://api.nuget.org/v3/registration5-semver1/{path.lower()}/"
                                          f"{version.lower()}.json"))
        entry = str(leaf.get("catalogEntry", ""))
        if urllib.parse.urlsplit(entry).hostname != "api.nuget.org" or not entry.startswith("https://"):
            raise http_fetch.FetchError("NuGet's registration named no catalog entry on api.nuget.org")
        deprecation = json.loads(self.client.get(entry)).get("deprecation")
        if not isinstance(deprecation, dict):
            return ""
        reasons = ", ".join(str(reason) for reason in deprecation.get("reasons", []) or [])
        alternate = (deprecation.get("alternatePackage") or {}).get("id", "")
        return (f"NuGet marks {version} deprecated ({reasons or 'no reason'})."
                + (f" Its alternate package is {alternate}." if alternate else "")
                + (f" {deprecation['message']}" if deprecation.get("message") else ""))

    def _maven(self, path: str, version: str) -> str:
        group, artifact = path.split("/", 1)
        pom = self.client.get(f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/{version}/"
                              f"{artifact}-{version}.pom", accept="application/xml").decode("utf-8", "replace")
        # Only the relocation in distributionManagement moves the artifact. maven-shade-plugin has its own
        # <relocation>, which renames packages inside the jar, as pitest's does.
        pom = re.sub(r"<!--.*?-->", "", pom, flags=re.DOTALL)
        management = re.search(r"<distributionManagement>(.*?)</distributionManagement>", pom, re.DOTALL)
        found = re.search(r"<relocation>(.*?)</relocation>", management.group(1), re.DOTALL) if management else None
        if not found:
            return ""
        fields = {name: value.strip() for name, value in re.findall(r"<(\w+)>([^<]*)</\1>", found.group(1))}
        target = ":".join(fields.get(name, "") for name in ("groupId", "artifactId", "version") if fields.get(name))
        return (f"Maven Central relocates {version} to {target or 'another artifact'}."
                + (f" {fields['message']}" if fields.get("message") else ""))

    def _pypi(self, path: str, version: str) -> str:
        simple = json.loads(self.client.get(f"https://pypi.org/simple/{path}/",
                                            accept="application/vnd.pypi.simple.v1+json"))
        status = simple.get("project-status") or {}
        said = []
        if isinstance(status, dict) and status.get("status", "active") != "active":
            said.append(f"PyPI marks the project {status['status']}"
                        + (f": {status['reason']}" if status.get("reason") else "."))
        info = json.loads(self.client.get(f"https://pypi.org/pypi/{path}/{version}/json"))["info"]
        if info.get("yanked"):
            said.append(f"PyPI yanked {version}" + (f": {info['yanked_reason']}" if info.get("yanked_reason") else "."))
        if _INACTIVE_CLASSIFIER in (info.get("classifiers") or []):
            said.append(f"Its classifiers say {_INACTIVE_CLASSIFIER}.")
        return " ".join(said)

    def _golang(self, path: str, version: str) -> str:
        del version
        escaped = re.sub(r"[A-Z]", lambda match: "!" + match.group(0).lower(), path)
        latest = str(json.loads(self.client.get(f"https://proxy.golang.org/{escaped}/@latest"))["Version"])
        mod = self.client.get(f"https://proxy.golang.org/{escaped}/@v/{urllib.parse.quote(latest)}.mod",
                              accept="text/plain").decode("utf-8", "replace")
        said = go_deprecation(mod)
        return f"The go.mod of {latest} says: Deprecated: {said}" if said else ""

    def _hackage(self, path: str, version: str) -> str:
        del version
        if self._hackage_list is None:
            data = json.loads(self.client.get("https://hackage.haskell.org/packages/deprecated"))
            self._hackage_list = {str(entry.get("deprecated-package", "")): [str(name) for name in
                                                                         entry.get("in-favour-of", []) or []]
                             for entry in data}
        if path not in self._hackage_list:
            return ""
        favoured = self._hackage_list[path]
        return "Hackage marks the package deprecated" + (f" in favour of {', '.join(favoured)}." if favoured else ".")
