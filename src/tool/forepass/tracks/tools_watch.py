# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5c64a16f-130b-494b-80f2-365cbf0ae969
# Created: 2026

# COMPONENT: ForePassToolsWatch
# PURPOSE: The source "watch" of `forepass tools check` (#492): compares each part of tools.parts.toml with its
#   baseline. It reads each repository's state, license, owner, and tag, each image tag's digest, and each
#   package's maintainers.
# RELATES: [[ForePassToolsCheck]] [[ForePassToolParts]] [[ForePassHttpFetch]]
# FLOW: parts -> GitHub's API, git's ls-refs, each registry's manifest by HEAD, each registry's maintainers -> items
# SECURITY: Reads only fixed hosts, over HTTPS. A registry's token comes from that registry's own token host, which
#   ForePass names, and never from a host that an answer names. A manifest is read by HEAD, so no registry counts a
#   pull, and no layer or config is ever read.

"""The state of each part of ForePass's tools, against its baseline.

Each check gives items of one kind:

- `repository-archived`, `repository-inactive`, `repository-moved`,
  `repository-gone`, and `owner-changed`, from GitHub's API, by the
  repository's ID.
- `license-changed`, when the default branch now has a definite SPDX license
  that is not the baseline's.
- `tag-moved` and `tag-gone`, from git's ls-refs on the repository.
- `image-newer-build`, when a floating tag such as `21-jdk-noble` names a new
  build, and `image-tag-moved` or `image-tag-gone`, when a release's tag such
  as `v2.16.1` changed.
- `maintainers-changed`, when the names that may publish a package changed.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime

from forepass.core import http_fetch, tool_parts
from forepass.tracks.tools_check import Item, Outcome, Unchecked, plain

# The hosts of this source. A registry's token host is fixed here, and never taken from an answer.
HOSTS = ("api.github.com", "github.com", "gitlab.ow2.org", "registry-1.docker.io", "auth.docker.io", "ghcr.io",
         "mcr.microsoft.com", "pypi.org", "registry.npmjs.org", "api.nuget.org", "azuresearch-usnc.nuget.org",
         "azuresearch-ussc.nuget.org", "hackage.haskell.org")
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
}
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
# GitHub's answer for a license that it cannot name.
_NO_LICENSE = ("", "NOASSERTION", "NONE")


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
    """

    client: http_fetch.Fetch
    github_get: Callable[[str], object]
    outcome: Outcome
    today: date = field(default_factory=date.today)
    inactive_days: int = 365
    _checked: set[str] = field(default_factory=set)

    def run(self, parts: Sequence[tool_parts.Part]) -> None:
        """Runs each check over the parts."""
        self.repositories(parts)
        self.tags(parts)
        self.images(parts)
        self.maintainers(parts)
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
        if day is not None and (self.today - day).days > self.inactive_days and data.get("archived") is not True:
            self._item("repository-inactive", group, subject,
                       f"The repository had no push since {day.isoformat()}, which is more than {self.inactive_days}"
                       " days, as the global setting tools_check_inactive_days allows.")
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
                change = "; ".join(text for text in (
                    f"added {', '.join(added)}" if added else "", f"removed {', '.join(removed)}" if removed else "")
                    if text)
                self._item("maintainers-changed", [part], subject,
                           f"The names that may publish it changed: {change}. A new name can publish a release, so"
                           " review the next upgrade of this part closely.", state=",".join(names))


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
