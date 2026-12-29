# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 93087d94-e421-43dd-8110-cf7bffa64532
# Created: 2026

# COMPONENT: ForePassRefreshToolParts
# PURPOSE: Fills the baseline of each part in tools.parts.toml from primary sources: the part's own registry, git
#   ls-remote, and GitHub's API (#489, #490).
# RELATES: [[ForePassToolParts]] [[ForePassHttpFetch]]
# FLOW: tools.parts.toml -> each part -> registry, git ls-remote, GitHub -> baseline -> tools.parts.toml
# SECURITY: Reads only the fixed hosts below, over HTTPS. git ls-remote reads a repository with no credential and no
#   prompt. A GitHub token comes from --github-login, as tools check's setting does, and is never printed.

"""Fills the baseline of each part in tools.parts.toml.

For each part, the script reads the part's own registry, such as Maven
Central or PyPI. The registry shows that the version exists, and gives its
declared repository and license. Then `git ls-remote` finds the release tag and
the commit that it names. For a repository on GitHub, GitHub's API gives the
IDs of the repository and its owner, and the SPDX license at the tag.

A value that the record already holds stays. The script reports each value
that a source now shows otherwise, so a person decides. Run it from the
repository root, review the diff, then commit:

    .venv/bin/python scripts/refresh_tool_parts.py --github-login current
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
from xml.etree import ElementTree
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "tool"))

# The imports below follow the path above.
from forepass.core import http_fetch, tool_parts
from forepass.core.errors import ForePassError
from forepass.tracks import tools_check, tools_watch

HOSTS = frozenset({
    "repo1.maven.org", "pypi.org", "registry.npmjs.org", "api.nuget.org", "proxy.golang.org", "hackage.haskell.org",
    "api.github.com", "api.launchpad.net", "azuresearch-usnc.nuget.org", "azuresearch-ussc.nuget.org",
})
_CENTRAL = "https://repo1.maven.org/maven2"
_POM = "{http://maven.apache.org/POM/4.0.0}"
_GIT_HOSTS = ("github.com", "gitlab.ow2.org", "gitbox.apache.org", "gitlab.com", "codeberg.org", "opendev.org")
_MAX_PARENTS = 4


def parse_xml(data: bytes) -> ElementTree.Element:
    """Parses XML from a registry. A document with a DTD is refused, so no entity can expand or reach a file.

    Raises:
        ForePassError: If the document has a DTD.
    """
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ForePassError("A registry sent XML with a DTD, which the refresh script does not read.")
    # A document with a DTD was refused above.
    return ElementTree.fromstring(data)


def normal_repository(url: str) -> str:
    """Returns a repository URL in the form https://host/owner/name, or "" when the text names none."""
    text = url.strip()
    text = re.sub(r"^scm:", "", text)
    text = re.sub(r"^git:(?!//)", "", text)
    text = re.sub(r"^git\+", "", text)
    text = re.sub(r"^git@([^:]+):", r"https://\1/", text)
    text = re.sub(r"^(ssh|git|http)://(git@)?", "https://", text)
    # The ASF keeps each gitbox repository in step with its mirror on GitHub, under apache/.
    gitbox = re.match(r"^https://(?:gitbox|git-wip-us)\.apache\.org/repos/asf(?:/|\?p=)"
                      r"([A-Za-z0-9._-]+?)(?:\.git)?(?:[/;].*)?$", text)
    if gitbox:
        return f"https://github.com/apache/{gitbox.group(1)}"
    match = re.match(r"^https://(?:www\.)?([a-z0-9.-]+)/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(?:\.git)?(?:[/#?].*)?$",
                     text)
    if match is None or match.group(1) not in _GIT_HOSTS:
        return ""
    return f"https://{match.group(1)}/{match.group(2)}/{match.group(3)}"


def _maven(client: http_fetch.Fetch, path: str, version: str) -> tuple[str, str]:
    """Returns the declared repository and license of a Maven artifact, following parent POMs."""
    group, artifact = path.split("/", 1)
    repository = license_name = ""
    for _ in range(_MAX_PARENTS):
        url = f"{_CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
        root = parse_xml(client.get(url, accept="application/xml"))
        # A POM may leave out Maven's namespace.
        ns = _POM if root.tag.startswith(_POM) else ""
        if not repository:
            for tag in ("connection", "url", "developerConnection"):
                found = root.find(f"{ns}scm/{ns}{tag}")
                if found is not None and found.text and normal_repository(found.text):
                    repository = normal_repository(found.text)
                    break
        if not repository:
            repository = normal_repository(root.findtext(f"{ns}url") or "")
        if not license_name:
            names = [item.text.strip() for item in root.findall(f"{ns}licenses/{ns}license/{ns}name") if item.text]
            license_name = " OR ".join(names)
        parent = root.find(f"{ns}parent")
        if (repository and license_name) or parent is None:
            break
        group = (parent.findtext(f"{ns}groupId") or "").strip()
        artifact = (parent.findtext(f"{ns}artifactId") or "").strip()
        version = (parent.findtext(f"{ns}version") or "").strip()
    return repository, license_name


def _pypi(client: http_fetch.Fetch, name: str, version: str) -> tuple[str, str]:
    info = json.loads(client.get(f"https://pypi.org/pypi/{name}/{version}/json"))["info"]
    urls = info.get("project_urls") or {}
    repository = ""
    for key in ("Source", "Source Code", "Repository", "Code", "GitHub", "Homepage", "homepage", "source"):
        if normal_repository(urls.get(key, "") or ""):
            repository = normal_repository(urls[key])
            break
    if not repository:
        candidates = [*urls.values(), info.get("home_page") or ""]
        repository = next((normal_repository(url) for url in candidates if normal_repository(url or "")), "")
    declared = info.get("license_expression") or info.get("license") or ""
    if not declared or len(declared) > 80:
        declared = "; ".join(item.split(" :: ")[-1] for item in info.get("classifiers", [])
                             if item.startswith("License ::"))
    return repository, declared


def _npm(client: http_fetch.Fetch, name: str, version: str) -> tuple[str, str]:
    data = json.loads(client.get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}/{version}"))
    repository = data.get("repository") or ""
    if isinstance(repository, dict):
        repository = repository.get("url", "")
    bugs = data.get("bugs") or {}
    for fallback in (data.get("homepage") or "", bugs.get("url", "") if isinstance(bugs, dict) else ""):
        if not normal_repository(repository):
            repository = fallback
    declared = data.get("license") or ""
    return normal_repository(repository), declared if isinstance(declared, str) else ""


def _nuget(client: http_fetch.Fetch, name: str, version: str) -> tuple[str, str]:
    lower = name.lower()
    text = client.get(f"https://api.nuget.org/v3-flatcontainer/{lower}/{version}/{lower}.nuspec",
                      accept="application/xml")
    root = parse_xml(text)
    namespace = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    metadata = root.find(f"{namespace}metadata")
    repository = license_name = ""
    if metadata is not None:
        found = metadata.find(f"{namespace}repository")
        repository = normal_repository(found.get("url", "")) if found is not None else ""
        if not repository:
            repository = normal_repository(metadata.findtext(f"{namespace}projectUrl") or "")
        license_name = metadata.findtext(f"{namespace}license") or ""
    return repository, license_name


def _golang(client: http_fetch.Fetch, module: str, version: str) -> tuple[str, str]:
    escaped = re.sub(r"[A-Z]", lambda match: "!" + match.group(0).lower(), module)
    client.get(f"https://proxy.golang.org/{escaped}/@v/{version}.info")
    base = re.sub(r"/v\d+$", "", module)
    return normal_repository(f"https://{base}"), ""


def _hackage(client: http_fetch.Fetch, name: str, version: str) -> tuple[str, str]:
    text = client.get(f"https://hackage.haskell.org/package/{name}-{version}/{name}.cabal",
                      accept="text/plain").decode("utf-8", "replace")
    license_match = re.search(r"^license:\s*(\S+)", text, re.MULTILINE | re.IGNORECASE)
    location = re.search(r"^\s*location:\s*(\S+)", text, re.MULTILINE | re.IGNORECASE)
    return (normal_repository(location.group(1)) if location else "",
            license_match.group(1) if license_match else "")


def _deb(client: http_fetch.Fetch, name: str, version: str, series: str, arches: tuple[str, ...]) -> None:
    for arch in arches:
        published = tools_check._published(client, name, series, arch)
        if version not in {found for found, _ in published}:
            raise ForePassError(f"Ubuntu {series} does not publish {name} {version} for {arch}.")


def declared(client: http_fetch.Fetch, part: tool_parts.Part) -> tuple[str, str]:
    """Returns the repository and the license that the part's registry declares, after it confirms the version.

    Raises:
        ForePassError: If the registry does not have the version.
        http_fetch.FetchError: If a source does not answer.
    """
    kind, path, version, qualifiers = tool_parts.purl(part.package)
    path = urllib.parse.unquote(path)
    if kind == "maven":
        return _maven(client, path, version)
    if kind == "pypi":
        return _pypi(client, path, version)
    if kind == "npm":
        return _npm(client, path, version)
    if kind == "nuget":
        return _nuget(client, path, version)
    if kind == "golang":
        return _golang(client, path, version)
    if kind == "hackage":
        return _hackage(client, path, version)
    if kind == "github":
        return f"https://github.com/{path}", ""
    if kind == "deb":
        arches = (qualifiers["arch"],) if "arch" in qualifiers else ("arm64", "amd64")
        _deb(client, path.split("/", 1)[1], version, qualifiers.get("distro", "noble"), arches)
        return "", ""
    raise ForePassError(f"The refresh script does not read the purl type {kind}.")


def tags(repository: str) -> dict[str, str]:
    """Returns each tag of a repository with the commit that it names, from git ls-remote.

    For an annotated tag, the commit is the one that the tag points at, the `^{}` line, so a later check does not
    take the tag object for a moved tag.
    """
    environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false"}
    result = subprocess.run(["git", "-c", "credential.helper=", "ls-remote", "--tags", repository],
                            capture_output=True, text=True, timeout=120, check=False, env=environment)
    if result.returncode != 0:
        raise ForePassError(f"git ls-remote could not read {repository}: {result.stderr.strip()[:200]}")
    found: dict[str, str] = {}
    peeled: dict[str, str] = {}
    for line in result.stdout.splitlines():
        sha, _, ref = line.partition("\t")
        name = ref.removeprefix("refs/tags/")
        if name.endswith("^{}"):
            peeled[name[:-3]] = sha
        else:
            found[name] = sha
    return {name: peeled.get(name, sha) for name, sha in found.items()}


def tag_candidates(part: tool_parts.Part, repository: str = "") -> list[str]:
    """Returns the tag names that a release of the part's version may have, most likely first."""
    version = part.version
    kind = part.purl_type
    _, path, _, _ = tool_parts.purl(part.package)
    artifact = urllib.parse.unquote(path).rsplit("/", 1)[-1]
    if kind == "github":
        return [version]
    bare = version.removeprefix("v")
    project = (repository or part.repository or artifact).rsplit("/", 1)[-1]
    names = [f"v{bare}", bare, f"{artifact}-{bare}", f"rel/{artifact}-{bare}", f"{artifact}-v{bare}",
             f"{artifact}@{bare}", f"release-{bare}", f"{artifact}_{bare}", f"v_{bare}", f"version-{bare}"]
    for prefix in dict.fromkeys((artifact, project)):
        names += [f"{prefix}-{bare}", f"{prefix}-v{bare}", f"{prefix.upper()}_{bare.replace('.', '_')}"]
    if artifact.startswith("commons-"):
        short = artifact.removeprefix("commons-").rstrip("0123456789")
        names += [f"rel/commons-{short}-{bare}", f"commons-{short}-{bare}", f"{short.upper()}_{bare.replace('.', '_')}"]
    return list(dict.fromkeys(names))


def _github_name(github: http_fetch.Fetch, repository: str) -> str:
    """Returns the repository's current URL on GitHub, which differs when GitHub moved it, or the URL itself."""
    match = re.match(r"^https://github\.com/([^/]+)/([^/]+)$", repository)
    if match is None:
        return repository
    data = json.loads(github.get(f"https://api.github.com/repos/{match.group(1)}/{match.group(2)}"))
    return f"https://github.com/{data['full_name']}"


def refresh(part: tool_parts.Part, client: http_fetch.Fetch, github: http_fetch.Fetch, notes: list[str],
            tag_cache: dict[str, dict[str, str]]) -> tool_parts.Part:
    """Returns the part with its baseline filled. Each disagreement with the record goes into notes."""
    if part.image:
        return part
    if part.tag and "tag" not in part.by_hand and part.tag not in tag_candidates(part, part.repository):
        # The version changed, so the baseline of the old version no longer holds, even a value written by hand.
        notes.append(f"{part.name}: the version {part.version} does not match the tag {part.tag}, so the script"
                     " reset the baseline. Write again each value that was written by hand.")
        # The maintainers of the new version are its new baseline, as the person who reviews the upgrade sees them.
        part = replace(part, tag="", commit="", license="", declared_license="", maintainers=(),
                       by_hand=tuple(name for name in part.by_hand if name not in ("license", "declared_license")))
    repository, license_name = declared(client, part)
    changes: dict[str, object] = {}
    if part.purl_type in tool_parts.MAINTAINER_TYPES:
        # The names that may publish the package. The first list is the baseline, and a later change is a note, as
        # the source "watch" of tools check reports it.
        names = tools_watch.maintainers(client, part)
        if not names:
            notes.append(f"{part.name}: the registry named no maintainers.")
        elif not part.maintainers:
            changes["maintainers"] = names
        elif names != part.maintainers:
            notes.append(f"{part.name}: the maintainers are now {', '.join(names)}, not"
                         f" {', '.join(part.maintainers)}.")
    if part.purl_type == "deb" and not part.note:
        changes["note"] = "An Ubuntu package. Ubuntu's archive is its source, so it has no repository of its own."
    if license_name and part.declared_license != license_name and "declared_license" not in part.by_hand:
        if part.declared_license:
            notes.append(f"{part.name}: the registry now declares the license '{license_name}', not"
                         f" '{part.declared_license}'.")
        else:
            changes["declared_license"] = license_name
    if repository and not part.repository:
        changes["repository"] = repository
    elif (repository and part.repository and "repository" not in part.by_hand
          and repository.lower() != part.repository.lower()
          and _github_name(github, repository).lower() != part.repository.lower()):
        notes.append(f"{part.name}: the registry declares the repository {repository}, and the record holds"
                     f" {part.repository}.")
    target = str(changes.get("repository", part.repository))
    if "repository" in changes:
        # A repository that the registry names may have moved. The record holds GitHub's current name.
        current = _github_name(github, target)
        if current.lower() != target.lower():
            notes.append(f"{part.name}: the registry names {target}, which GitHub moved to {current}. The record"
                         " holds the new name.")
        # The record holds GitHub's spelling, which may differ in case alone.
        target = changes["repository"] = current
    if not target:
        if not part.note and "note" not in changes:
            notes.append(f"{part.name}: no source names a repository. Write one, or a note.")
        return replace(part, **changes)
    if target not in tag_cache:
        tag_cache[target] = tags(target)
    known = tag_cache[target]
    tag = part.tag
    if tag and tag not in known:
        notes.append(f"{part.name}: the tag {tag} is no longer in {target}.")
    if not tag:
        present = [name for name in tag_candidates(part, target) if name in known]
        if present:
            tag = present[0]
            changes["tag"] = tag
        else:
            notes.append(f"{part.name}: no tag of {target} matches {part.version}. Write the tag by hand.")
    if tag in known:
        if not part.commit:
            changes["commit"] = known[tag]
        elif part.commit != known[tag]:
            notes.append(f"{part.name}: the tag {tag} now names {known[tag]}, not {part.commit}.")
    host = target.split("/")[2]
    if host != "github.com" and not part.note:
        # Only GitHub's API gives the IDs. OW2's GitLab, for one, asks each client that is not a browser to pass a
        # check, and ForePass does not get around it.
        changes["note"] = (f"The repository is on {host}, whose API ForePass does not read, so the record has no IDs"
                           " and no license from the host.")
    match = re.match(r"^https://github\.com/([^/]+)/([^/]+)$", target)
    if match:
        data = json.loads(github.get(f"https://api.github.com/repos/{match.group(1)}/{match.group(2)}"))
        if data.get("full_name", "").lower() != f"{match.group(1)}/{match.group(2)}".lower():
            notes.append(f"{part.name}: GitHub moved {target} to {data.get('full_name')}.")
        for key, value in (("repository_id", data["id"]), ("owner_id", data["owner"]["id"])):
            if not getattr(part, key):
                changes[key] = value
            elif getattr(part, key) != value:
                notes.append(f"{part.name}: GitHub gives the {key} {value}, not {getattr(part, key)}.")
        if tag and not part.license:
            try:
                found = json.loads(github.get(f"https://api.github.com/repos/{match.group(1)}/{match.group(2)}"
                                              f"/license?ref={urllib.parse.quote(tag, safe='')}"))
                spdx = (found.get("license") or {}).get("spdx_id") or ""
                if spdx and spdx != "NOASSERTION":
                    changes["license"] = spdx
                else:
                    notes.append(f"{part.name}: GitHub names no SPDX license at {tag}. Write it from the license"
                                 " file.")
            except http_fetch.FetchError as error:
                notes.append(f"{part.name}: GitHub gave no license at {tag}: {error}")
    return replace(part, **changes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--github-login", choices=("none", "token", "current"), default="none",
                        help="How to call GitHub's API, as the setting github_login of tools check")
    parser.add_argument("--only", action="append", default=[], metavar="NAME", help="Refresh only this part")
    args = parser.parse_args(argv)
    path = Path(tool_parts.FILE_NAME)
    parts = tool_parts.load(path)
    token = tools_check.github_token(args.github_login, os.environ)
    client = http_fetch.Fetcher(hosts=HOSTS)
    github = http_fetch.Fetcher(hosts=HOSTS, tokens={"api.github.com": token} if token else {})
    notes: list[str] = []
    cache: dict[str, dict[str, str]] = {}
    result = []
    for part in parts:
        if args.only and part.name not in args.only:
            result.append(part)
            continue
        try:
            result.append(refresh(part, client, github, notes, cache))
        except (ForePassError, ElementTree.ParseError, KeyError, ValueError) as error:
            notes.append(f"{part.name}: {error}")
            result.append(part)
    path.write_text(tool_parts.dumps(tool_parts.check(result)), encoding="utf-8")
    for note in notes:
        print(note)
    print(f"Refreshed {len(result)} part(s), with {len(notes)} note(s).", file=sys.stderr)
    return 1 if notes else 0


if __name__ == "__main__":
    sys.exit(main())
