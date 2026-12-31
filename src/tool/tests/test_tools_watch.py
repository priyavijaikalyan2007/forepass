# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5c7d24d4-1eb1-432c-a8f0-b3497fd490f0
# Created: 2026

# COMPONENT: ForePassToolsWatchTests
# PURPOSE: Tests the source "watch" of `forepass tools check` (#492) with answers in the forms that GitHub, git,
#   the image registries, and the package registries send. One test reads the real services when
#   FOREPASS_NETWORK_TESTS=1.
# RELATES: [[ForePassToolsWatch]] [[ForePassToolsReviewed]]

import base64
import json
import os
import re
from dataclasses import replace
from datetime import date
from pathlib import Path

import pytest

from forepass.core import http_fetch, tool_parts
from forepass.tracks import tools_check, tools_reviewed, tools_watch
from forepass.tracks.tools_check import Outcome

_TODAY = date(2026, 12, 29)
_SHA = "a" * 40
_OTHER = "b" * 40
_PIN = "sha256:" + "1" * 64
_NEW = "sha256:" + "2" * 64
_LIB = tool_parts.Part(name="lib", used_by=("t",), named_in=("x",), package="pkg:maven/org.demo/lib@1.2",
                       repository="https://github.com/demo/lib", tag="v1.2", commit=_SHA, license="MIT",
                       owner_id=7, repository_id=70)
_BASE = tool_parts.Part(name="base", used_by=("t",), named_in=("x",), image=f"eclipse-temurin:21-jdk-noble@{_PIN}")
_TOOL = tool_parts.Part(name="tool image", used_by=("t",), named_in=("x",), image=f"ghcr.io/demo/tool@{_PIN}",
                        image_tag="v1.0")
_PY = tool_parts.Part(name="pyyaml", used_by=("t",), named_in=("x",), package="pkg:pypi/pyyaml@6.0.5",
                      maintainers=("ingy", "nitzmahone", "tinita"))
_REPOSITORY = {"id": 70, "full_name": "demo/lib", "owner": {"id": 7}, "archived": False,
               "pushed_at": "2026-12-20T10:00:00Z", "license": {"spdx_id": "MIT"}}


_LIB_REFS = "https://github.com/demo/lib.git/git-upload-pack"


def _ls_refs(*lines: str) -> bytes:
    return b"".join(tools_watch.pkt_line(line + "\n") for line in lines) + b"0000"


# Each registry's answer for a package that it does not mark as deprecated, in that registry's form.
_QUIET: tuple[tuple[str, object], ...] = (
    (r"^https://repo1\.maven\.org/maven2/.+\.pom$", b"<project><artifactId>x</artifactId></project>"),
    (r"^https://pypi\.org/simple/[^/]+/$", {"name": "x", "project-status": {"status": "active"}}),
    (r"^https://pypi\.org/pypi/[^/]+/[^/]+/json$",
     {"info": {"yanked": False, "yanked_reason": None,
               "classifiers": ["Development Status :: 5 - Production/Stable"]}}),
    (r"^https://registry\.npmjs\.org/(?!-/)[^/]+/[^/]+$", {"name": "x", "version": "1"}),
    (r"^https://api\.nuget\.org/v3/registration5-semver1/",
     {"catalogEntry": "https://api.nuget.org/v3/catalog0/x.json"}),
    (r"^https://api\.nuget\.org/v3/catalog0/", {"id": "x"}),
    (r"^https://hackage\.haskell\.org/packages/deprecated$", [{"deprecated-package": "other", "in-favour-of": []}]),
    (r"^https://proxy\.golang\.org/.+/@latest$", {"Version": "v1.0.0"}),
    (r"^https://proxy\.golang\.org/.+\.mod$", b"module example.com/x\n\ngo 1.22\n"),
)


class _Services:
    """Answers GET, POST, and HEAD from tables, records each call, and refuses a manifest by GET."""

    def __init__(self, gets: dict[str, object] | None = None, posts: dict[str, bytes] | None = None,
                 heads: dict[str, object] | None = None) -> None:
        # By default, the tag of _LIB still names its baseline's commit.
        self.gets, self.heads = gets or {}, heads or {}
        self.posts = {_LIB_REFS: _ls_refs(f"{_SHA} refs/tags/v1.2"), **(posts or {})}
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    @staticmethod
    def _answer(table: dict[str, object], url: str) -> object:
        value = table.get(url)
        if value is None:
            value = next((answer for pattern, answer in _QUIET if re.match(pattern, url)), None)
        if value is None:
            raise http_fetch.FetchError(f"no answer for {url}")
        if isinstance(value, int):
            raise http_fetch.FetchError(f"HTTP {value}", value)
        return value

    def get(self, url: str, **kwargs: object) -> bytes:
        self.calls.append(("GET", url, dict(kwargs.get("headers") or {})))
        assert "/manifests/" not in url, "a manifest is read by HEAD, so no registry counts a pull"
        value = self._answer(self.gets, url)
        return value if isinstance(value, bytes) else json.dumps(value).encode()

    def post(self, url: str, body: bytes, **kwargs: object) -> bytes:
        self.calls.append(("POST", url, dict(kwargs.get("headers") or {})))
        value = self.posts.get(url)
        if value is None:
            raise http_fetch.FetchError(f"no answer for {url}")
        return value

    def head(self, url: str, **kwargs: object) -> dict[str, str]:
        self.calls.append(("HEAD", url, dict(kwargs.get("headers") or {})))
        return self._answer(self.heads, url)


def _run(parts: list[tool_parts.Part], services: _Services, repositories: dict[int, object] | None = None,
         inactive_days: int = 365, readmes: dict[int, object] | None = None, inactive: str = "list") -> Outcome:
    outcome = Outcome()

    def github_get(url: str) -> object:
        if url.endswith("/readme"):
            value = (readmes or {}).get(int(url.split("/")[-2]), 404)
            if isinstance(value, str):
                return {"encoding": "base64", "content": base64.b64encode(value.encode()).decode()}
        else:
            value = (repositories or {}).get(int(url.rsplit("/", 1)[-1]))
        if value is None:
            raise http_fetch.FetchError("no answer")
        if isinstance(value, int):
            raise http_fetch.FetchError(f"HTTP {value}", value)
        return value

    tools_watch.Watch(client=services, github_get=github_get, outcome=outcome, today=_TODAY,
                      inactive_days=inactive_days, inactive=inactive).run(parts)
    return outcome


def _kinds(outcome: Outcome) -> list[str]:
    return sorted(item.kind for item in outcome.items)


def test_a_repository_that_matches_its_baseline_gives_nothing() -> None:
    outcome = _run([_LIB], _Services(), {70: _REPOSITORY})
    assert outcome.items == [] and outcome.unchecked == []


@pytest.mark.parametrize(("changes", "kind", "words"), [
    ({"archived": True}, "repository-archived", "is archived"),
    ({"full_name": "elsewhere/lib"}, "repository-moved", "now names the repository elsewhere/lib"),
    ({"full_name": "Demo/lib"}, "repository-moved", "now names the repository Demo/lib"),
    ({"owner": {"id": 8}}, "owner-changed", "has the ID 8, not 7"),
    ({"license": {"spdx_id": "Apache-2.0"}}, "license-changed", "now has the license Apache-2.0"),
])
def test_each_change_of_a_repository_is_an_item(changes: dict[str, object], kind: str, words: str) -> None:
    outcome = _run([_LIB], _Services(), {70: {**_REPOSITORY, **changes}})
    assert _kinds(outcome) == [kind]
    assert words in outcome.items[0].detail


def test_a_push_inside_the_limit_is_active_and_the_limit_is_a_setting() -> None:
    within = {**_REPOSITORY, "pushed_at": "2025-12-29T10:00:00Z"}
    active = _run([_LIB], _Services(), {70: within})
    assert active.items == [] and active.listed == []
    assert [item.kind for item in _run([_LIB], _Services(), {70: within}, inactive_days=30).listed] == [
        "repository-inactive"]


def test_an_inactive_repository_with_no_notice_is_listed_unless_the_setting_makes_it_an_item() -> None:
    # No push can mean that a tool is complete, as the user said on 29 December 2026.
    old = {**_REPOSITORY, "pushed_at": "2025-12-28T10:00:00Z"}
    listed = _run([_LIB], _Services(), {70: old}, readmes={70: "# lib\n\nA library. It works.\n"})
    assert listed.items == [] and listed.unchecked == []
    assert [item.kind for item in listed.listed] == ["repository-inactive"]
    assert "no push since 2025-12-28" in listed.listed[0].detail and "may be complete" in listed.listed[0].detail
    assert _kinds(_run([_LIB], _Services(), {70: old}, inactive="item")) == ["repository-inactive"]


def test_an_inactive_repository_s_readme_notice_is_an_item_and_an_active_one_s_readme_is_not_read() -> None:
    old = {**_REPOSITORY, "pushed_at": "2025-12-28T10:00:00Z"}
    readme = "# lib\n\n**This project is no longer maintained.** Use [other](https://example.com/archive) instead.\n"
    outcome = _run([_LIB], _Services(), {70: old}, readmes={70: readme})
    assert _kinds(outcome) == ["repository-deprecated", "repository-inactive"] and outcome.listed == []
    deprecated = next(item for item in outcome.items if item.kind == "repository-deprecated")
    assert deprecated.state == "This project is no longer maintained. Use other instead."
    assert "README says" in deprecated.detail
    assert _run([_LIB], _Services(), {70: _REPOSITORY}, readmes={70: readme}).items == []


def test_a_description_s_notice_is_an_item_whatever_the_activity() -> None:
    outcome = _run([_LIB], _Services(), {70: {**_REPOSITORY, "description": "DEPRECATED: use lib2."}})
    assert _kinds(outcome) == ["repository-deprecated"] and "description says" in outcome.items[0].detail


def test_a_readme_that_github_cannot_give_is_not_checked_and_a_missing_one_has_no_notice() -> None:
    old = {**_REPOSITORY, "pushed_at": "2025-12-28T10:00:00Z"}
    assert _run([_LIB], _Services(), {70: old}, readmes={70: 404}).unchecked == []
    failed = _run([_LIB], _Services(), {70: old}, readmes={70: 500})
    assert [entry.subject for entry in failed.unchecked] == ["the README of lib"]


@pytest.mark.parametrize(("line", "names", "found"), [
    ("# Deprecated!", (), True),
    (":warning: __TSLint is deprecated.__", ("tslint",), True),
    ("This repository is archived and no longer accepts new issues.", (), True),
    ("The library has been superseded by lib2.", (), True),
    ("This plugin is no longer actively maintained.", (), True),
    ("DEPRECATION NOTICE: see lib2.", (), True),
    ("my_tool is deprecated in favor of other_tool.", ("my_tool",), True),
    # A link to an archive, a deprecated option, another project's end of life, and a branch are no notice.
    ("- [Write an analyzer](https://docs.microsoft.com/en-us/archive/msdn-magazine/2014/x)", (), False),
    ("The --fast option is deprecated, so use --quick.", (), False),
    ("Python 3.8 is end of life, so this tool needs 3.9.", ("tool",), False),
    ("Deprecated options are listed below.", (), False),
])
def test_a_notice_names_the_project_or_stands_alone(line: str, names: tuple[str, ...], found: bool) -> None:
    assert bool(tools_watch.notice(f"Intro.\n{line}\nMore.", names)) is found


@pytest.mark.parametrize(("mod", "message"), [
    ('// Deprecated: Use the "google.golang.org/protobuf" module instead.\nmodule github.com/golang/protobuf\n',
     'Use the "google.golang.org/protobuf" module instead.'),
    ("// A module.\n//\n// Deprecated: use v2.\n// It moved.\nmodule example.com/x\n", "use v2. It moved."),
    ("module example.com/x // Deprecated: use y.\n", "use y."),
    ("// This is not Deprecated: here.\nmodule example.com/x\n", ""),
    ("module example.com/x\n\n// Deprecated: after the module, not a notice.\ngo 1.22\n", ""),
])
def test_go_s_deprecation_is_a_paragraph_that_starts_with_its_word(mod: str, message: str) -> None:
    assert tools_watch.go_deprecation(mod) == message


def _package(package: str) -> tool_parts.Part:
    return tool_parts.Part(name="p", used_by=("t",), named_in=("x",), package=package)


@pytest.mark.parametrize(("package", "gets", "words"), [
    ("pkg:npm/request@2.88.2", {"https://registry.npmjs.org/request/2.88.2":
                                {"deprecated": "request has been deprecated, see the issue"}},
     "npm marks 2.88.2 deprecated: request has been deprecated"),
    ("pkg:nuget/WindowsAzure.Storage@9.3.3", {
        "https://api.nuget.org/v3/registration5-semver1/windowsazure.storage/9.3.3.json":
            {"catalogEntry": "https://api.nuget.org/v3/catalog0/data/w.json"},
        "https://api.nuget.org/v3/catalog0/data/w.json": {"deprecation": {
            "reasons": ["Legacy"], "message": "It is obsolete.", "alternatePackage": {"id": "Azure.Storage.Common"}}}},
     "NuGet marks 9.3.3 deprecated (Legacy). Its alternate package is Azure.Storage.Common. It is obsolete."),
    ("pkg:maven/mysql/mysql-connector-java@8.0.33", {
        "https://repo1.maven.org/maven2/mysql/mysql-connector-java/8.0.33/mysql-connector-java-8.0.33.pom":
            b"<project><distributionManagement><relocation><groupId>com.mysql</groupId>"
            b"<artifactId>mysql-connector-j</artifactId><message>Moved.</message></relocation>"
            b"</distributionManagement></project>"},
     "Maven Central relocates 8.0.33 to com.mysql:mysql-connector-j. Moved."),
    ("pkg:pypi/oldpkg@1.0", {"https://pypi.org/simple/oldpkg/": {"project-status": {"status": "deprecated",
                                                                                 "reason": "Use newpkg."}}},
     "PyPI marks the project deprecated: Use newpkg."),
    ("pkg:pypi/oldpkg@1.0", {"https://pypi.org/pypi/oldpkg/1.0/json": {"info": {
        "yanked": True, "yanked_reason": "Broken.", "classifiers": ["Development Status :: 7 - Inactive"]}}},
     "PyPI yanked 1.0: Broken. Its classifiers say Development Status :: 7 - Inactive."),
    ("pkg:golang/github.com/golang/protobuf@v1.5.0", {
        "https://proxy.golang.org/github.com/golang/protobuf/@latest": {"Version": "v1.5.4"},
        "https://proxy.golang.org/github.com/golang/protobuf/@v/v1.5.4.mod":
            b"// Deprecated: Use google.golang.org/protobuf instead.\nmodule github.com/golang/protobuf\n"},
     "The go.mod of v1.5.4 says: Deprecated: Use google.golang.org/protobuf instead."),
    ("pkg:hackage/OldPkg@1.0", {"https://hackage.haskell.org/packages/deprecated":
                                [{"deprecated-package": "OldPkg", "in-favour-of": ["NewPkg"]}]},
     "Hackage marks the package deprecated in favour of NewPkg."),
])
def test_each_registry_s_own_field_of_deprecation_is_an_item(package: str, gets: dict[str, object],
                                                             words: str) -> None:
    outcome = _run([_package(package)], _Services(gets=gets))
    assert _kinds(outcome) == ["package-deprecated"] and outcome.unchecked == []
    assert outcome.items[0].detail.startswith(words) and outcome.items[0].state.startswith(words.split(" ")[0])


def test_a_package_that_its_registry_does_not_mark_gives_nothing_and_a_failure_is_not_checked() -> None:
    assert _run([_package("pkg:npm/fine@1.0.0")], _Services()).items == []
    pom = "https://repo1.maven.org/maven2/org/demo/gone/1.0/gone-1.0.pom"
    failed = _run([_package("pkg:maven/org.demo/gone@1.0")], _Services(gets={pom: 404}))
    assert failed.items == [] and [entry.subject for entry in failed.unchecked] == ["the package p"]
    shaded = "https://repo1.maven.org/maven2/org/demo/shaded/1.0/shaded-1.0.pom"
    shade = (b"<project><build><plugins><plugin><artifactId>maven-shade-plugin</artifactId><configuration>"
             b"<relocations><relocation><pattern>org.objectweb.asm</pattern></relocation></relocations>"
             b"</configuration></plugin></plugins></build><!-- <distributionManagement><relocation><groupId>x"
             b"</groupId></relocation></distributionManagement> --></project>")
    assert _run([_package("pkg:maven/org.demo/shaded@1.0")], _Services(gets={shaded: shade})).items == []
    deb = _run([_package("pkg:deb/ubuntu/git@1:2.43.0-1ubuntu7.5?arch=amd64")], _Services())
    assert ("p", "the source reads no field of deprecation for this kind of package") in [
        (entry.subject, entry.reason) for entry in deb.uncovered]


def test_a_license_that_github_cannot_name_never_differs_from_one_written_by_hand() -> None:
    by_hand = replace(_LIB, license="LicenseRef-PMD-BSD-style AND Apache-2.0", by_hand=("license",), note="by hand")
    assert _run([by_hand], _Services(), {70: {**_REPOSITORY, "license": {"spdx_id": "NOASSERTION"}}}).items == []
    assert _run([by_hand], _Services(), {70: {**_REPOSITORY, "license": None}}).items == []


def test_a_repository_that_github_no_longer_has_is_gone_and_a_failure_is_not_checked() -> None:
    assert _kinds(_run([_LIB], _Services(), {70: 404})) == ["repository-gone"]
    failed = _run([_LIB], _Services(), {70: 500})
    assert failed.items == [] and [entry.source for entry in failed.unchecked] == ["watch"]


def test_parts_of_one_repository_share_one_call_and_a_repository_off_github_is_not_covered() -> None:
    calls: list[str] = []
    outcome = Outcome()

    def github_get(url: str) -> object:
        calls.append(url)
        return _REPOSITORY

    other = replace(_LIB, name="lib-two", package="pkg:maven/org.demo/lib-two@1.2")
    ow2 = replace(_LIB, name="asm", repository="https://gitlab.ow2.org/asm/asm", owner_id=0, repository_id=0, tag="",
                  commit="")
    tools_watch.Watch(client=_Services(), github_get=github_get, outcome=outcome, today=_TODAY).repositories(
        [_LIB, other, ow2])
    assert calls == ["https://api.github.com/repositories/70"]
    assert [(entry.subject, entry.reason) for entry in outcome.uncovered] == [
        ("asm", "the repository is not on GitHub, whose API gives its state, owner, and license")]


def test_a_tag_is_read_by_ls_refs_and_matched_by_its_exact_name() -> None:
    url = "https://github.com/demo/lib.git/git-upload-pack"
    # ref-prefix matches v1.20 too, so only the exact name counts. An annotated tag names its peeled commit.
    same = _ls_refs(f"{_OTHER} refs/tags/v1.20", f"{'c' * 40} refs/tags/v1.2 peeled:{_SHA}")
    services = _Services(posts={url: same})
    assert _run([_LIB], services, {70: _REPOSITORY}).items == []
    (call,) = [call for call in services.calls if call[0] == "POST"]
    assert call[2] == {"Git-Protocol": "version=2"}
    moved = _run([_LIB], _Services(posts={url: _ls_refs(f"{_OTHER} refs/tags/v1.2")}), {70: _REPOSITORY})
    assert _kinds(moved) == ["tag-moved"] and moved.items[0].state == _OTHER
    gone = _run([_LIB], _Services(posts={url: _ls_refs(f"{_OTHER} refs/tags/v1.20")}), {70: _REPOSITORY})
    assert _kinds(gone) == ["tag-gone"]


def test_the_ls_refs_request_asks_for_one_tag_peeled() -> None:
    assert tools_watch.ls_refs_request("v1.2") == (
        b"0014command=ls-refs\n0001" + b"0009peel\n" + b"001eref-prefix refs/tags/v1.2\n" + b"0000")


def test_an_image_tag_is_read_by_head_with_a_token_from_the_registry_s_own_token_host() -> None:
    hub = "https://registry-1.docker.io/v2/library/eclipse-temurin/manifests/21-jdk-noble"
    ghcr = "https://ghcr.io/v2/demo/tool/manifests/v1.0"
    services = _Services(
        gets={"https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/eclipse-temurin:pull":
              {"token": "hub"},
              "https://ghcr.io/token?service=ghcr.io&scope=repository:demo/tool:pull": {"token": "gh"}},
        heads={hub: {"docker-content-digest": _NEW}, ghcr: {"docker-content-digest": _PIN}})
    outcome = _run([_BASE, _TOOL], services)
    assert _kinds(outcome) == ["image-newer-build"] and outcome.items[0].state == _NEW
    heads = {url: headers for method, url, headers in services.calls if method == "HEAD"}
    assert heads == {hub: {"Authorization": "Bearer hub"}, ghcr: {"Authorization": "Bearer gh"}}


def test_a_release_s_image_tag_that_moved_or_went_is_an_item() -> None:
    token = {"https://ghcr.io/token?service=ghcr.io&scope=repository:demo/tool:pull": {"token": "gh"}}
    ghcr = "https://ghcr.io/v2/demo/tool/manifests/v1.0"
    moved = _run([_TOOL], _Services(gets=token, heads={ghcr: {"docker-content-digest": _NEW}}))
    assert _kinds(moved) == ["image-tag-moved"]
    assert _kinds(_run([_TOOL], _Services(gets=token, heads={ghcr: 404}))) == ["image-tag-gone"]
    nameless = _run([_TOOL], _Services(gets=token, heads={ghcr: {}}))
    assert nameless.items == [] and len(nameless.unchecked) == 1


def test_an_image_on_gcr_io_is_read_with_a_token_from_gcr_io_itself() -> None:
    # The Google Cloud CLI's image, which a baseline in a GCS bucket uses (#528).
    cli = tool_parts.Part(name="google-cloud-cli image", used_by=("t",), named_in=("x",),
                          image=f"gcr.io/google.com/cloudsdktool/google-cloud-cli@{_PIN}", image_tag="596.0.1-slim")
    token = "https://gcr.io/v2/token?scope=repository:google.com/cloudsdktool/google-cloud-cli:pull"
    head = "https://gcr.io/v2/google.com/cloudsdktool/google-cloud-cli/manifests/596.0.1-slim"
    services = _Services(gets={token: {"token": "g"}}, heads={head: {"docker-content-digest": _NEW}})
    outcome = _run([cli], services)
    assert _kinds(outcome) == ["image-tag-moved"] and outcome.uncovered == []
    heads = {url: headers for method, url, headers in services.calls if method == "HEAD"}
    assert heads == {head: {"Authorization": "Bearer g"}}
    assert "gcr.io" in tools_watch.HOSTS


def test_an_image_on_another_registry_is_not_covered_and_mcr_needs_no_token() -> None:
    quay = tool_parts.Part(name="q", used_by=("t",), named_in=("x",), image=f"quay.io/demo/q:1@{_PIN}")
    mcr = tool_parts.Part(name="sdk", used_by=("t",), named_in=("x",),
                          image=f"mcr.microsoft.com/dotnet/sdk:10.0@{_PIN}")
    services = _Services(heads={"https://mcr.microsoft.com/v2/dotnet/sdk/manifests/10.0":
                                {"docker-content-digest": _PIN}})
    outcome = _run([quay, mcr], services)
    assert outcome.items == [] and [entry.subject for entry in outcome.uncovered] == ["q"]
    assert [call for call in services.calls if call[0] == "GET"] == []


@pytest.mark.parametrize(("part", "url", "answer"), [
    (_PY, "https://pypi.org/pypi/pyyaml/json",
     {"ownership": {"organization": None, "roles": [{"role": "Owner", "user": "ingy"}, {"role": "Owner", "user": "new"},
                                                   {"role": "Owner", "user": "tinita"}]}}),
    (tool_parts.Part(name="parser", used_by=("t",), named_in=("x",),
                     package="pkg:npm/%40typescript-eslint/parser@8.0.0", maintainers=("ingy", "nitzmahone", "tinita")),
     "https://registry.npmjs.org/-/package/@typescript-eslint%2Fparser/collaborators",
     {"ingy": "write", "new": "write", "tinita": "write", "reader": "read"}),
    (tool_parts.Part(name="sc", used_by=("t",), named_in=("x",), package="pkg:hackage/ShellCheck@0.12.0",
                     maintainers=("ingy", "nitzmahone", "tinita")),
     "https://hackage.haskell.org/package/ShellCheck/maintainers/",
     {"members": [{"username": "ingy"}, {"username": "new"}, {"username": "tinita"}]}),
])
def test_a_change_of_maintainers_names_who_came_and_who_left(part: tool_parts.Part, url: str, answer: object) -> None:
    outcome = _run([part], _Services(gets={url: answer}))
    assert _kinds(outcome) == ["maintainers-changed"]
    assert "added new, and removed nitzmahone" in outcome.items[0].detail
    assert outcome.items[0].state == "ingy,new,tinita"


def test_nuget_s_owners_come_from_the_search_service_that_its_index_names() -> None:
    part = tool_parts.Part(name="r", used_by=("t",), named_in=("x",), package="pkg:nuget/Roslynator.Analyzers@4.0.0",
                           maintainers=("jpihrt",))
    search = ("https://azuresearch-usnc.nuget.org/query?q=packageid%3ARoslynator.Analyzers&prerelease=false"
              "&semVerLevel=2.0.0")
    services = _Services(gets={
        "https://api.nuget.org/v3/index.json": {"resources": [
            {"@id": "https://evil.example/query", "@type": "SearchQueryService"},
            {"@id": "https://azuresearch-usnc.nuget.org/query", "@type": "SearchQueryService/3.5.0"}]},
        search: {"data": [{"id": "Roslynator.Analyzers", "owners": ["jpihrt"]}]}})
    assert _run([part], services).items == []
    empty = _Services(gets={**services.gets, search: {"data": []}})
    outcome = _run([part], empty)
    assert outcome.items == [] and [entry.reason for entry in outcome.unchecked] == [
        "the registry named no maintainers"]


def test_a_package_with_no_maintainers_in_its_baseline_is_not_covered() -> None:
    outcome = _run([replace(_PY, maintainers=())], _Services())
    assert ("pyyaml", "the record has no maintainers of it yet, so the refresh script must fill them") in [
        (entry.subject, entry.reason) for entry in outcome.uncovered]


def _entry(tmp_path: Path, text: str, parts: list[tool_parts.Part]) -> list[tools_reviewed.Review]:
    path = tmp_path / tools_reviewed.FILE_NAME
    path.write_text(text, encoding="utf-8")
    return tools_reviewed.load(path, parts)


def test_a_review_of_a_kind_holds_until_its_state_changes(tmp_path: Path) -> None:
    text = ('[[reviewed]]\nparts = ["base"]\nversion = "' + _PIN + '"\nkind = "image-newer-build"\nstate = "'
            + _NEW + '"\nreason = "The new build waits for the next image release."\nreviewed = 2026-12-29\n'
            'review_by = 2027-01-29\n')
    reviews = _entry(tmp_path, text, [_BASE])
    item = tools_check.Item(kind="image-newer-build", subject="s", detail="d.", parts=("base",), state=_NEW)
    outcome = Outcome(items=[item])
    assert len(tools_reviewed.apply(outcome, reviews, [_BASE], ["watch"], _TODAY).reviewed) == 1
    newer = Outcome(items=[replace(item, state="sha256:" + "3" * 64)])
    tools_reviewed.apply(newer, reviews, [_BASE], ["watch"], _TODAY)
    assert newer.items[0].detail.endswith(f"since the state is now sha256:{'3' * 64}, not {_NEW}.")
    # A stale entry of a kind counts once the source "watch" read each part.
    empty = Outcome()
    tools_reviewed.apply(empty, reviews, [_BASE], ["watch"], _TODAY)
    assert [item.kind for item in empty.items] == ["reviewed-stale"]
    assert tools_reviewed.apply(Outcome(), reviews, [_BASE], ["osv"], _TODAY).reviewed == []


@pytest.mark.parametrize(("extra", "message"), [
    ('kind = "repository-inactive"\nadvisory = "CVE-2026-1"\n', "an advisory or a kind, and not both"),
    ('kind = "nothing"\n', "is not one of"),
    ('kind = "license-changed"\n', "names the state that it reviewed"),
    ('kind = "repository-inactive"\nstate = "x"\n', "has no state"),
    ('advisory = "CVE-2026-1"\nstate = "x"\n', "only an entry of a kind has"),
])
def test_an_entry_of_a_kind_follows_its_rules(tmp_path: Path, extra: str, message: str) -> None:
    text = ('[[reviewed]]\nparts = ["lib"]\nversion = "1.2"\nreason = "A reason."\nreviewed = 2026-12-29\n'
            'review_by = 2027-01-29\n' + extra)
    with pytest.raises(tools_check.ForePassError, match=message):
        _entry(tmp_path, text, [_LIB])


def test_the_command_runs_the_source_and_names_its_hosts(tmp_path: Path) -> None:
    config = tmp_path / "global.toml"
    config.write_text("tools_check_network = true\ntools_check_inactive_days = 30\n", encoding="utf-8")
    services = _Services(posts={"https://github.com/demo/lib.git/git-upload-pack": _ls_refs(f"{_SHA} refs/tags/v1.2")})

    class _GitHub(_Services):
        def get(self, url: str, **kwargs: object) -> bytes:
            if url.endswith("/readme"):
                raise http_fetch.FetchError("HTTP 404", 404)
            return json.dumps({**_REPOSITORY, "pushed_at": "2026-10-01T00:00:00Z"}).encode()

    outcome = tools_check.run_tools_check(global_config=str(config), sources=["watch"], fetcher=services,
                                          github_fetcher=_GitHub(), parts=[_LIB], environ={}, today=_TODAY)
    assert outcome.items == [] and outcome.exit_code == tools_check.EXIT_CLEAN
    assert [item.kind for item in outcome.listed] == ["repository-inactive"] and "## Listed" in outcome.report
    assert "registry-1.docker.io" in outcome.report and "repo1.maven.org" in outcome.report
    assert "| watch | 1 part(s) |" in outcome.report
    config.write_text(config.read_text(encoding="utf-8") + 'tools_check_inactive = "item"\n', encoding="utf-8")
    item = tools_check.run_tools_check(global_config=str(config), sources=["watch"], fetcher=services,
                                       github_fetcher=_GitHub(), parts=[_LIB], environ={}, today=_TODAY)
    assert _kinds(item) == ["repository-inactive"] and item.exit_code == tools_check.EXIT_FOUND


@pytest.mark.skipif(os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
                    reason="Set FOREPASS_NETWORK_TESTS=1 to read the real services.")
def test_the_real_services_confirm_the_record_and_find_a_planted_change() -> None:
    # The record's baseline as it is, and three planted changes: a tag's commit, a base image's digest, and one
    # maintainer fewer. Each planted change must show, and nothing must fail to read.
    parts = tool_parts.load(Path(__file__).resolve().parents[3] / tool_parts.FILE_NAME)
    by_name = {part.name: part for part in parts}
    planted = [replace(by_name["pitest"], commit=_SHA),
               replace(by_name["eclipse-temurin 25"], image="eclipse-temurin:25-jdk-noble@" + _PIN),
               replace(by_name["pyyaml"], maintainers=by_name["pyyaml"].maintainers[1:])]
    # Packages that their registries mark as deprecated, each checked by hand on 29 December 2026.
    deprecated = {"request": "pkg:npm/request@2.88.2", "WindowsAzure.Storage": "pkg:nuget/WindowsAzure.Storage@9.3.3",
                  "mysql-connector-java": "pkg:maven/mysql/mysql-connector-java@8.0.33",
                  "golang/protobuf": "pkg:golang/github.com/golang/protobuf@v1.5.4",
                  "AERN-Basics": "pkg:hackage/AERN-Basics@2011.1.0.1", "typed-ast": "pkg:pypi/typed-ast@1.5.5"}
    planted += [tool_parts.Part(name=name, used_by=("t",), named_in=("x",), package=package)
                for name, package in deprecated.items()]
    token = os.environ.get("FOREPASS_GITHUB_TOKEN", "")
    hosts = frozenset(tools_watch.HOSTS)
    github = http_fetch.Fetcher(hosts=hosts, tokens={"api.github.com": token} if token else {})
    outcome = Outcome()
    tools_watch.Watch(client=http_fetch.Fetcher(hosts=hosts), github_get=lambda url: json.loads(github.get(url)),
                      outcome=outcome).run(planted)
    assert outcome.unchecked == []
    found = {(item.kind, item.parts) for item in outcome.items}
    planted_changes = {("image-newer-build", ("eclipse-temurin 25",)), ("maintainers-changed", ("pyyaml",)),
                       ("tag-moved", ("pitest",)), *[("package-deprecated", (name,)) for name in deprecated]}
    assert planted_changes <= found, planted_changes - found


def test_a_repository_s_item_covers_the_parts_of_one_pin() -> None:
    # Two pins of one repository, such as commons-lang3 3.18.0 and 3.20.0, give one item each, since an entry of
    # tools.reviewed.toml names one version.
    old = replace(_LIB, name="lib 1.1", package="pkg:maven/org.demo/lib@1.1", tag="v1.1")
    services = _Services(posts={_LIB_REFS: _ls_refs(f"{_SHA} refs/tags/v1.2", f"{_SHA} refs/tags/v1.1")})
    outcome = _run([_LIB, old], services, {70: {**_REPOSITORY, "archived": True}})
    assert sorted(item.parts for item in outcome.items) == [("lib",), ("lib 1.1",)]


def test_the_command_s_hosts_for_the_source_are_the_module_s_hosts() -> None:
    assert tools_check.SOURCES["watch"] == tools_watch.HOSTS


def test_an_answer_of_github_that_does_not_parse_is_not_checked() -> None:
    outcome = Outcome()

    def github_get(url: str) -> object:
        raise json.JSONDecodeError("bad", "x", 0)

    tools_watch.Watch(client=_Services(), github_get=github_get, outcome=outcome, today=_TODAY).repositories([_LIB])
    assert outcome.items == [] and len(outcome.unchecked) == 1
