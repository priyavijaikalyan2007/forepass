# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f319625f-9b0e-41b7-885a-8d18f5a96e16
# Created: 2026

# COMPONENT: ForePassToolsCheckTests
# PURPOSE: Tests `forepass tools check` (#488) with recorded answers, its settings, its HTTPS client, and Debian's
#   version order. One test reads the real Launchpad when FOREPASS_NETWORK_TESTS=1.
# RELATES: [[ForePassToolsCheck]] [[ForePassHttpFetch]] [[ForePassDebianVersion]]

import json
import os
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Self

import pytest

from forepass import cli
from forepass.core import configuration, debian_version, http_fetch, test_vm, tool_parts
from forepass.core.errors import ForePassError
from forepass.tracks import tools_check

# The Launchpad tests read that source alone.
_UBUNTU = ["ubuntu"]
_TEMPLATE = test_vm.files_dir() / "forepass-tests.yaml"


def _entry(name: str, version: str, pocket: str) -> dict[str, object]:
    return {"binary_package_name": name, "binary_package_version": version, "pocket": pocket, "status": "Published"}


class _Launchpad:
    """Answers as Launchpad does, from a table of (package, arch) to published entries, and records each URL."""

    def __init__(self, table: dict[tuple[str, str], list[dict[str, object]]], fail: set[str] = frozenset()) -> None:
        self.table, self.fail = table, fail
        self.urls: list[str] = []

    def get(self, url: str, *, max_bytes: int = 0, accept: str = "") -> bytes:
        self.urls.append(url)
        package = url.split("binary_name=")[1].split("&")[0]
        arch = url.rsplit("/", 1)[1]
        if package in self.fail:
            raise http_fetch.FetchError("api.launchpad.net answered HTTP 503 for /1.0/ubuntu/+archive/primary.")
        return json.dumps({"total_size": 1, "entries": self.table.get((package, arch), [])}).encode()

    def post(self, url: str, body: bytes, **kwargs: object) -> bytes:
        raise AssertionError("no POST")


def _template(tmp_path: Path, **changes: str) -> Path:
    text = _TEMPLATE.read_text(encoding="utf-8")
    for package, version in changes.items():
        pinned = test_vm.pins(_TEMPLATE)[package]
        text = text.replace(f'"{package}={pinned}"', f'"{package}={version}"')
    path = tmp_path / "forepass-tests.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _published_as_pinned() -> dict[tuple[str, str], list[dict[str, object]]]:
    table = {(package, arch): [_entry(package, version, "Updates")]
             for package, version in test_vm.pins(_TEMPLATE).items() for arch in ("arm64", "amd64")}
    for name, version, arches in _IMAGE_DEBS:
        for arch in arches:
            table[(name, arch)] = [_entry(name, version, "Security")]
    return table


def _image_debs() -> list[tuple[str, str, tuple[str, ...]]]:
    found = []
    for part in tool_parts.load(test_vm.files_dir().parents[1] / tool_parts.FILE_NAME):
        if part.purl_type == "deb":
            _, path, version, qualifiers = tool_parts.purl(part.package)
            found.append((path.split("/", 1)[1], version,
                          (qualifiers["arch"],) if "arch" in qualifiers else ("arm64", "amd64")))
    return found


_IMAGE_DEBS = _image_debs()
# Each pin of the test VM for two processors, and each Ubuntu part of the images for its processors.
_CHECKED = 2 * len(test_vm.pins(_TEMPLATE)) + sum(len(arches) for _, _, arches in _IMAGE_DEBS)


def _global(tmp_path: Path, text: str = "tools_check_network = true\n") -> str:
    path = tmp_path / "global.toml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_with_the_network_off_the_command_makes_no_call(tmp_path: Path) -> None:
    fake = _Launchpad({})
    outcome = tools_check.run_tools_check(global_config=_global(tmp_path, ""), fetcher=fake)
    assert fake.urls == []
    assert outcome.exit_code == tools_check.EXIT_UNCHECKED and not outcome.items
    assert "does not set `tools_check_network = true`" in outcome.report and "api.launchpad.net" in outcome.report


def test_a_pin_that_ubuntu_no_longer_publishes_is_reported_with_what_it_offers(tmp_path: Path) -> None:
    table = _published_as_pinned()
    table[("uidmap", "arm64")] = [_entry("uidmap", "1:4.13+dfsg1-4ubuntu3.4", "Updates"),
                                  _entry("uidmap", "1:4.13+dfsg1-4ubuntu3.4", "Security"),
                                  _entry("uidmap", "1:4.13+dfsg1-4ubuntu3", "Release")]
    table[("uidmap", "amd64")] = table[("uidmap", "arm64")]
    outcome = tools_check.run_tools_check(sources=_UBUNTU, global_config=_global(tmp_path), fetcher=_Launchpad(table),
                                          template=_template(tmp_path, uidmap="1:4.13+dfsg1-4ubuntu3.0"))
    (item,) = outcome.items
    assert item.kind == "replaced-pin" and item.subject == "the test VM's package uidmap"
    assert "pins uidmap 1:4.13+dfsg1-4ubuntu3.0. For arm64, amd64, Ubuntu noble publishes it in no pocket" \
        in item.detail
    assert "Ubuntu publishes 1:4.13+dfsg1-4ubuntu3.4 (Security, Updates), 1:4.13+dfsg1-4ubuntu3 (Release)" \
        in item.detail
    assert outcome.exit_code == tools_check.EXIT_FOUND and outcome.checked == {"ubuntu": _CHECKED}


def test_a_pin_that_a_newer_security_build_supersedes_is_reported(tmp_path: Path) -> None:
    table = _published_as_pinned()
    table[("podman", "arm64")] = [_entry("podman", "4.9.3+ds1-1ubuntu0.2", "Updates"),
                                  _entry("podman", "4.9.3+ds1-1ubuntu0.3", "Security"),
                                  _entry("podman", "4.9.3+ds1-1build2", "Release")]
    outcome = tools_check.run_tools_check(sources=_UBUNTU, global_config=_global(tmp_path), fetcher=_Launchpad(table))
    (item,) = outcome.items
    assert item.kind == "newer-build" and "4.9.3+ds1-1ubuntu0.3 (Security)" in item.detail


def test_an_older_build_in_another_pocket_is_not_newer(tmp_path: Path) -> None:
    # Launchpad publishes podman 0.1 in Security while Updates holds 0.2, the pin. That needs no look.
    table = _published_as_pinned()
    table[("podman", "arm64")] = [_entry("podman", "4.9.3+ds1-1ubuntu0.2", "Updates"),
                                  _entry("podman", "4.9.3+ds1-1ubuntu0.1", "Security")]
    outcome = tools_check.run_tools_check(sources=_UBUNTU, global_config=_global(tmp_path), fetcher=_Launchpad(table))
    assert outcome.items == [] and outcome.unchecked == [] and outcome.exit_code == tools_check.EXIT_CLEAN


def test_an_ubuntu_part_of_an_image_that_ubuntu_replaced_is_reported_with_its_dockerfile(tmp_path: Path) -> None:
    table = _published_as_pinned()
    table[("git", "amd64")] = [_entry("git", "1:2.43.0-1ubuntu7.9", "Security")]
    outcome = tools_check.run_tools_check(sources=_UBUNTU, global_config=_global(tmp_path), fetcher=_Launchpad(table))
    (item,) = outcome.items
    assert item.kind == "replaced-pin" and item.subject == "the package git of the java-build image"
    assert "For amd64, Ubuntu noble publishes it in no pocket" in item.detail
    assert "the image cannot be built until ForePass has a newer pin in containers/java-build/Dockerfile" in item.detail
    # xz-utils is a part of the infer image, which is for amd64 alone, so ForePass asks Launchpad for amd64 alone.
    assert ("xz-utils", "amd64") in {(name, arches[0]) for name, _, arches in _IMAGE_DEBS if len(arches) == 1}


def test_a_pin_published_only_in_proposed_is_replaced_since_the_vm_does_not_read_proposed(tmp_path: Path) -> None:
    table = _published_as_pinned()
    pinned = test_vm.pins(_TEMPLATE)["podman"]
    table[("podman", "amd64")] = [_entry("podman", pinned, "Proposed"),
                                  _entry("podman", "4.9.3+ds1-1build2", "Release")]
    outcome = tools_check.run_tools_check(sources=_UBUNTU, global_config=_global(tmp_path), fetcher=_Launchpad(table))
    (item,) = outcome.items
    assert item.kind == "replaced-pin" and "For amd64, Ubuntu noble" in item.detail
    # The builds that it names are amd64's alone, though arm64 has the pin in Updates.
    assert item.detail.endswith(f"Ubuntu publishes {pinned} (Proposed), 4.9.3+ds1-1build2 (Release).")


def test_the_text_of_an_error_reaches_the_report_only_as_plain_text(tmp_path: Path) -> None:
    class _Evil(_Launchpad):
        def get(self, url: str, **kwargs: object) -> bytes:
            raise http_fetch.FetchError(
                "api.launchpad.net redirected to another host, <img src=x>`|*[a](b)\x1b[31m &#8238; \u202e."
            )

    outcome = tools_check.run_tools_check(sources=["ubuntu"], global_config=_global(tmp_path), fetcher=_Evil({}))
    # An entity such as &#8238; would show as a character that turns text around, so no ampersand passes (#524).
    for char in "<>`|*[]\x1b&\u202e":
        assert char not in outcome.report.split("## Not checked")[1], char
    assert tools_check.plain("x" * 400).endswith("...") and len(tools_check.plain("x" * 400)) == 300


def test_a_source_that_fails_leaves_its_parts_not_checked(tmp_path: Path) -> None:
    outcome = tools_check.run_tools_check(sources=["ubuntu"], global_config=_global(tmp_path),
                                          fetcher=_Launchpad(_published_as_pinned(), fail={"netavark"}))
    assert [part.subject for part in outcome.unchecked] == [
        "the test VM's package netavark for arm64", "the test VM's package netavark for amd64"]
    assert "HTTP 503" in outcome.unchecked[0].reason and outcome.exit_code == tools_check.EXIT_UNCHECKED
    assert outcome.checked == {"ubuntu": _CHECKED - 2}


def test_text_of_a_bad_form_never_reaches_the_report(tmp_path: Path) -> None:
    table = _published_as_pinned()
    table[("podman", "arm64")] = [_entry("podman", "9.9 <script>", "Security"), _entry("podman", "9.9", "Nowhere"),
                                  _entry("other", "9.9", "Security")]
    outcome = tools_check.run_tools_check(sources=_UBUNTU, global_config=_global(tmp_path), fetcher=_Launchpad(table))
    # Each entry was of a bad form, so the answer counts as empty, and the part is not checked, not replaced.
    assert "<script>" not in outcome.report and outcome.items == []
    assert [(part.subject, part.reason) for part in outcome.unchecked] == [
        ("the test VM's package podman for arm64", "Ubuntu noble publishes no such binary")]


def test_the_report_and_its_data_go_only_to_the_folder_of_out(tmp_path: Path) -> None:
    out = tmp_path / "out"
    outcome = tools_check.run_tools_check(out=str(out), sources=["ubuntu"], global_config=_global(tmp_path),
                                          fetcher=_Launchpad(_published_as_pinned()))
    assert sorted(path.name for path in out.iterdir()) == ["tools-check.json", "tools-check.md"]
    data = json.loads((out / "tools-check.json").read_text(encoding="utf-8"))
    assert data == {"items": [], "listed": [], "reviewed": [], "unchecked": [], "uncovered": [],
                    "checked": {"ubuntu": _CHECKED},
                    "exit_code": 0}
    assert outcome.written == [out / "tools-check.md", out / "tools-check.json"]


def test_an_unknown_source_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ForePassError, match="has no source cargo"):
        tools_check.run_tools_check(global_config=_global(tmp_path), sources=["cargo"], fetcher=_Launchpad({}))


def test_the_command_line_runs_the_check_and_refuses_upgrade(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(http_fetch, "Fetcher", lambda **kwargs: _Launchpad(_published_as_pinned()))
    assert cli.main(["tools", "check", "--source", "ubuntu", "--global-config", _global(tmp_path)]) == 0
    assert f"| ubuntu | {_CHECKED} pin(s) for a processor |" in capsys.readouterr().out
    assert cli.main(["tools", "upgrade"]) == 2


def test_only_the_global_file_may_set_the_settings_of_tools_check(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "forepass.toml").write_text("tools_check_network = true\n", encoding="utf-8")
    with pytest.raises(ForePassError, match="only the global file may set it"):
        configuration.load(target, global_path=None)
    both = Path(_global(tmp_path, 'tools_check_network = true\ngithub_login = "token"\n'))
    config = configuration.load_global(both)
    assert config.tools_check_network() and config.github_login() == "token"
    # A run of forepass code reads the same global file, with its settings, and fails on none of them.
    (target / "forepass.toml").write_text("", encoding="utf-8")
    assert configuration.load(target, global_path=both).config.github_login() == "token"
    assert configuration.Configuration(raw={}).github_login() == "none"
    with pytest.raises(ForePassError, match="expects"):
        configuration.Configuration(raw={"github_login": "mine"}).github_login()
    assert configuration.Configuration(raw={}).tools_check_inactive_days() == 365
    assert configuration.Configuration(raw={"tools_check_inactive_days": 30}).tools_check_inactive_days() == 30
    for bad in (0, 3651, True, "30"):
        with pytest.raises(ForePassError, match="'tools_check_inactive_days' expects a whole number"):
            configuration.Configuration(raw={"tools_check_inactive_days": bad}).tools_check_inactive_days()
    assert configuration.Configuration(raw={}).tools_check_inactive() == "list"
    assert configuration.Configuration(raw={"tools_check_inactive": "item"}).tools_check_inactive() == "item"
    for bad in ("off", True, 1):
        with pytest.raises(ForePassError, match="'tools_check_inactive' expects"):
            configuration.Configuration(raw={"tools_check_inactive": bad}).tools_check_inactive()
    (target / "forepass.toml").write_text("tools_check_inactive_days = 30\n", encoding="utf-8")
    with pytest.raises(ForePassError, match="only the global file may set it"):
        configuration.load(target, global_path=None)
    for name, default in (("tools_check_nvd_cpe", False), ("tools_reviewed_lapse_on_release", True)):
        assert getattr(configuration.Configuration(raw={}), name)() is default
        assert getattr(configuration.Configuration(raw={name: not default}), name)() is (not default)
        with pytest.raises(ForePassError, match=f"'{name}' expects true or false"):
            getattr(configuration.Configuration(raw={name: "yes"}), name)()
        (target / "forepass.toml").write_text(f"{name} = {str(not default).lower()}\n", encoding="utf-8")
        with pytest.raises(ForePassError, match="only the global file may set it"):
            configuration.load(target, global_path=None)


def test_github_login_chooses_the_token_and_never_guesses() -> None:
    assert tools_check.github_token("none", {"FOREPASS_GITHUB_TOKEN": "x"}) is None
    assert tools_check.github_token("token", {"FOREPASS_GITHUB_TOKEN": " t1 \n"}) == "t1"
    with pytest.raises(ForePassError, match="FOREPASS_GITHUB_TOKEN, which is not set"):
        tools_check.github_token("token", {})
    calls: list[list[str]] = []

    def gh(argv: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "gho_abc\n", "")

    assert tools_check.github_token("current", {}, gh) == "gho_abc" and calls == [["gh", "auth", "token"]]
    with pytest.raises(ForePassError, match="found no login"):
        tools_check.github_token("current", {}, lambda argv: subprocess.CompletedProcess(argv, 1, "", "no"))


def test_the_client_reads_only_its_hosts_over_https_and_a_token_goes_to_its_own_host() -> None:
    fetcher = http_fetch.Fetcher(hosts=frozenset({"api.osv.dev"}), tokens={"api.github.com": "secret"})
    for url in ("http://api.osv.dev/v1/query", "https://example.com/x", "https://api.osv.dev.example.com/"):
        with pytest.raises(http_fetch.FetchError, match="may not fetch"):
            fetcher.get(url)
    handler = http_fetch._SameHost()
    request = urllib.request.Request("https://api.osv.dev/a")
    with pytest.raises(http_fetch.FetchError, match="redirected to another host"):
        handler.redirect_request(request, None, 302, "Found", {}, "https://evil.example/b")
    with pytest.raises(http_fetch.FetchError, match="redirected to another host"):
        handler.redirect_request(request, None, 302, "Found", {}, "http://api.osv.dev/b")
    assert handler.redirect_request(request, None, 302, "Found", {}, "https://api.osv.dev/b") is not None


def test_head_reads_headers_only_and_a_request_s_own_headers_stay_off_a_redirect(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[urllib.request.Request] = []

    class _Answer:
        def __init__(self) -> None:
            self.headers = {"Docker-Content-Digest": "sha256:" + "a" * 64}

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, size: int = -1) -> bytes:
            raise AssertionError("a HEAD request reads no body")

    class _Opener:
        def open(self, request: urllib.request.Request, timeout: float) -> _Answer:
            seen.append(request)
            if request.full_url.endswith("/gone"):
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
            return _Answer()

    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: _Opener())
    fetcher = http_fetch.Fetcher(hosts=frozenset({"registry-1.docker.io"}))
    answer = fetcher.head("https://registry-1.docker.io/v2/library/x/manifests/1", accept="application/x",
                          headers={"Authorization": "Bearer scoped"})
    assert answer == {"docker-content-digest": "sha256:" + "a" * 64}
    (request,) = seen
    assert request.get_method() == "HEAD" and request.unredirected_hdrs["Authorization"] == "Bearer scoped"
    assert "Authorization" not in request.headers
    with pytest.raises(http_fetch.FetchError) as raised:
        fetcher.head("https://registry-1.docker.io/v2/library/x/manifests/gone")
    assert raised.value.status == 404


@pytest.mark.parametrize(("left", "right", "order"), [
    # Each pair was checked against dpkg --compare-versions on Ubuntu 24.04.
    ("4.9.3+ds1-1ubuntu0.2", "4.9.3+ds1-1ubuntu0.1", 1),
    ("4.9.3+ds1-1ubuntu0.1", "4.9.3+ds1-1build2", 1),
    ("1:4.13+dfsg1-4ubuntu3.0", "1:4.13+dfsg1-4ubuntu3", 1),
    ("1.0~rc1", "1.0", -1),
    ("1.0", "1.0-1", -1),
    ("2.8.2+ds1-1ubuntu0.24.04.3", "2.8.2+ds1-1ubuntu0.24.04.10", -1),
    ("1.0a", "1.0+", -1),
    ("1.0~", "1.0~~", 1),
    ("0:1.0", "1.0", 0),
    ("1:0.1", "2.0", 1),
    ("1.01", "1.1", 0),
    ("1.0.0", "1.0", 1),
])
def test_debian_versions_sort_as_dpkg_sorts_them(left: str, right: str, order: int) -> None:
    assert debian_version.compare(left, right) == order
    assert debian_version.compare(right, left) == -order


@pytest.mark.skipif(os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
                    reason="Set FOREPASS_NETWORK_TESTS=1 to read the real Launchpad.")
def test_the_real_archive_reports_a_planted_replaced_pin_and_a_superseded_one(tmp_path: Path) -> None:
    # The planted versions come from Launchpad's answer today, so the test holds as Ubuntu publishes new builds.
    client = http_fetch.Fetcher(hosts=frozenset({"api.launchpad.net"}))
    published = tools_check._published(client, "podman", "noble", "arm64")
    newest = max((version for version, pocket in published if pocket in ("Security", "Updates")),
                 key=tools_check._VersionKey)
    older = [version for version, pocket in published
             if pocket in tools_check._INSTALLABLE and debian_version.compare(version, newest) < 0]
    assert older, published
    pinned = test_vm.pins(_TEMPLATE)["uidmap"]
    # A version with "~forepass" sorts before the pin, and no archive holds it.
    template = _template(tmp_path, uidmap=f"{pinned}~forepass1", podman=max(older, key=tools_check._VersionKey))
    outcome = tools_check.run_tools_check(sources=["ubuntu"], global_config=_global(tmp_path), template=template)
    kinds = {item.subject: item.kind for item in outcome.items}
    assert kinds["the test VM's package uidmap"] == "replaced-pin", outcome.report
    assert kinds["the test VM's package podman"] == "newer-build", outcome.report
    assert outcome.unchecked == [] and outcome.checked == {"ubuntu": _CHECKED}, outcome.report
    # Each pin that ForePass ships still installs. When this fails, forepass init fails too: update the pin.
    current = tools_check.run_tools_check(sources=["ubuntu"], global_config=_global(tmp_path))
    assert not [item for item in current.items if item.kind == "replaced-pin"], current.report
    assert current.unchecked == [], current.report


def test_with_the_network_off_the_report_names_each_host_that_the_command_would_read(tmp_path: Path) -> None:
    config = tmp_path / "global.toml"
    config.write_text("", encoding="utf-8")
    outcome = tools_check.run_tools_check(global_config=str(config), sources=["osv"])
    assert outcome.exit_code == tools_check.EXIT_UNCHECKED
    assert "- `api.osv.dev`\n- `repo1.maven.org`\n- `pypi.org`" in outcome.report
    assert "- `hackage.haskell.org`" in outcome.report
    assert tools_check.hosts_of(["ubuntu", "kev"]) == ("api.launchpad.net", "www.cisa.gov")
