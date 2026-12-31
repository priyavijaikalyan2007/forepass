# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b9e5e2ad-77bf-4166-9b22-70e1b5794fef
# Created: 2026

# COMPONENT: ForePassToolsAdvisoriesTests
# PURPOSE: Tests the advisory sources of `forepass tools check` (#491) with recorded answers in the forms that OSV,
#   GitHub, NVD, and CISA send. One test reads the real services when FOREPASS_NETWORK_TESTS=1.
# RELATES: [[ForePassToolsAdvisories]] [[ForePassToolsCheck]]

import json
from dataclasses import replace
import os
import urllib.parse
from datetime import date
from pathlib import Path

import pytest

from forepass.core import http_fetch, tool_parts
from forepass.tracks import tools_advisories as advisories
from forepass.tracks import tools_check

_TODAY = date(2026, 12, 28)
_TEXT = tool_parts.Part(name="commons-text", used_by=("pit",), named_in=("x",),
                        package="pkg:maven/org.apache.commons/commons-text@1.9",
                        repository="https://github.com/apache/commons-text", tag="rel/commons-text-1.9",
                        commit="a" * 40)
_PMD = tool_parts.Part(name="pmd", used_by=("pmd",), named_in=("x",), package="pkg:github/pmd/pmd@pmd_releases/7.30.0",
                       repository="https://github.com/pmd/pmd", tag="pmd_releases/7.30.0", commit="b" * 40,
                       bundles=("net.sourceforge.pmd:*",))
_IMAGE = tool_parts.Part(name="python 3.12", used_by=("ruff",), named_in=("x",),
                         image="python:3.12-slim-bookworm@sha256:" + "c" * 64)

# Rows of PMD's own advisories, as GitHub sent them on 28 December 2026, cut to the fields that ForePass reads.
_PMD_ADVISORIES = [
    {"ghsa_id": "GHSA-g9qq-q6c7-6pfr", "cve_id": None, "severity": "low",
     "summary": "XSS via unescaped file name in CPD's Markdown format",
     "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "net.sourceforge.pmd:pmd-core"},
                          "vulnerable_version_range": ">= 7.17.0", "patched_versions": ">= 7.31.0"}]},
    # Its range is open, and its fix is 7.30.0, so 7.30.0 is not affected.
    {"ghsa_id": "GHSA-p8c4-pmh9-36vf", "cve_id": None, "severity": "low", "summary": "fixed in 7.30.0",
     "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "net.sourceforge.pmd:pmd-core"},
                          "vulnerable_version_range": ">= 7.0.0", "patched_versions": ">= 7.30.0"}]},
    # The old artifact pmd:pmd has no fix, and the release does not hold it.
    {"ghsa_id": "GHSA-jm8j-h474-h54h", "cve_id": None, "severity": "medium", "summary": "an older one",
     "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "net.sourceforge.pmd:pmd-core"},
                          "vulnerable_version_range": "<= 7.28.0", "patched_versions": ">= 7.29.0"},
                         {"package": {"ecosystem": "maven", "name": "pmd:pmd"},
                          "vulnerable_version_range": ">= 1.2", "patched_versions": ""}]},
    {"ghsa_id": "GHSA-88m4-h43f-wx84", "cve_id": "CVE-2025-23215", "severity": "low", "summary": "a span",
     "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "net.sourceforge.pmd:pmd-designer"},
                          "vulnerable_version_range": "7.0.0-7.9.0", "patched_versions": "7.10.0"}]},
]
_TEXT4SHELL = {
    "id": "GHSA-599f-7c49-w659", "aliases": ["CVE-2022-42889"],
    "summary": "Arbitrary code execution in Apache Commons Text",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.commons:commons-text"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.5"}, {"fixed": "1.10.0"}]}]}],
}


def _ghsa_url(ecosystem: str, name: str, version: str) -> str:
    query = urllib.parse.urlencode({"ecosystem": ecosystem, "affects": f"{name}@{version}", "per_page": 100})
    return f"{advisories.GITHUB}/advisories?{query}"


def _answers() -> dict[str, object]:
    repo = "security-advisories?state=published&per_page=100&page=1"
    return {
        f"{advisories.OSV}/querybatch": {"results": [{"vulns": [{"id": "GHSA-599f-7c49-w659"}]}, {}, {}]},
        f"{advisories.OSV}/vulns/GHSA-599f-7c49-w659": _TEXT4SHELL,
        _ghsa_url("maven", "org.apache.commons:commons-text", "1.9"): [{
            "ghsa_id": "GHSA-599f-7c49-w659", "cve_id": "CVE-2022-42889", "severity": "critical",
            "summary": "Arbitrary code execution in Apache Commons Text",
            "vulnerabilities": [{"package": {"name": "org.apache.commons:commons-text"},
                                 "first_patched_version": "1.10.0"}]}],
        f"{advisories.GITHUB}/repos/apache/commons-text/{repo}": [],
        f"{advisories.GITHUB}/repos/pmd/pmd/{repo}": _PMD_ADVISORIES,
        f"{advisories.NVD}?cveId=CVE-2022-42889": {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [
            {"cvssData": {"baseSeverity": "CRITICAL"}}]}}}]},
        advisories.KEV: {"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]},
        "https://repo1.maven.org/maven2/org/apache/commons/commons-text/":
            '<a href="1.10.0/">1.10.0/</a>                                        2022-09-24 17:23      -',
        f"{advisories.GITHUB}/repos/pmd/pmd/releases/tags/pmd_releases%2F7.31.0":
            {"published_at": "2026-12-28T09:51:12Z"},
    }


class _Services:
    """Answers as the services do, from a table of URL to answer, and records each call."""

    def __init__(self, answers: dict[str, object], refuse: str = "") -> None:
        self.answers, self.refuse = answers, refuse
        self.calls: list[str] = []

    def _answer(self, url: str) -> bytes:
        self.calls.append(url)
        if self.refuse and url.startswith(self.refuse):
            raise http_fetch.FetchError("api.github.com answered HTTP 403 for /advisories.")
        if url not in self.answers:
            raise http_fetch.FetchError(f"no answer for {url}")
        value = self.answers[url]
        return value.encode() if isinstance(value, str) else json.dumps(value).encode()

    def get(self, url: str, **kwargs: object) -> bytes:
        return self._answer(url)

    def post(self, url: str, body: bytes, **kwargs: object) -> bytes:
        return self._answer(url)


def _run(parts: list[tool_parts.Part], services: _Services, **kwargs: object) -> tools_check.Outcome:
    outcome = tools_check.Outcome()
    checker = advisories.Advisories(client=services, github=services, outcome=outcome, sleep=lambda seconds: None,
                                    today=_TODAY, **kwargs)
    found = checker.osv(parts) + checker.ghsa(parts) + checker.repository(parts)
    cves = {text for one in found for text in one.ids if text.startswith("CVE-")}
    checker.items(found, checker.nvd_severity(cves), checker.kev())
    return outcome


@pytest.mark.parametrize(("version", "text", "expected"), [
    ("7.30.0", ">= 7.17.0", True), ("7.30.0", "<= 7.28.0", False), ("7.30.0", ">= 6.48.0, <= 7.28.0", False),
    ("7.5.0", "7.0.0-7.9.0", True), ("7.30.0", "7.0.0-7.9.0", False), ("2.1.0", "< 2.2.0", True),
    ("1.0", "~1.0", None), ("1.0", "", None),
])
def test_a_range_of_the_forms_that_advisories_use_is_read(version: str, text: str, expected: bool | None) -> None:
    assert advisories.in_range(version, text) is expected


@pytest.mark.parametrize(("left", "right", "semver", "order"), [
    ("1.0.0-rc1", "1.0.0", False, -1), ("1.0.0", "1.0.0-eisop1", False, -1), ("3.41.0-eisop1", "3.41.0", False, 1),
    ("10.0", "9.9", False, 1), ("2.0.0-nopython.alpha.1", "2.0.0", True, -1), ("v2.1.0", "v2.2.0", True, -1),
])
def test_versions_sort_as_their_ecosystems_sort_them(left: str, right: str, semver: bool, order: int) -> None:
    assert advisories.compare(left, right, semver) == order
    assert advisories.compare(right, left, semver) == -order


def test_the_sources_merge_by_alias_and_each_advisory_names_its_fix_and_its_age() -> None:
    services = _Services(_answers())
    outcome = _run([_TEXT, _PMD, _IMAGE], services)
    items = {item.subject: item for item in outcome.items}
    assert sorted(items) == ["commons-text 1.9, a part of pit", "pmd 7.30.0, a part of pmd"]
    text = items["commons-text 1.9, a part of pit"].detail
    assert text.startswith("GHSA-599f-7c49-w659, CVE-2022-42889: Arbitrary code execution in Apache Commons Text.")
    assert "Severity critical. From ghsa, osv." in text
    assert "1.10.0 fixes it. It was released on 2022-09-24, so it meets the seven-day rule." in text
    pmd = items["pmd 7.30.0, a part of pmd"].detail
    # Only g9qq: p8c4 is fixed in 7.30.0, jm8j's pmd:pmd is not in the release, and 88m4's span ends at 7.9.0.
    assert pmd.startswith("GHSA-g9qq-q6c7-6pfr: XSS via unescaped file name in CPD's Markdown format.")
    assert "From repository." in pmd
    assert "7.31.0 fixes it. It was released on 2026-12-28, so the seven-day rule holds it until 2027-01-04." in pmd
    assert outcome.unchecked == []
    uncovered = {(entry.subject, entry.source) for entry in outcome.uncovered}
    image = {("python 3.12", source) for source in ("osv", "ghsa", "repository")}
    assert uncovered == image | {("pmd", "ghsa")}
    # The commit of each part was asked of OSV in the one batch call.
    assert services.calls.count(f"{advisories.OSV}/querybatch") == 1


def test_a_part_in_cisa_s_catalog_is_marked_as_exploited() -> None:
    answers = _answers()
    answers[f"{advisories.NVD}?cveId=CVE-2022-42889"] = {"vulnerabilities": []}
    answers[advisories.KEV] = {"vulnerabilities": [{"cveID": "CVE-2022-42889", "dateAdded": "2023-01-05"}]}
    outcome = _run([_TEXT], _Services(answers))
    (item,) = outcome.items
    assert "CISA's catalog lists CVE-2022-42889 as exploited, since 2023-01-05." in item.detail


def test_after_github_refuses_a_call_for_its_limit_each_later_call_is_skipped() -> None:
    services = _Services(_answers(), refuse=f"{advisories.GITHUB}/")
    outcome = _run([_TEXT, _PMD], services)
    refused = [entry for entry in outcome.unchecked if entry.source in ("ghsa", "repository")]
    assert len(refused) == 3
    assert "the global setting github_login chooses one" in refused[-1].reason
    assert sum(url.startswith(advisories.GITHUB) for url in services.calls) == 1
    # OSV still found its advisory, so the item stands, and it does not count as clean.
    assert [item.subject for item in outcome.items] == ["commons-text 1.9, a part of pit"]


def test_a_range_that_forepass_cannot_read_needs_a_look() -> None:
    answers = _answers()
    answers[f"{advisories.GITHUB}/repos/pmd/pmd/security-advisories?state=published&per_page=100&page=1"] = [
        {"ghsa_id": "GHSA-xxxx-yyyy-zzzz", "severity": "high", "summary": "odd range",
         "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "net.sourceforge.pmd:pmd-java"},
                              "vulnerable_version_range": "every 7.x", "patched_versions": ""}]}]
    outcome = _run([_PMD], _Services(answers))
    (item,) = outcome.items
    assert item.kind == "advisory-unread"
    assert "Its range, every 7.x, is not one that ForePass reads, so check it by hand." in item.detail


_JINJA = "cpe:2.3:a:palletsprojects:jinja"


def test_the_search_by_cpe_reads_the_record_s_cpe_and_paces_nvd() -> None:
    pauses: list[float] = []
    jinja = tool_parts.Part(name="jinja2", used_by=("jinja",), named_in=("x",), package="pkg:pypi/jinja2@2.10",
                            cpe=("cpe:2.3:a:palletsprojects:jinja",))
    query = urllib.parse.urlencode({"virtualMatchString": _JINJA, "resultsPerPage": advisories.NVD_PAGE,
                                    "startIndex": 0})
    ranged = {"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": _JINJA + ":*:*:*:*:*:*:*:*",
                                                         "versionEndExcluding": "2.10.1"}]}]}
    other = {"nodes": [{"operator": "OR",
                        "cpeMatch": [{"vulnerable": True, "criteria": _JINJA + ":2.7:*:*:*:*:*:*:*"}]}]}
    services = _Services({f"{advisories.NVD}?{query}": {"vulnerabilities": [
        {"cve": {"id": "CVE-2019-10906", "descriptions": [{"lang": "en", "value": "A sandbox escape in Jinja2."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]}, "configurations": [ranged]}},
        # NVD's search returns this one too, though its criterion names only 2.7.
        {"cve": {"id": "CVE-2014-1402", "configurations": [other]}}], "totalResults": 2},
        f"{advisories.NVD}?cveId=CVE-2019-10906": {"vulnerabilities": []}})
    outcome = tools_check.Outcome()
    checker = advisories.Advisories(client=services, github=services, outcome=outcome, sleep=pauses.append,
                                    today=_TODAY)
    found = checker.nvd_cpe([jinja, _TEXT])
    checker.nvd_severity({"CVE-2019-10906"})
    assert [(one.part.name, sorted(one.ids), one.severity, one.fixed) for one in found] == [
        ("jinja2", ["CVE-2019-10906"], "high", ("2.10.1",))]
    assert pauses == [advisories.NVD_PAUSE]
    assert [(entry.subject, entry.reason) for entry in outcome.uncovered] == [
        ("commons-text", "the record names no CPE of it")]


def test_the_command_runs_each_source_and_names_each_host_in_its_report(tmp_path: Path) -> None:
    config = tmp_path / "global.toml"
    config.write_text("tools_check_network = true\n", encoding="utf-8")
    services = _Services(_answers())
    outcome = tools_check.run_tools_check(global_config=str(config), sources=["osv", "ghsa", "repository", "nvd",
                                                                               "kev"],
                                          fetcher=services, github_fetcher=services, parts=[_TEXT, _PMD, _IMAGE],
                                          environ={}, sleep=lambda seconds: None, today=_TODAY)
    assert outcome.exit_code == tools_check.EXIT_FOUND and len(outcome.items) == 2
    assert "## Not covered" in outcome.report and "3 part(s), from repository" not in outcome.report
    listed = outcome.report.split("ForePass read these hosts:", 1)[1].split("| Source |", 1)[0]
    named = [line.removeprefix("- `").removesuffix("`") for line in listed.split("\n") if line.startswith("- `")]
    assert named[:4] == ["api.osv.dev", "api.github.com", "services.nvd.nist.gov", "www.cisa.gov"]
    # Each host that the run called, such as Maven Central for a fix's date, is one that the report names.
    called = {urllib.parse.urlsplit(url).hostname for url in services.calls}
    assert "repo1.maven.org" in called and called <= set(named), called - set(named)


@pytest.mark.skipif(os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
                    reason="Set FOREPASS_NETWORK_TESTS=1 to read the real services.")
def test_the_real_services_report_a_planted_log4j_and_pmd_s_own_advisory() -> None:
    # log4j-core 2.14.1 has CVE-2021-44228, which CISA's catalog lists. PMD 7.30.0 is in the range of GHSA-g9qq,
    # which only PMD's own advisories show. Both are confirmed by the services at test time.
    log4j = tool_parts.Part(name="log4j-core", used_by=("demo",), named_in=("x",),
                            package="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
    token = os.environ.get("FOREPASS_GITHUB_TOKEN", "")
    hosts = frozenset({"api.osv.dev", "api.github.com", "services.nvd.nist.gov", "www.cisa.gov",
                       *advisories.DATE_HOSTS})
    client = http_fetch.Fetcher(hosts=hosts)
    github = http_fetch.Fetcher(hosts=hosts, tokens={"api.github.com": token} if token else {})
    outcome = tools_check.Outcome()
    checker = advisories.Advisories(client=client, github=github, outcome=outcome, token=bool(token))
    text = tool_parts.Part(name="commons-text", used_by=("demo",), named_in=("x",),
                           package="pkg:maven/org.apache.commons/commons-text@1.9",
                           cpe=("cpe:2.3:a:apache:commons_text",))
    found = checker.osv([log4j, _PMD]) + checker.ghsa([log4j]) + checker.repository([_PMD])
    by_cpe = checker.nvd_cpe([text])
    assert any("CVE-2022-42889" in one.ids and one.fixed == ("1.10.0",) for one in by_cpe), by_cpe
    checker.items(found, {}, checker.kev())
    details = {item.subject: item.detail for item in outcome.items}
    log4j_texts = [text for subject, text in details.items() if subject.startswith("log4j-core")]
    assert any("CVE-2021-44228" in text and "CISA's catalog lists CVE-2021-44228" in text and "2.15.0 fixes it" in text
               for text in log4j_texts), outcome.items
    assert "GHSA-g9qq-q6c7-6pfr" in details.get("pmd 7.30.0, a part of pmd", ""), outcome.items


def test_parts_of_one_release_share_an_item_and_a_fix_by_commit_is_named() -> None:
    # The form of OSV's record CVE-2026-112046, which it made from the CVE list with a range of ASM's commits.
    commit = "baeba2ca4e5f8196795340b015ca8b69f39740f5"
    jars = [tool_parts.Part(name=name, used_by=("pit",), named_in=("x",), package=f"pkg:maven/org.ow2.asm/{name}@9.11",
                            repository="https://gitlab.ow2.org/asm/asm", tag="ASM_9_11", commit=commit)
            for name in ("asm", "asm-tree")]
    record = {"id": "CVE-2026-112046", "summary": "OW2 ASM 9.11 before 9.11.1 Denial of Service",
              "affected": [{"ranges": [{"type": "GIT", "repo": "https://gitlab.ow2.org/asm/asm",
                                        "events": [{"introduced": commit}, {"fixed": "e" * 40}]}]}]}
    answers = {f"{advisories.OSV}/querybatch": {"results": [{}, {"vulns": [{"id": "CVE-2026-112046"}]}, {},
                                                            {"vulns": [{"id": "CVE-2026-112046"}]}]},
               f"{advisories.OSV}/vulns/CVE-2026-112046": record}
    outcome = tools_check.Outcome()
    checker = advisories.Advisories(client=_Services(answers), github=_Services({}), outcome=outcome, today=_TODAY)
    checker.items(checker.osv(jars), {"CVE-2026-112046": "MEDIUM"}, {})
    (item,) = outcome.items
    assert item.subject == "asm, asm-tree 9.11, parts of pit" and item.parts == ("asm", "asm-tree")
    assert item.fixed_commit and not item.fixed
    assert "Severity medium." in item.detail
    assert "A commit after the pinned one fixes it, and no source names a release with the fix." in item.detail


def test_an_ubuntu_record_gives_its_cve_and_ubuntu_s_priority() -> None:
    git = tool_parts.Part(name="git", used_by=("java-build",), named_in=("x",),
                          package="pkg:deb/ubuntu/git@1:2.43.0-1ubuntu7.5?distro=noble")
    record = {"id": "UBUNTU-CVE-2026-113408", "upstream": ["CVE-2026-113408"], "summary": "Path traversal in Git",
              "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L"}, {"type": "Ubuntu", "score": "medium"}],
              "affected": [{"package": {"name": "git", "ecosystem": "Ubuntu:Pro:16.04:LTS"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [
                                {"introduced": "0"}, {"fixed": "1:2.7.4-0ubuntu1.10+esm13"}]}]},
                           {"package": {"name": "git", "ecosystem": "Ubuntu:24.04:LTS"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
    answers = {f"{advisories.OSV}/querybatch": {"results": [{"vulns": [{"id": "UBUNTU-CVE-2026-113408"}]}]},
               f"{advisories.OSV}/vulns/UBUNTU-CVE-2026-113408": record}
    outcome = tools_check.Outcome()
    checker = advisories.Advisories(client=_Services(answers), github=_Services({}), outcome=outcome, today=_TODAY)
    found = checker.osv([git])
    assert found[0].ids == {"UBUNTU-CVE-2026-113408", "CVE-2026-113408"} and found[0].severity == "medium"
    # The fix of 16.04's ESM is not a fix for noble.
    assert found[0].fixed == ()
    checker.items(found, {}, {"CVE-2026-113408": "2026-12-20"})
    assert "CISA's catalog lists CVE-2026-113408 as exploited" in outcome.items[0].detail


def _criterion(version: str, **bounds: str) -> dict[str, object]:
    return {"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": f"cpe:2.3:a:qos:slf4j:{version}:*:*:*:*:*:*", **bounds}]}]}


@pytest.mark.parametrize(("configuration", "expected"), [
    # The forms of NVD's configurations of CVE-2018-8088, CVE-2020-1416, CVE-2022-37609, and CVE-2022-42889.
    (_criterion("*:*", versionEndExcluding="1.7.26"), False),
    (_criterion("1.8.0:beta1"), False),
    (_criterion("-:*"), False),
    (_criterion("2.0.20:*"), True),
    (_criterion("*:*", versionStartIncluding="2.0.0", versionEndExcluding="2.0.21"), True),
    (_criterion("*:*", versionStartExcluding="2.0.20"), False),
    (_criterion("*:*", versionEndIncluding="2.0.20"), True),
    (_criterion("*:*"), True),
    ({"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": False,
                                                 "criteria": "cpe:2.3:a:qos:slf4j:*:*:*:*:*:*:*:*"}]}]}, False),
    ({"nodes": [{"operator": "OR", "negate": True, "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:qos:slf4j:*:*:*:*:*:*:*:*"}]}]}, None),
])
def test_a_cve_applies_only_when_its_own_configuration_names_the_version(configuration: dict[str, object],
                                                                          expected: bool | None) -> None:
    hit, _ = advisories._nvd_applies([configuration], "cpe:2.3:a:qos:slf4j", "2.0.20")
    assert hit is expected


def test_the_fix_is_the_least_version_past_the_pin() -> None:
    # Log4Shell's advisory fixes three lines of log4j: 2.3.1, 2.12.2, and 2.15.0. For 2.14.1, only 2.15.0 counts.
    log4j = tool_parts.Part(name="log4j-core", used_by=("demo",), named_in=("x",),
                            package="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
    found = advisories.Found(part=log4j, ids=frozenset({"CVE-2021-44228"}), source="osv", summary="Log4Shell",
                             severity="critical", fixed=("2.12.2", "2.15.0", "2.3.1"))
    outcome = tools_check.Outcome()
    services = _Services({"https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/":
                          '<a href="2.15.0/">2.15.0/</a>                                      2021-12-10 02:35      -'})
    checker = advisories.Advisories(client=services, github=services, outcome=outcome, today=_TODAY)
    checker.items([found], {}, {})
    assert "2.15.0 fixes it. It was released on 2021-12-10" in outcome.items[0].detail


def test_the_search_by_cpe_reads_each_page_once_for_each_product() -> None:
    def page(start: int) -> str:
        return f"{advisories.NVD}?" + urllib.parse.urlencode({"virtualMatchString": _JINJA,
                                                              "resultsPerPage": advisories.NVD_PAGE,
                                                              "startIndex": start})
    every = {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": _JINJA + ":*:*:*:*:*:*:*:*"}]}]}
    services = _Services({page(0): {"totalResults": 2, "vulnerabilities": [{"cve": {"id": "CVE-2020-0001",
                                                                                   "configurations": [every]}}]},
                          page(1): {"totalResults": 2, "vulnerabilities": [{"cve": {"id": "CVE-2020-0002",
                                                                                   "configurations": [every]}}]}})
    parts = [tool_parts.Part(name=f"jinja2 {n}", used_by=("jinja",), named_in=("x",), package="pkg:pypi/jinja2@3.1.6",
                             cpe=(_JINJA,)) for n in (1, 2)]
    checker = advisories.Advisories(client=services, github=services, outcome=tools_check.Outcome(),
                                    sleep=lambda seconds: None, today=_TODAY)
    found = checker.nvd_cpe(parts)
    assert sorted((one.part.name, *one.ids) for one in found) == [
        ("jinja2 1", "CVE-2020-0001"), ("jinja2 1", "CVE-2020-0002"),
        ("jinja2 2", "CVE-2020-0001"), ("jinja2 2", "CVE-2020-0002")]
    assert services.calls == [page(0), page(1)]


def test_a_service_s_text_keeps_its_quotes_and_loses_its_markup() -> None:
    text = " A `:include` line in a\n  \u201cscanned\u201d repository's <b>.semgrepignore</b> **reads** [x](y)"
    expected = "A ':include' line in a 'scanned' repository's ?b?.semgrepignore?/b? ??reads?? ?x?(y)"
    assert tools_check.plain(text) == expected


def _no_fix(part: tool_parts.Part, answers: dict[str, object]) -> str:
    outcome = tools_check.Outcome()
    services = _Services(answers)
    checker = advisories.Advisories(client=services, github=services, outcome=outcome, today=_TODAY)
    checker.items([advisories.Found(part=part, ids=frozenset({"CVE-2026-142207"}), source="osv", summary="A stall.")],
                  {}, {})
    return outcome.items[0].detail


def test_with_no_fix_named_the_report_names_the_newest_release_past_the_pin() -> None:
    # On 28 December 2026, OSV named no fix for CVE-2026-142207, though PyYAML 6.0.5 fixed it.
    pyyaml = tool_parts.Part(name="pyyaml", used_by=("djlint",), named_in=("x",), package="pkg:pypi/pyyaml@6.0.4")
    detail = _no_fix(pyyaml, {
        "https://pypi.org/pypi/pyyaml/json": {"info": {"version": "6.0.5"}},
        "https://pypi.org/pypi/pyyaml/6.0.5/json": {"urls": [{"upload_time_iso_8601": "2026-12-15T00:31:17Z"}]}})
    assert detail.endswith("No source names a fixed version. The newest release is 6.0.5, released on 2026-12-15,"
                           " so check its notes for a fix.")
    outcome = tools_check.Outcome()
    services = _Services({"https://pypi.org/pypi/pyyaml/json": {"info": {"version": "6.0.5"}}})
    advisories.Advisories(client=services, github=services, outcome=outcome, today=_TODAY).items(
        [advisories.Found(part=pyyaml, ids=frozenset({"CVE-2026-142207"}), source="osv", summary="A stall.")], {}, {})
    assert outcome.items[0].newest == "6.0.5"
    newest = _no_fix(replace(pyyaml, package="pkg:pypi/pyyaml@6.0.5"),
                     {"https://pypi.org/pypi/pyyaml/json": {"info": {"version": "6.0.5"}}})
    assert newest.endswith("No source names a fixed version.")
    unread = _no_fix(pyyaml, {})
    assert unread.endswith("No source names a fixed version.")


def test_the_newest_release_of_a_repository_keeps_the_form_of_its_tag() -> None:
    detail = _no_fix(_PMD, {f"{advisories.GITHUB}/repos/pmd/pmd/releases/latest": {"tag_name": "pmd_releases/7.31.0"},
                            f"{advisories.GITHUB}/repos/pmd/pmd/releases/tags/pmd_releases%2F7.31.0":
                                {"published_at": "2026-12-28T09:51:12Z"}})
    assert "The newest release is 7.31.0, released on 2026-12-28" in detail
    other = _no_fix(_PMD, {f"{advisories.GITHUB}/repos/pmd/pmd/releases/latest": {"tag_name": "designer/7.31.0"}})
    assert other.endswith("No source names a fixed version.")


@pytest.mark.parametrize(("fix", "named"), [
    # Debian's order: a "+" build follows the pin, and a "~" build comes before it.
    ("1:2.43.0-1ubuntu7.5+esm1", True), ("1:2.43.0-1ubuntu7.10", True), ("1:2.43.0-1ubuntu7.5~24.04", False),
])
def test_an_ubuntu_fix_counts_only_when_it_follows_the_pin_in_debian_s_order(fix: str, named: bool) -> None:
    git = tool_parts.Part(name="git", used_by=("java-build",), named_in=("x",),
                          package="pkg:deb/ubuntu/git@1:2.43.0-1ubuntu7.5?distro=noble")
    outcome = tools_check.Outcome()
    services = _Services({})
    checker = advisories.Advisories(client=services, github=services, outcome=outcome, today=_TODAY)
    checker.items([advisories.Found(part=git, ids=frozenset({"CVE-2026-113408"}), source="osv", summary="X.",
                                    fixed=(fix,))], {}, {})
    assert outcome.items[0].fixed == (fix if named else "")


@pytest.mark.skipif(os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
                    reason="Set FOREPASS_NETWORK_TESTS=1 to read the real registries.")
def test_each_registry_of_the_record_gives_a_newest_release_at_or_past_the_pin() -> None:
    # One part of each type in the record, read from its real registry. An Ubuntu package has no newest release here,
    # since the ubuntu source reads Launchpad for newer builds.
    parts = tool_parts.load(Path(__file__).resolve().parents[3] / tool_parts.FILE_NAME)
    chosen = {}
    for part in parts:
        if part.package and part.purl_type != "deb" and part.purl_type not in chosen:
            chosen[part.purl_type] = part
    assert set(chosen) == {"maven", "pypi", "npm", "nuget", "golang", "hackage", "github"}, sorted(chosen)
    token = os.environ.get("FOREPASS_GITHUB_TOKEN", "")
    hosts = frozenset(advisories.DATE_HOSTS)
    checker = advisories.Advisories(client=http_fetch.Fetcher(hosts=hosts), outcome=tools_check.Outcome(),
                                    github=http_fetch.Fetcher(hosts=hosts, tokens={"api.github.com": token}
                                                              if token else {}), token=bool(token))
    for kind, part in chosen.items():
        newest = checker.newest(part)
        assert newest, (kind, part.name)
        pinned = advisories._bare(part.version).removeprefix("v")
        assert advisories._order_of(part)(newest.removeprefix("v"), pinned) >= 0, (kind, part.name, newest)
