# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 091e8f1a-783d-4eb4-a366-415295d322f2
# Created: 2026

# COMPONENT: ForePassToolsAdvisories
# PURPOSE: The advisory sources of `forepass tools check` (#491): OSV.dev, the GitHub Advisory Database, the
#   advisories of each part's own repository, NVD, and CISA's catalog of known exploited vulnerabilities.
# RELATES: [[ForePassToolsCheck]] [[ForePassToolParts]] [[ForePassHttpFetch]]
# FLOW: tools check -> Advisories.run(parts) -> each source -> merge by alias -> NVD, KEV, release dates -> items
# SECURITY: Sends only the names, versions, and commits of ForePass's own parts. Each value from a response passes
#   plain() or a strict form before it reaches the report.

"""The advisory sources of `forepass tools check`.

Each source shows the advisories that affect a pinned part, as decision D40
asks: tools of different origin, with each finding counted once. The sources
are OSV.dev, the GitHub Advisory Database, and the advisories that a part's
own repository publishes on GitHub. The last one matters: some advisories are
only there. NVD gives each CVE's severity, and CISA's catalog marks each CVE
that is known to be exploited.

A part that no source covers, such as a base image, is listed as such. A part
that a source failed to check is listed apart, and it never counts as clean.
"""

from __future__ import annotations

import fnmatch
import json
import re
import time
import urllib.parse
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from functools import cmp_to_key

from forepass.core import debian_version, http_fetch, tool_parts
from forepass.tracks.tools_check import REGISTRY_HOSTS, Item, Outcome, Unchecked, plain

OSV = "https://api.osv.dev/v1"
GITHUB = "https://api.github.com"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# The hosts that give a release's date and the newest release. tools_check names them in each report.
DATE_HOSTS = REGISTRY_HOSTS
# NVD allows 5 requests in 30 seconds with no key.
NVD_PAUSE = 6.5
# The most CVEs that NVD gives in one page.
NVD_PAGE = 2000
# A fixed version must be this old before ForePass pins it.
MIN_AGE = timedelta(days=7)

# OSV's ecosystem and the GitHub Advisory Database's, by purl type.
_OSV_ECOSYSTEM = {"maven": "Maven", "pypi": "PyPI", "npm": "npm", "nuget": "NuGet", "golang": "Go",
                  "hackage": "Hackage"}
_GHSA_ECOSYSTEM = {"maven": "maven", "pypi": "pip", "npm": "npm", "nuget": "nuget", "golang": "go"}
# OSV's name for the Ubuntu releases that ForePass pins.
_UBUNTU = {"noble": "Ubuntu:24.04:LTS"}
_SEVERITY = {"critical": 4, "high": 3, "moderate": 2, "medium": 2, "low": 1}
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_VERSION = re.compile(r"^v?[0-9][A-Za-z0-9.+~:_-]{0,63}$")
_PRERELEASE = {"alpha", "a", "beta", "b", "rc", "cr", "pre", "preview", "snapshot", "m", "dev", "ea"}
# The purl types whose versions sort as semver does.
_SEMVER = ("npm", "golang", "nuget", "github")


@dataclass(frozen=True)
class Found:
    """One advisory that one source showed for one part.

    Attributes:
        part: The part.
        ids: The advisory's IDs: its own and each alias, such as a GHSA ID and a CVE ID.
        source: The source, such as "osv".
        summary: The advisory's summary, as plain text.
        severity: The severity, such as "low", or empty.
        fixed: Each version that fixes it.
        unread: A version range that names the part, which ForePass could not read.
        fixed_commit: Whether a commit after the pinned one fixes it, in the part's repository.
    """

    part: tool_parts.Part
    ids: frozenset[str]
    source: str
    summary: str = ""
    severity: str = ""
    fixed: tuple[str, ...] = ()
    unread: str = ""
    fixed_commit: bool = False


def _key(version: str) -> list[tuple[int, int | str]]:
    """Returns a sort key for a version of any scheme: numbers as numbers, a pre-release word before the release."""
    tokens = re.findall(r"\d+|[A-Za-z]+", version.strip().removeprefix("v"))
    key: list[tuple[int, int | str]] = []
    for token in tokens:
        if token.isdigit():
            key.append((2, int(token)))
        elif token.lower() in _PRERELEASE:
            key.append((0, token.lower()))
        else:
            key.append((3, token.lower()))
    return key


def compare(left: str, right: str, semver: bool = False) -> int:
    """Returns -1, 0, or 1 as the left version sorts before, equal to, or after the right one.

    A missing token sorts after a pre-release word and before a number or another word. So 1.0.0-rc1 comes before
    1.0.0, which comes before 1.0.0.1 and 1.0.0-eisop1, as Maven sorts them. With semver, as npm, Go, and NuGet
    sort them, the text after the first "-" marks a pre-release, so 2.0.0-nopython.1 comes before 2.0.0.
    """
    if semver:
        left_core, _, left_pre = left.split("+", 1)[0].partition("-")
        right_core, _, right_pre = right.split("+", 1)[0].partition("-")
        core = compare(left_core, right_core)
        if core or left_pre == right_pre:
            return core
        if not left_pre or not right_pre:
            return 1 if not left_pre else -1
        return compare(left_pre, right_pre)
    a, b = _key(left), _key(right)
    for index in range(max(len(a), len(b))):
        # Two tokens of one rank are of one type, so they compare directly.
        x = a[index] if index < len(a) else (1, "")
        y = b[index] if index < len(b) else (1, "")
        if x != y:
            return -1 if x < y else 1
    return 0


def in_range(version: str, text: str, order: Callable[[str, str], int] = compare) -> bool | None:
    """Returns whether a version is in a range, such as ">= 6.48.0, <= 7.28.0", or None when the text is not one.

    The range takes the forms of the GitHub Advisory Database, and the form "7.0.0-7.9.0" of numbers alone.
    """
    text = text.strip()
    span = re.fullmatch(r"(\d+(?:\.\d+)*)\s*-\s*(\d+(?:\.\d+)*)", text)
    if span:
        return order(span.group(1), version) <= 0 <= order(span.group(2), version)
    if not text:
        return None
    for item in text.split(","):
        match = re.fullmatch(r"(>=|<=|>|<|==|=)?\s*v?([0-9][A-Za-z0-9.+~:_-]*)", item.strip())
        if match is None:
            return None
        result = order(version, match.group(2))
        if not {">=": result >= 0, "<=": result <= 0, ">": result > 0, "<": result < 0, "==": result == 0,
                "=": result == 0, None: result == 0}[match.group(1)]:
            return False
    return True


def _order_of(part: tool_parts.Part) -> Callable[[str, str], int]:
    """Returns how the part's ecosystem orders versions: Debian's order for an Ubuntu package, else compare()."""
    if part.purl_type == "deb":
        return debian_version.compare
    semver = part.purl_type in _SEMVER
    return lambda left, right: compare(left, right, semver)


def _bare(version: str) -> str:
    return version.rsplit("/", 1)[-1]


def _names(part: tool_parts.Part) -> tuple[str, str]:
    """Returns the part's ecosystem and name in the GitHub Advisory Database, such as ("maven", "g:a")."""
    kind, path, _, _ = tool_parts.purl(part.package)
    path = urllib.parse.unquote(path)
    if kind == "maven":
        group, artifact = path.split("/", 1)
        return "maven", f"{group}:{artifact}"
    return _GHSA_ECOSYSTEM.get(kind, kind), path


def _same(left: str, right: str) -> bool:
    """Returns whether two package names are the same, whatever their case, and with "/" for ":" in Maven's."""
    return left.replace("/", ":").lower() == right.replace("/", ":").lower()


def _fixed_text(text: str) -> str:
    """Returns the version in a fixed version's text, such as "7.31.0" in ">= 7.31.0", or empty."""
    match = re.search(r"v?[0-9][A-Za-z0-9.+~:_-]*", text or "")
    return match.group(0) if match and _VERSION.fullmatch(match.group(0)) else ""


def _ids(*values: object) -> frozenset[str]:
    return frozenset(str(value) for value in values if isinstance(value, str) and _ID.fullmatch(value))


@dataclass
class Advisories:
    """Runs the advisory sources for a set of parts.

    Attributes:
        client: Reads the hosts of OSV, NVD, KEV, and the registries.
        github: Reads GitHub's API, with the token that github_login chooses.
        outcome: Where the items and the parts that were not checked go.
        token: Whether GitHub's API calls carry a token.
        sleep: Pauses between NVD's requests.
        today: The day of the run, for the seven-day rule.
    """

    client: http_fetch.Fetch
    github: http_fetch.Fetch
    outcome: Outcome
    token: bool = False
    sleep: Callable[[float], None] = time.sleep
    today: date = field(default_factory=date.today)
    _github_stop: str = ""
    _nvd_calls: int = 0
    _nvd_products: dict[str, list[dict[str, object]]] = field(default_factory=dict)
    _newest_releases: dict[str, str | None] = field(default_factory=dict)

    # GitHub's API -----------------------------------------------------------------------------------------------

    def _github_get(self, url: str) -> object:
        """Returns a JSON answer of GitHub's API. After a refusal for its limit, each later call is skipped.

        Raises:
            http_fetch.FetchError: If the call fails, or an earlier one was refused.
        """
        if self._github_stop:
            raise http_fetch.FetchError(self._github_stop)
        try:
            return json.loads(self.github.get(url))
        except http_fetch.FetchError as error:
            if "HTTP 403" in str(error) or "HTTP 429" in str(error):
                hint = ("" if self.token else " GitHub's API allows about 60 calls an hour with no token, and the"
                        " global setting github_login chooses one.")
                self._github_stop = f"GitHub's API refused a call for its rate limit.{hint}"
                raise http_fetch.FetchError(self._github_stop) from error
            raise

    # OSV.dev ----------------------------------------------------------------------------------------------------

    def osv(self, parts: Sequence[tool_parts.Part]) -> list[Found]:
        """Returns each advisory that OSV.dev shows for a part's package or for its recorded commit."""
        queries: list[tuple[tool_parts.Part, dict[str, object], str]] = []
        for part in parts:
            if part.image:
                self._uncovered(part, "osv", "OSV has no advisories for an image")
                continue
            kind, path, version, qualifiers = tool_parts.purl(part.package)
            if kind in _OSV_ECOSYSTEM:
                queries.append((part, {"package": {"purl": part.package.split("?", 1)[0]}}, "package"))
            elif kind == "deb" and qualifiers.get("distro") in _UBUNTU:
                queries.append((part, {"package": {"name": path.split("/", 1)[1],
                                                   "ecosystem": _UBUNTU[qualifiers["distro"]]}, "version": version},
                                "package"))
            elif not part.commit:
                self._uncovered(part, "osv", "OSV has no ecosystem for it, and the record has no commit")
            if part.commit:
                queries.append((part, {"commit": part.commit}, "commit"))
        if not queries:
            return []
        try:
            ids_by_query = self._osv_batch([query for _, query, _ in queries])
        except http_fetch.FetchError as error:
            for part in {part for part, _, _ in queries}:
                self.outcome.unchecked.append(Unchecked(subject=_subject(part), source="osv",
                                                        reason=plain(str(error)).rstrip(".")))
            return []
        found: list[Found] = []
        records: dict[str, dict[str, object] | None] = {}
        for (part, _, kind), ids in zip(queries, ids_by_query, strict=True):
            for vuln_id in ids:
                if vuln_id not in records:
                    records[vuln_id] = self._osv_record(vuln_id)
                record = records[vuln_id]
                if record is None:
                    self.outcome.unchecked.append(Unchecked(subject=_subject(part), source="osv",
                                                            reason=f"OSV did not send the record {vuln_id}"))
                    continue
                if record.get("withdrawn"):
                    continue
                found.append(self._osv_found(part, record, kind))
        self.outcome.checked["osv"] = len({part.name for part, _, _ in queries})
        return found

    def _osv_batch(self, queries: list[dict[str, object]]) -> list[list[str]]:
        """Returns the IDs of the advisories for each query, following each page."""
        answer = json.loads(self.client.post(f"{OSV}/querybatch", json.dumps({"queries": queries}).encode()))
        results = answer.get("results") if isinstance(answer, dict) else None
        if not isinstance(results, list) or len(results) != len(queries):
            raise http_fetch.FetchError("OSV sent an answer with no result for each query.")
        found: list[list[str]] = []
        for query, result in zip(queries, results, strict=True):
            ids = [vuln.get("id") for vuln in (result or {}).get("vulns", []) if isinstance(vuln, dict)]
            token = (result or {}).get("next_page_token")
            for _ in range(10):
                if not token:
                    break
                page = json.loads(self.client.post(f"{OSV}/query", json.dumps({**query, "page_token": token})
                                                   .encode()))
                ids += [vuln.get("id") for vuln in page.get("vulns", []) if isinstance(vuln, dict)]
                token = page.get("next_page_token")
            found.append([vuln_id for vuln_id in ids if isinstance(vuln_id, str) and _ID.fullmatch(vuln_id)])
        return found

    def _osv_record(self, vuln_id: str) -> dict[str, object] | None:
        try:
            record = json.loads(self.client.get(f"{OSV}/vulns/{urllib.parse.quote(vuln_id, safe='')}"))
        except (http_fetch.FetchError, json.JSONDecodeError):
            return None
        return record if isinstance(record, dict) else None

    def _osv_found(self, part: tool_parts.Part, record: dict[str, object], kind: str) -> Found:
        fixed: list[str] = []
        if kind == "package":
            _, name = _names(part)
            # An Ubuntu record names each release of Ubuntu, such as 16.04 with its ESM fix, so only the pinned
            # release's entry counts.
            release = _UBUNTU.get(tool_parts.purl(part.package)[3].get("distro", ""), "")
            for affected in record.get("affected", []) or []:
                package = (affected or {}).get("package", {}) or {}
                same = _same(str(package.get("name", "")), name.split("/")[-1] if release else name)
                if same and (not release or package.get("ecosystem") == release):
                    for span in affected.get("ranges", []) or []:
                        if span.get("type") in ("ECOSYSTEM", "SEMVER"):
                            fixed += [_fixed_text(event.get("fixed", "")) for event in span.get("events", [])
                                      if event.get("fixed")]
        fixed_commit = kind == "commit" and any(
            event.get("fixed") for affected in record.get("affected", []) or []
            for span in (affected or {}).get("ranges", []) or []
            if span.get("type") == "GIT" and _same(str(span.get("repo", "")).removesuffix(".git"), part.repository)
            for event in span.get("events", []) or [])
        severity = str((record.get("database_specific") or {}).get("severity") or "").lower()
        # Ubuntu's records give Ubuntu's own priority, such as "medium".
        ubuntu = next((str(item.get("score", "")).lower() for item in record.get("severity", []) or []
                       if item.get("type") == "Ubuntu"), "")
        severity = severity if severity in _SEVERITY else ubuntu if ubuntu in _SEVERITY else ""
        return Found(
            part=part, ids=_ids(record.get("id"), *(record.get("aliases") or []), *(record.get("upstream") or [])),
            source="osv", summary=plain(str(record.get("summary") or record.get("details") or ""), 300),
            severity=severity, fixed=tuple(sorted({f for f in fixed if f})), fixed_commit=fixed_commit,
        )

    # The GitHub Advisory Database -------------------------------------------------------------------------------

    def ghsa(self, parts: Sequence[tool_parts.Part]) -> list[Found]:
        """Returns each advisory of the GitHub Advisory Database that affects a part's package and version."""
        found: list[Found] = []
        checked = 0
        for part in parts:
            if part.image or part.purl_type not in _GHSA_ECOSYSTEM:
                self._uncovered(part, "ghsa", "the GitHub Advisory Database has no ecosystem for it")
                continue
            ecosystem, name = _names(part)
            query = urllib.parse.urlencode({"ecosystem": ecosystem, "affects": f"{name}@{part.version}",
                                            "per_page": 100})
            try:
                answer = self._github_get(f"{GITHUB}/advisories?{query}")
            except (http_fetch.FetchError, json.JSONDecodeError) as error:
                self.outcome.unchecked.append(Unchecked(subject=_subject(part), source="ghsa",
                                                        reason=plain(str(error)).rstrip(".")))
                continue
            checked += 1
            for advisory in answer if isinstance(answer, list) else []:
                if not isinstance(advisory, dict) or advisory.get("withdrawn_at"):
                    continue
                fixed = [_fixed_text(item.get("first_patched_version") or "")
                         for item in advisory.get("vulnerabilities", []) or []
                         if _same(str((item.get("package") or {}).get("name", "")), name)]
                found.append(Found(
                    part=part, source="ghsa",
                    ids=_ids(advisory.get("ghsa_id"), advisory.get("cve_id"),
                             *[item.get("value") for item in advisory.get("identifiers", []) or []]),
                    summary=plain(str(advisory.get("summary") or ""), 300),
                    severity=str(advisory.get("severity") or "").lower(), fixed=tuple(sorted({f for f in fixed if f})),
                ))
        self.outcome.checked["ghsa"] = checked
        return found

    # The advisories of each part's repository -------------------------------------------------------------------

    def repository(self, parts: Sequence[tool_parts.Part]) -> list[Found]:
        """Returns each advisory that a part's own repository publishes on GitHub, and that names the part."""
        by_repository: dict[str, list[tool_parts.Part]] = {}
        for part in parts:
            if part.repository.startswith("https://github.com/"):
                by_repository.setdefault(part.repository, []).append(part)
            else:
                self._uncovered(part, "repository", "the record names no repository of it on GitHub")
        found: list[Found] = []
        checked = 0
        for repository, members in by_repository.items():
            owner_name = repository.removeprefix("https://github.com/")
            advisories: list[object] = []
            try:
                for page in range(1, 11):
                    answer = self._github_get(f"{GITHUB}/repos/{owner_name}/security-advisories?state=published"
                                              f"&per_page=100&page={page}")
                    batch = answer if isinstance(answer, list) else []
                    advisories += batch
                    if len(batch) < 100:
                        break
            except (http_fetch.FetchError, json.JSONDecodeError) as error:
                for part in members:
                    self.outcome.unchecked.append(Unchecked(subject=_subject(part), source="repository",
                                                            reason=plain(str(error)).rstrip(".")))
                continue
            checked += len(members)
            for part in members:
                found += self._repository_found(part, owner_name.rsplit("/", 1)[-1], advisories)
        self.outcome.checked["repository"] = checked
        return found

    def _repository_found(self, part: tool_parts.Part, project: str, advisories: Iterable[object]) -> list[Found]:
        found: list[Found] = []
        version = _bare(part.version)
        for advisory in advisories:
            if not isinstance(advisory, dict) or advisory.get("withdrawn_at"):
                continue
            hits: list[str] = []
            unread: list[str] = []
            for item in advisory.get("vulnerabilities", []) or []:
                package = (item or {}).get("package") or {}
                if not self._names_part(part, project, str(package.get("ecosystem") or ""),
                                        str(package.get("name") or "")):
                    continue
                span = str(item.get("vulnerable_version_range") or "")
                semver = part.purl_type in _SEMVER
                inside = in_range(version, span, lambda a, b, semver=semver: compare(a, b, semver))
                patched_text = str(item.get("patched_versions") or "")
                patched = _fixed_text(patched_text)
                # A repository's advisory often gives an open range, such as ">= 7.0.0", and the fix apart, such as
                # ">= 7.30.0". When the fix names one version, a version at or past it is not affected.
                single = len(re.findall(r"[0-9][A-Za-z0-9.+~:_-]*", patched_text)) == 1
                if inside is not False and single and compare(version, patched, semver) >= 0:
                    inside = False
                if inside is None:
                    unread.append(plain(span or "no range", 80))
                elif inside:
                    hits.append(patched)
            if not hits and not unread:
                continue
            found.append(Found(
                part=part, source="repository",
                ids=_ids(advisory.get("ghsa_id"), advisory.get("cve_id"),
                         *[item.get("value") for item in advisory.get("identifiers", []) or []]),
                summary=plain(str(advisory.get("summary") or ""), 300),
                severity=str(advisory.get("severity") or "").lower(), fixed=tuple(sorted({f for f in hits if f})),
                unread="; ".join(unread) if not hits else "",
            ))
        return found

    @staticmethod
    def _names_part(part: tool_parts.Part, project: str, ecosystem: str, name: str) -> bool:
        """Returns whether an advisory's package names the part."""
        if part.purl_type == "github":
            # A release holds its project, and each package that its record names in bundles.
            return (not name or _same(name, project) or _same(name, part.name)
                    or any(fnmatch.fnmatch(name.replace("/", ":").lower(), glob.lower()) for glob in part.bundles))
        own_ecosystem, own_name = _names(part)
        return (not ecosystem or ecosystem == own_ecosystem) and _same(name, own_name)

    # NVD --------------------------------------------------------------------------------------------------------

    def _nvd(self, query: str) -> dict[str, object]:
        if self._nvd_calls:
            self.sleep(NVD_PAUSE)
        self._nvd_calls += 1
        answer = json.loads(self.client.get(f"{NVD}?{query}"))
        return answer if isinstance(answer, dict) else {}

    def nvd_severity(self, cves: Iterable[str]) -> dict[str, str]:
        """Returns NVD's severity of each CVE, such as "HIGH"."""
        severities: dict[str, str] = {}
        for cve in sorted(set(cves)):
            try:
                answer = self._nvd(urllib.parse.urlencode({"cveId": cve}))
            except (http_fetch.FetchError, json.JSONDecodeError) as error:
                self.outcome.unchecked.append(Unchecked(subject=f"the severity of {cve}", source="nvd",
                                                        reason=plain(str(error)).rstrip(".")))
                continue
            for entry in answer.get("vulnerabilities", []) or []:
                severity = _nvd_severity((entry.get("cve") or {}).get("metrics") or {})
                if severity:
                    severities[cve] = severity
        self.outcome.checked["nvd"] = self.outcome.checked.get("nvd", 0) + len(set(cves))
        return severities

    def _nvd_product(self, cpe: str) -> list[dict[str, object]]:
        """Returns each CVE that NVD's search names for a product, over each page of the answer, once per product.

        The search asks for the product with no version. With a version, NVD's search missed commons-text 1.9 in
        the range from 1.5 to 1.10.0 on 28 December 2026, so ForePass applies each CVE's version range itself.
        """
        if cpe in self._nvd_products:
            return self._nvd_products[cpe]
        entries: list[dict[str, object]] = []
        start = 0
        while True:
            answer = self._nvd(urllib.parse.urlencode({"virtualMatchString": cpe, "resultsPerPage": NVD_PAGE,
                                                       "startIndex": start}))
            page = [entry for entry in answer.get("vulnerabilities", []) or [] if isinstance(entry, dict)]
            entries += page
            start += len(page)
            total = answer.get("totalResults", 0)
            if not page or not isinstance(total, int) or start >= total:
                break
        self._nvd_products[cpe] = entries
        return entries

    def nvd_cpe(self, parts: Sequence[tool_parts.Part]) -> list[Found]:
        """Returns each CVE that NVD's search by CPE shows for a part, for the setting tools_check_nvd_cpe."""
        found: list[Found] = []
        checked = 0
        for part in parts:
            if part.cpe in ((), ("none",)):
                self._uncovered(part, "nvd", "the record names no CPE of it" if not part.cpe
                                else "the record gives none as its CPE")
                continue
            try:
                entries = [(name, entry) for name in part.cpe for entry in self._nvd_product(name)]
            except (http_fetch.FetchError, json.JSONDecodeError) as error:
                self.outcome.unchecked.append(Unchecked(subject=_subject(part), source="nvd",
                                                        reason=plain(str(error)).rstrip(".")))
                continue
            checked += 1
            for name, entry in entries:
                cve = entry.get("cve") or {}
                # NVD's search also returns CVEs whose criteria name only another version, so ForePass reads each
                # CVE's own configurations, as the CPE matching rules of NIST IR 7696 do.
                hit, fixed = _nvd_applies(cve.get("configurations") or [], name, _bare(part.version))
                if hit is False:
                    continue
                text = next((item.get("value", "") for item in cve.get("descriptions", []) or []
                             if item.get("lang") == "en"), "")
                found.append(Found(part=part, source="nvd", ids=_ids(cve.get("id")), summary=plain(text, 300),
                                   severity=_nvd_severity(cve.get("metrics") or {}).lower(), fixed=fixed,
                                   unread="NVD's configuration of it" if hit is None else ""))
        self.outcome.checked["nvd_cpe"] = checked
        return found

    # CISA's catalog of known exploited vulnerabilities ----------------------------------------------------------

    def kev(self) -> dict[str, str] | None:
        """Returns the day that CISA added each CVE to its catalog, or None when the catalog did not come."""
        try:
            answer = json.loads(self.client.get(KEV))
        except (http_fetch.FetchError, json.JSONDecodeError) as error:
            self.outcome.unchecked.append(Unchecked(subject="the catalog of known exploited vulnerabilities",
                                                    source="kev", reason=plain(str(error)).rstrip(".")))
            return None
        entries = answer.get("vulnerabilities", []) if isinstance(answer, dict) else []
        catalog = {str(item.get("cveID")): str(item.get("dateAdded", ""))[:10] for item in entries
                   if isinstance(item, dict) and _ID.fullmatch(str(item.get("cveID", "")))}
        self.outcome.checked["kev"] = len(catalog)
        return catalog

    # Release dates ----------------------------------------------------------------------------------------------

    def released(self, part: tool_parts.Part, version: str) -> date | None:
        """Returns the day that a version of the part was released, or None when no source names it."""
        try:
            return self._released(part, version)
        except (http_fetch.FetchError, json.JSONDecodeError, KeyError, ValueError, IndexError, TypeError):
            return None

    def _released(self, part: tool_parts.Part, version: str) -> date | None:
        kind, path, _, qualifiers = tool_parts.purl(part.package)
        path = urllib.parse.unquote(path)
        if kind == "maven":
            group, artifact = path.split("/", 1)
            listing = self.client.get(f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/",
                                      accept="text/html").decode("utf-8", "replace")
            match = re.search(rf">{re.escape(version)}/</a>\s+(\d{{4}}-\d{{2}}-\d{{2}})", listing)
            return date.fromisoformat(match.group(1)) if match else None
        if kind == "pypi":
            data = json.loads(self.client.get(f"https://pypi.org/pypi/{path}/{version}/json"))
            return _day(min(item["upload_time_iso_8601"] for item in data["urls"]))
        if kind == "npm":
            data = json.loads(self.client.get(f"https://registry.npmjs.org/{path.replace('/', '%2F')}",
                                              max_bytes=64 * 1024 * 1024))
            return _day(data["time"][version])
        if kind == "nuget":
            data = json.loads(self.client.get(f"https://api.nuget.org/v3/registration5-semver1/{path.lower()}/"
                                              f"{version.lower()}.json"))
            return _day(data["published"])
        if kind == "golang":
            escaped = re.sub(r"[A-Z]", lambda match: "!" + match.group(0).lower(), path)
            tag = version if version.startswith("v") else f"v{version}"
            return _day(json.loads(self.client.get(f"https://proxy.golang.org/{escaped}/@v/{tag}.info"))["Time"])
        if kind == "hackage":
            text = self.client.get(f"https://hackage.haskell.org/package/{path}-{version}/upload-time",
                                   accept="text/plain").decode("utf-8", "replace")
            return _day(text.strip())
        if kind == "github" and part.tag:
            tag = part.tag.replace(_bare(part.version).removeprefix("v"), version.removeprefix("v"))
            data = self._github_get(f"{GITHUB}/repos/{path}/releases/tags/{urllib.parse.quote(tag, safe='')}")
            return _day(data["published_at"]) if isinstance(data, dict) else None
        # An Ubuntu package's date would come from Launchpad's history, which the record does not need yet.
        del qualifiers
        return None

    def newest(self, part: tool_parts.Part) -> str | None:
        """Returns the newest stable release of the part's package, or None when its registry does not say."""
        if part.package not in self._newest_releases:
            try:
                newest = self._newest(part)
            except (http_fetch.FetchError, json.JSONDecodeError, KeyError, ValueError, IndexError, TypeError):
                newest = None
            self._newest_releases[part.package] = newest if newest and _VERSION.fullmatch(newest) else None
        return self._newest_releases[part.package]

    def _newest(self, part: tool_parts.Part) -> str | None:
        kind, path, _, _ = tool_parts.purl(part.package)
        path = urllib.parse.unquote(path)
        if kind == "maven":
            group, artifact = path.split("/", 1)
            text = self.client.get(f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/"
                                   "maven-metadata.xml", accept="application/xml").decode("utf-8", "replace")
            match = re.search(r"<release>\s*([^<\s]+)\s*</release>", text)
            return match.group(1) if match else None
        if kind == "pypi":
            data = json.loads(self.client.get(f"https://pypi.org/pypi/{path}/json", max_bytes=64 * 1024 * 1024))
            return str(data["info"]["version"])
        if kind == "npm":
            return str(json.loads(self.client.get(f"https://registry.npmjs.org/{path.replace('/', '%2F')}/latest"))
                       ["version"])
        if kind == "nuget":
            data = json.loads(self.client.get(f"https://api.nuget.org/v3-flatcontainer/{path.lower()}/index.json"))
            stable = [str(version) for version in data["versions"] if "-" not in str(version)]
            return stable[-1] if stable else None
        if kind == "golang":
            escaped = re.sub(r"[A-Z]", lambda match: "!" + match.group(0).lower(), path)
            return str(json.loads(self.client.get(f"https://proxy.golang.org/{escaped}/@latest"))["Version"])
        if kind == "hackage":
            data = json.loads(self.client.get(f"https://hackage.haskell.org/package/{path}/preferred",
                                              accept="application/json"))
            return str(data["normal-version"][0])
        if kind == "github" and part.tag:
            data = self._github_get(f"{GITHUB}/repos/{path}/releases/latest")
            tag = str(data["tag_name"]) if isinstance(data, dict) else ""
            # The pinned tag, such as pmd_releases/7.30.0, shows where the version sits in a tag of the project.
            prefix = part.tag[: len(part.tag) - len(_bare(part.version))] if part.tag.endswith(
                _bare(part.version)) else ""
            return tag[len(prefix):] if tag.startswith(prefix) and tag != prefix else None
        return None

    def _newer(self, part: tool_parts.Part) -> tuple[str, str]:
        """Returns the newest release past the pin, which may hold a fix, and a sentence that names it, or empty."""
        pinned = _bare(part.version)
        newest = self.newest(part) if part.package else None
        if not newest or _order_of(part)(newest.removeprefix("v"), pinned.removeprefix("v")) <= 0:
            return "", ""
        released = self.released(part, newest)
        day = f", released on {released.isoformat()}" if released else ""
        return newest, f"The newest release is {newest}{day}, so check its notes for a fix."

    # Merging ----------------------------------------------------------------------------------------------------

    def _uncovered(self, part: tool_parts.Part, source: str, reason: str) -> None:
        self.outcome.uncovered.append(Unchecked(subject=part.name, source=source, reason=reason))

    def items(self, found: Sequence[Found], severities: dict[str, str], catalog: dict[str, str] | None) -> None:
        """Merges what the sources found, by part and by alias, and adds one item for each advisory."""
        groups: list[list[Found]] = []
        for one in found:
            match = [group for group in groups if group[0].part is one.part and any(
                one.ids & other.ids for other in group)]
            merged = [one]
            for group in match:
                merged += group
                groups.remove(group)
            groups.append(merged)
        # Parts of one release, such as the five jars of ASM 9.11, share each advisory, so they share one item.
        merged: dict[tuple[str, str], tuple[list[tool_parts.Part], Item]] = {}
        for group in groups:
            item = self._item(group, severities, catalog)
            key = (item.kind, item.detail)
            if key in merged:
                merged[key][0].append(group[0].part)
            else:
                merged[key] = ([group[0].part], item)
        for parts, item in merged.values():
            subject = item.subject if len(parts) == 1 else _subjects(parts)
            self.outcome.items.append(replace(item, subject=subject, parts=tuple(part.name for part in parts)))

    def _item(self, group: list[Found], severities: dict[str, str], catalog: dict[str, str] | None) -> Item:
        part = group[0].part
        ids = sorted(set().union(*(one.ids for one in group)), key=lambda text: (not text.startswith("GHSA"),
                                                                                  not text.startswith("CVE"), text))
        cves = [text for text in ids if text.startswith("CVE-")]
        levels = [one.severity for one in group if one.severity] + [severities[cve].lower() for cve in cves
                                                                     if cve in severities]
        severity = max(levels, key=lambda level: _SEVERITY.get(level, 0)) if levels else "not given"
        summary = next((one.summary for one in group if one.summary), "")
        sources = ", ".join(sorted({one.source for one in group}))
        order = _order_of(part)
        # An advisory can fix each line of releases, such as log4j's 2.3.1, 2.12.2, and 2.15.0, so the fix is the
        # least one past the pin.
        pinned = _bare(part.version).removeprefix("v")
        fixed = sorted({version for one in group for version in one.fixed
                        if order(version.removeprefix("v"), pinned) > 0}, key=cmp_to_key(order))
        unread = next((one.unread for one in group if one.unread), "")
        text = summary if summary.endswith(".") else f"{summary}."
        parts = [f"{', '.join(ids)}: {text}" if summary else f"{', '.join(ids)}."]
        parts.append(f"Severity {severity}. From {sources}.")
        fixed_commit = not fixed and any(one.fixed_commit for one in group)
        newer, newer_note = self._newer(part) if not fixed else ("", "")
        if fixed:
            parts.append(self._fix_note(part, fixed[0]))
        elif unread:
            parts.append(f"Its range, {unread}, is not one that ForePass reads, so check it by hand.")
        elif fixed_commit:
            parts.append("A commit after the pinned one fixes it, and no source names a release with the fix.")
        else:
            parts.append("No source names a fixed version.")
        if newer_note:
            parts.append(newer_note)
        known = [cve for cve in cves if catalog and cve in catalog]
        if known:
            parts.append(f"CISA's catalog lists {', '.join(known)} as exploited, since {catalog[known[0]]}.")
        elif catalog is None and cves:
            parts.append("ForePass could not read CISA's catalog of exploited vulnerabilities.")
        kind = "advisory-unread" if unread and not fixed else "advisory"
        return Item(kind=kind, subject=_subject(part), detail=" ".join(parts), parts=(part.name,), ids=tuple(ids),
                    fixed=fixed[0] if fixed else "", fixed_commit=fixed_commit, newest=newer)

    def _fix_note(self, part: tool_parts.Part, version: str) -> str:
        released = self.released(part, version)
        if released is None:
            return (f"{version} fixes it. No source gave its release date, so check that it is seven days old before"
                    " ForePass pins it.")
        if self.today - released < MIN_AGE:
            ready = released + MIN_AGE
            return (f"{version} fixes it. It was released on {released.isoformat()}, so the seven-day rule holds it"
                    f" until {ready.isoformat()}.")
        return f"{version} fixes it. It was released on {released.isoformat()}, so it meets the seven-day rule."


def _nvd_applies(configurations: Iterable[object], cpe: str, version: str) -> tuple[bool | None, tuple[str, ...]]:
    """Says whether a CVE's NVD configurations name the version of a product, with each fixed version they give.

    Each match criterion that NVD marks as vulnerable, and whose vendor and product are the part's, decides. A
    criterion with a version applies to that version alone. A criterion with "*" applies to its range, or to each
    version when it has none. A criterion with "-" names no version, so it applies to no released version, as
    NIST IR 7696 matches "-" with a value. Returns None when a criterion that names the product cannot be read.
    """
    product = cpe.split(":")[3:5]
    version = version.removeprefix("v")
    hit: bool | None = False
    fixed: set[str] = set()
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        for node in configuration.get("nodes", []) or []:
            for match in (node or {}).get("cpeMatch", []) or [] if isinstance(node, dict) else []:
                fields = str((match or {}).get("criteria", "")).split(":")
                if not match.get("vulnerable") or fields[3:5] != product or len(fields) < 7:
                    continue
                answer = _criterion_applies(match, fields[5], fields[6], version) if not node.get("negate") else None
                if answer is None and hit is False:
                    hit = None
                elif answer:
                    hit = True
                    if match.get("versionEndExcluding"):
                        fixed.add(str(match["versionEndExcluding"]))
    return hit, tuple(sorted(fixed, key=cmp_to_key(compare)))


def _criterion_applies(match: dict[str, object], named: str, update: str, version: str) -> bool | None:
    """Says whether one NVD match criterion applies to a version, or None when ForePass cannot read it."""
    if named == "-":
        return False
    if named != "*":
        full = named if update in ("*", "-") else f"{named}-{update}"
        return compare(full, version) == 0
    bounds = [("versionStartIncluding", 0, True), ("versionStartExcluding", 1, False),
              ("versionEndIncluding", 0, False), ("versionEndExcluding", -1, True)]
    for key, sign, inclusive in bounds:
        if key not in match:
            continue
        order = compare(version, str(match[key]))
        if key.startswith("versionStart") and (order < 0 or (order == 0 and not inclusive)):
            return False
        if key == "versionEndIncluding" and order > 0:
            return False
        if key == "versionEndExcluding" and order >= 0:
            return False
    return True


def _day(text: str) -> date:
    return datetime.fromisoformat(text).date()


def _nvd_severity(metrics: dict[str, object]) -> str:
    """Returns the newest CVSS severity of NVD's metrics, such as "HIGH", or empty."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key, []) or []:
            severity = (metric.get("cvssData") or {}).get("baseSeverity") or metric.get("baseSeverity")
            if isinstance(severity, str) and severity.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                return severity.upper()
    return ""


def _subject(part: tool_parts.Part) -> str:
    return f"{part.name} {_bare(part.version)}, a part of {', '.join(part.used_by)}"


def _subjects(parts: Sequence[tool_parts.Part]) -> str:
    """Returns the subject of one item for several parts, such as "asm, asm-tree 9.11, parts of pit"."""
    versions = {_bare(part.version) for part in parts}
    users = sorted({tool for part in parts for tool in part.used_by})
    names = ", ".join(part.name for part in parts)
    if len(versions) == 1:
        return f"{names} {versions.pop()}, parts of {', '.join(users)}"
    return f"{', '.join(_subject(part) for part in parts)}"
