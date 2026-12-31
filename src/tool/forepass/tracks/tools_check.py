# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 15b5c4d9-e934-4bac-b3c0-de024d16b1ab
# Created: 2026

# COMPONENT: ForePassToolsCheck
# PURPOSE: `forepass tools check` (#316): reads public services about ForePass's own tools and reports what needs a
#   look, such as a package pin of the test VM that Ubuntu has replaced (#488). It never changes tools.lock.
# RELATES: [[ForePassHttpFetch]] [[ForePassDebianVersion]] [[ForePassTestVmHost]] [[ForePassConfiguration]]
# FLOW: cli -> run_tools_check -> global settings -> each source -> items and not-checked parts -> report
# SECURITY: Contacts no service unless the global setting tools_check_network = true allows it, as the user chose on
#   28 December 2026. It sends only the names and versions of ForePass's own tools. Each response is checked against
#   a strict form before it reaches the report. It writes only to the folder of --out.

"""The `forepass tools check` command.

The command reads public services about the tools that ForePass pins, and it
reports each thing that needs a look. It starts no action, and it changes no
file of ForePass. The first source is Ubuntu's archive, through Launchpad, for
the package pins of the test VM and the Ubuntu parts of the self-built images.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING

from forepass.core import configuration, debian_version, http_fetch, json_schema, test_vm, tool_parts
from forepass.core.errors import ForePassError
from forepass.reports import escape

if TYPE_CHECKING:
    from forepass.tracks.tools_reviewed import Review

# Each source of the command, with the hosts that it reads.
SOURCES: dict[str, tuple[str, ...]] = {
    "ubuntu": ("api.launchpad.net",),
    "osv": ("api.osv.dev",),
    "ghsa": ("api.github.com",),
    "repository": ("api.github.com",),
    "nvd": ("services.nvd.nist.gov",),
    "kev": ("www.cisa.gov",),
    # The state of each part against its baseline (#492): its repository, its tag, its image tag, and its
    # maintainers, and each notice of deprecation (#502).
    "watch": ("api.github.com", "github.com", "gitlab.ow2.org", "opendev.org", "registry-1.docker.io", "auth.docker.io",
              "ghcr.io", "gcr.io", "mcr.microsoft.com", "pypi.org", "registry.npmjs.org", "api.nuget.org",
              "azuresearch-usnc.nuget.org", "azuresearch-ussc.nuget.org", "hackage.haskell.org", "repo1.maven.org",
              "proxy.golang.org"),
}
# The sources that find advisories. With any of them, the command also reads each registry, for a fix's date and
# for the newest release.
ADVISORY_SOURCES = ("osv", "ghsa", "repository", "nvd")
REGISTRY_HOSTS = ("repo1.maven.org", "pypi.org", "registry.npmjs.org", "api.nuget.org", "proxy.golang.org",
                  "hackage.haskell.org", "api.launchpad.net", "api.github.com")


def hosts_of(sources: Sequence[str]) -> tuple[str, ...]:
    """Returns each host that the sources read, in order, with the registries when a source finds advisories."""
    hosts = [host for name in sources for host in SOURCES[name]]
    if any(name in ADVISORY_SOURCES for name in sources):
        hosts += REGISTRY_HOSTS
    return tuple(dict.fromkeys(hosts))
# GitHub's API, which the later sources read, and where a token of github_login goes.
GITHUB_HOST = "api.github.com"
TOKEN_VARIABLE = "FOREPASS_GITHUB_TOKEN"

# The exit statuses: nothing to look at, something to look at, a usage problem, and a check that is not complete.
EXIT_CLEAN = 0
EXIT_FOUND = 1
EXIT_UNCHECKED = 3

REPORT_NAME = "tools-check.md"
DATA_NAME = "tools-check.json"
# The JSON Schema of the data file, in src/tool/forepass/schemas (#529).
SCHEMA_FILE = "forepass-tools-check.schema.json"

# Launchpad's API for the binaries that the primary archive publishes, by name and by architecture.
_LAUNCHPAD = "https://api.launchpad.net/1.0"
# The form of a Debian version, of a Launchpad pocket, and of a page link. Text from a response that does not
# match its form never reaches the report.
_VERSION = re.compile(r"^[0-9][A-Za-z0-9.+:~-]{0,127}$")
_POCKETS = ("Release", "Security", "Updates", "Proposed", "Backports")
# The pockets that ForePass's apt reads, from /etc/apt/sources.list.d/ubuntu.sources: noble, noble-updates,
# noble-backports, and noble-security. The test VM's cloud image and the Temurin images both read these four, as
# checked on 28 December 2026. A build only in Proposed cannot install there.
_INSTALLABLE = ("Release", "Security", "Updates", "Backports")
# The characters of an error's text that may reach the report. The text can hold a host or a reason from the network.
# An ampersand is left out, since "&#8238;" would show as a character that turns text around in a Markdown viewer.
_PLAIN = re.compile(r"[^A-Za-z0-9 .,:;/'()+=~@#%?!_-]")
_MAX_PAGES = 5
# Lima's names of the processors, and Ubuntu's.
_ARCHES = {"aarch64": "arm64", "x86_64": "amd64"}
_SERIES = re.compile(r"cloud-images\.ubuntu\.com/releases/([a-z]+)/")
_IMAGE_ARCH = re.compile(r'^\s*arch:\s*"?([a-z0-9_]+)"?\s*$', re.MULTILINE)


@dataclass(frozen=True)
class Item:
    """One thing that needs a look.

    Attributes:
        kind: The kind, such as "replaced-pin" or "newer-build".
        subject: What it is about, such as "the test VM's package uidmap".
        detail: What the source showed, and what to do.
        parts: For an advisory, the names of the parts in the record that it names.
        ids: For an advisory, its IDs, such as the GHSA ID and the CVE.
        fixed: For an advisory, the least version past the pin that fixes it, or empty.
        fixed_commit: For an advisory with no fixed version, whether a commit after the pinned one fixes it.
        newest: For an advisory with no fixed version, the newest release past the pin, which may hold a fix.
        state: For an item of the source "watch", the state that it saw, such as a new license or digest. A review
            of the item names it, so a review ends when the state changes again.
    """

    kind: str
    subject: str
    detail: str
    parts: tuple[str, ...] = ()
    ids: tuple[str, ...] = ()
    fixed: str = ""
    fixed_commit: bool = False
    newest: str = ""
    state: str = ""


@dataclass(frozen=True)
class Unchecked:
    """A part that a source did not check, which never counts as clean."""

    subject: str
    source: str
    reason: str


@dataclass
class Outcome:
    """What one run of the command found.

    Attributes:
        items: Each thing that needs a look.
        listed: Each thing that the report lists without setting the exit status, such as an inactive repository
            that gives no notice of deprecation.
        unchecked: Each part that a source did not check.
        uncovered: Each part that a source has no coverage for, such as an image for OSV. It is not a failure.
        checked: How many parts each source checked.
        report: The report, in Markdown.
        written: The files that the run wrote, under --out.
        reviewed: Each advisory that an entry of tools.reviewed.toml covers, with the entry. It is not an item.
        exit_code: EXIT_FOUND with an item, else EXIT_UNCHECKED with a part not checked, else EXIT_CLEAN.
    """

    items: list[Item] = field(default_factory=list)
    listed: list[Item] = field(default_factory=list)
    unchecked: list[Unchecked] = field(default_factory=list)
    uncovered: list[Unchecked] = field(default_factory=list)
    checked: dict[str, int] = field(default_factory=dict)
    report: str = ""
    written: list[Path] = field(default_factory=list)
    reviewed: list[tuple[Item, Review]] = field(default_factory=list)
    exit_code: int = EXIT_CLEAN


def github_token(
    login: str,
    environ: Mapping[str, str],
    run: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> str | None:
    """Returns the token for GitHub's API that the setting github_login chooses, or None for "none".

    Raises:
        ForePassError: If "token" finds no FOREPASS_GITHUB_TOKEN, or "current" finds no login of the GitHub CLI.
    """
    if login == "none":
        return None
    if login == "token":
        token = environ.get(TOKEN_VARIABLE, "").strip()
        if not token:
            raise ForePassError(f"The setting github_login = \"token\" reads {TOKEN_VARIABLE}, which is not set.")
        return token
    runner = run or (lambda argv: subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                                                 errors="replace", timeout=60, check=False))
    try:
        result = runner(["gh", "auth", "token"])
    except (OSError, subprocess.SubprocessError) as error:
        raise ForePassError("The setting github_login = \"current\" uses the GitHub CLI, gh, which did not run.") \
            from error
    token = result.stdout.strip()
    if result.returncode != 0 or not token or any(char.isspace() for char in token):
        raise ForePassError("The setting github_login = \"current\" found no login of the GitHub CLI. gh auth login"
                            " signs in.")
    return token


def run_tools_check(
    *,
    out: str | None = None,
    global_config: str | None = None,
    sources: Sequence[str] = (),
    fetcher: http_fetch.Fetch | None = None,
    template: Path | None = None,
    parts: Sequence[tool_parts.Part] | None = None,
    github_fetcher: http_fetch.Fetch | None = None,
    environ: Mapping[str, str] | None = None,
    sleep: Callable[[float], None] | None = None,
    today: date | None = None,
    reviews: Sequence[Review] | None = None,
) -> Outcome:
    """Runs `forepass tools check` and returns what it found.

    Raises:
        ForePassError: If a setting or an option is not valid, or the folder of --out cannot hold the report.
    """
    from forepass.tracks import code

    config = configuration.load_global(code._global_config_path(global_config))
    chosen = list(dict.fromkeys(sources)) or list(SOURCES)
    unknown = [name for name in chosen if name not in SOURCES]
    if unknown:
        raise ForePassError(f"forepass tools check has no source {', '.join(unknown)}. Its sources are:"
                            f" {', '.join(SOURCES)}.")
    config.github_login()
    config.tools_check_nvd_cpe()
    config.tools_reviewed_lapse_on_release()
    config.tools_check_inactive_days()
    config.tools_check_inactive()
    outcome = Outcome()
    if not config.tools_check_network():
        for name in chosen:
            outcome.unchecked.append(Unchecked(
                subject="each part", source=name,
                reason="the network is off, since the global file does not set tools_check_network = true",
            ))
        outcome.report = _report(outcome, chosen, stopped=True)
        return _finish(outcome, out)
    from forepass.tracks import tools_advisories

    advisory = [name for name in chosen if name in ADVISORY_SOURCES]
    hosts = frozenset(hosts_of(chosen))
    client = fetcher or http_fetch.Fetcher(hosts=hosts)
    if parts is None:
        lock = code._find_tools_lock()
        parts = tool_parts.load(tool_parts.path_beside(lock))
        if reviews is None:
            from forepass.tracks import tools_reviewed

            reviews = tools_reviewed.load(tools_reviewed.path_beside(lock), parts)
    if "ubuntu" in chosen:
        pins = ubuntu_pins(template or test_vm.files_dir() / "forepass-tests.yaml", parts, outcome)
        _check_ubuntu(client, pins, outcome)
    if advisory or "kev" in chosen or "watch" in chosen:
        token = None
        if {"ghsa", "repository", "watch"} & set(chosen):
            token = github_token(config.github_login(), os.environ if environ is None else environ)
        github = github_fetcher or http_fetch.Fetcher(hosts=hosts, tokens={GITHUB_HOST: token} if token else {})
        checker = tools_advisories.Advisories(client=client, github=github, outcome=outcome, token=bool(token),
                                              sleep=sleep or time.sleep, today=today or date.today())
        found = []
        if "osv" in chosen:
            found += checker.osv(parts)
        if "ghsa" in chosen:
            found += checker.ghsa(parts)
        if "repository" in chosen:
            found += checker.repository(parts)
        if "nvd" in chosen and config.tools_check_nvd_cpe():
            found += checker.nvd_cpe(parts)
        cves = {text for one in found for text in one.ids if text.startswith("CVE-")}
        severities = checker.nvd_severity(cves) if "nvd" in chosen else {}
        catalog = checker.kev() if "kev" in chosen else None
        checker.items(found, severities, catalog)
        if "watch" in chosen:
            from forepass.tracks import tools_watch

            tools_watch.Watch(client=client, github_get=checker.github_get, outcome=outcome,
                              today=today or date.today(), inactive_days=config.tools_check_inactive_days(),
                              inactive=config.tools_check_inactive()).run(parts)
    if (advisory or "watch" in chosen) and reviews:
        from forepass.tracks import tools_reviewed

        outcome.reviewed = tools_reviewed.apply(outcome, reviews, parts, chosen, today or date.today(),
                                                config.tools_reviewed_lapse_on_release()).reviewed
    outcome.report = _report(outcome, chosen, stopped=False)
    return _finish(outcome, out)


@dataclass(frozen=True)
class UbuntuPin:
    """One Ubuntu package that ForePass pins, in the test VM or in a self-built image.

    Attributes:
        subject: What the report calls it, such as "the test VM's package uidmap".
        package: The binary package, such as "uidmap".
        pinned: The pinned version.
        series: The Ubuntu series, such as "noble".
        arches: The processors that it must install on, such as ("arm64", "amd64").
        consequence: What fails when Ubuntu no longer publishes the pin.
    """

    subject: str
    package: str
    pinned: str
    series: str
    arches: tuple[str, ...]
    consequence: str


def ubuntu_pins(template: Path, parts: Sequence[tool_parts.Part], outcome: Outcome) -> list[UbuntuPin]:
    """Returns each Ubuntu pin of the test VM's settings file and of the record's Ubuntu parts."""
    text = template.read_text(encoding="utf-8")
    vm = test_vm.pins(template)
    series_match = _SERIES.search(text)
    arches = tuple(_ARCHES[name] for name in _IMAGE_ARCH.findall(text) if name in _ARCHES)
    found: list[UbuntuPin] = []
    if series_match is None or not arches or not vm:
        outcome.unchecked.append(Unchecked(subject="the test VM's packages", source="ubuntu",
                                           reason=f"{template.name} names no Ubuntu series, processor, or pin"))
    else:
        found += [UbuntuPin(
            subject=f"the test VM's package {package}", package=package, pinned=pinned,
            series=series_match.group(1), arches=arches,
            consequence=("So forepass init cannot create the VM until ForePass has a newer pin in"
                         " containers/test-vm/forepass-tests.yaml."),
        ) for package, pinned in sorted(vm.items())]
    for part in parts:
        if part.purl_type != "deb":
            continue
        _, path, version, qualifiers = tool_parts.purl(part.package)
        name = path.split("/", 1)[1]
        where = part.named_in[0]
        found.append(UbuntuPin(
            subject=f"the package {name} of the {', '.join(part.used_by)} image", package=name, pinned=version,
            series=qualifiers.get("distro", "noble"),
            arches=(qualifiers["arch"],) if "arch" in qualifiers else ("arm64", "amd64"),
            consequence=f"So the image cannot be built until ForePass has a newer pin in {where}.",
        ))
    return found


def _check_ubuntu(client: http_fetch.Fetch, pins: Sequence[UbuntuPin], outcome: Outcome) -> None:
    """Checks each Ubuntu pin against what Ubuntu's archive publishes for each processor that it must install on."""
    checked = 0
    for pin in pins:
        missing: list[str] = []
        newer: dict[str, set[str]] = {}
        offered: dict[str, set[str]] = {}
        for arch in pin.arches:
            try:
                published = _published(client, pin.package, pin.series, arch)
            except http_fetch.FetchError as error:
                outcome.unchecked.append(Unchecked(subject=f"{pin.subject} for {arch}", source="ubuntu",
                                                   reason=plain(str(error)).rstrip(".")))
                continue
            if not published:
                outcome.unchecked.append(Unchecked(subject=f"{pin.subject} for {arch}", source="ubuntu",
                                                   reason=f"Ubuntu {pin.series} publishes no such binary"))
                continue
            checked += 1
            if pin.pinned not in {version for version, pocket in published if pocket in _INSTALLABLE}:
                missing.append(arch)
                # The builds that the report names are those of each processor that lacks the pin.
                for version, pocket in published:
                    offered.setdefault(version, set()).add(pocket)
            for version, pocket in published:
                if pocket in ("Security", "Updates") and debian_version.compare(version, pin.pinned) > 0:
                    newer.setdefault(version, set()).add(pocket)
        if missing:
            outcome.items.append(Item(
                kind="replaced-pin", subject=pin.subject,
                detail=(f"ForePass pins {pin.package} {pin.pinned}. For {', '.join(missing)}, Ubuntu {pin.series}"
                        " publishes it in no pocket that ForePass's apt reads: Release, Updates, Backports, or"
                        f" Security. {pin.consequence} Ubuntu publishes {_offered(offered) or 'no build'}."),
            ))
        elif newer:
            outcome.items.append(Item(
                kind="newer-build", subject=pin.subject,
                detail=(f"ForePass pins {pin.package} {pin.pinned}, which Ubuntu {pin.series} still publishes. Ubuntu"
                        f" also publishes a newer build: {_offered(newer)}. A build in Security fixes a"
                        " vulnerability."),
            ))
    outcome.checked["ubuntu"] = checked


def _published(client: http_fetch.Fetch, package: str, series: str, arch: str) -> list[tuple[str, str]]:
    """Returns each (version, pocket) that Ubuntu's primary archive publishes for one binary and architecture.

    Raises:
        http_fetch.FetchError: If Launchpad does not answer, or its answer is not of the expected form.
    """
    url = (f"{_LAUNCHPAD}/ubuntu/+archive/primary?ws.op=getPublishedBinaries"
           f"&binary_name={urllib.parse.quote(package, safe='')}"
           f"&exact_match=true&status=Published&distro_arch_series={_LAUNCHPAD}/ubuntu/{series}/{arch}")
    found: list[tuple[str, str]] = []
    for _ in range(_MAX_PAGES):
        try:
            data = json.loads(client.get(url))
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise http_fetch.FetchError("Launchpad sent an answer that is not JSON.") from error
        entries = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            raise http_fetch.FetchError("Launchpad sent an answer with no list of entries.")
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("binary_package_name") != package:
                continue
            version, pocket = entry.get("binary_package_version"), entry.get("pocket")
            if isinstance(version, str) and _VERSION.fullmatch(version) and pocket in _POCKETS:
                found.append((version, str(pocket)))
        link = data.get("next_collection_link")
        if not isinstance(link, str) or not link.startswith(f"{_LAUNCHPAD}/"):
            return sorted(set(found))
        url = link
    raise http_fetch.FetchError(f"Launchpad sent more than {_MAX_PAGES} pages for {package}.")


def plain(text: str, limit: int = 300) -> str:
    """Returns text that is safe in the report: no markup or control character, and at most limit characters."""
    # A service's text often quotes a name in backticks or quotes, and whitespace can be any run of spaces and
    # line breaks. Each keeps its sense as a plain quote or one space.
    quoted = re.sub(r"[`\u2018\u2019\u201c\u201d\"]", "'", text)
    cleaned = _PLAIN.sub("?", " ".join(quoted.split()))
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def _offered(versions: Mapping[str, set[str]]) -> str:
    """Returns each version with its pockets, newest first, such as "1.2-3 (Security, Updates)"."""
    ordered = sorted(versions, key=_VersionKey, reverse=True)
    return ", ".join(f"{version} ({', '.join(sorted(versions[version]))})" for version in ordered)


class _VersionKey:
    """Sorts Debian versions by Debian's order."""

    def __init__(self, version: str) -> None:
        self.version = version

    def __lt__(self, other: _VersionKey) -> bool:
        return debian_version.compare(self.version, other.version) < 0


def _report(outcome: Outcome, sources: Sequence[str], *, stopped: bool) -> str:
    """Returns the report in Markdown.

    Each value from a response matched a strict form, such as a Debian version. The text of an error passed plain(),
    since it can hold a host or a reason from the network. The rest is ForePass's own text.
    """
    lines = ["# Tools check", ""]
    # Each host is a code span, so a list of hosts reads as data and not as one long sentence (#294).
    hosts = [f"- `{host}`" for host in hosts_of(sources)]
    if stopped:
        lines += [
            "ForePass contacted no service, since the global file does not set `tools_check_network = true`."
            " With it, the command reads these hosts:",
            "", *hosts, "",
        ]
    else:
        rows = [f"| {name} | {outcome.checked.get(name, 0)} {_UNITS.get(name, 'part(s)')} |" for name in sources]
        if "nvd_cpe" in outcome.checked:
            rows.append(f"| NVD's search by CPE | {outcome.checked['nvd_cpe']} part(s) |")
        lines += ["ForePass read these hosts:", "", *hosts, "", "| Source | Checked |", "|---|---|", *rows, ""]
    lines += ["## What needs a look", ""]
    lines += [line for item in outcome.items for line in _entry(item)] or ["Nothing."]
    if outcome.reviewed:
        lines += ["", "## Reviewed", "",
                  "An entry of tools.reviewed.toml covers each of these, so they do not set the exit status.", ""]
        for item, review in outcome.reviewed:
            lines += _entry(item, f"Reviewed on {review.reviewed.isoformat()}: {review.reason} Review it again by"
                                  f" {review.review_by.isoformat()}.")
    if outcome.listed:
        lines += ["", "## Listed", "",
                  "These do not set the exit status. A setting, such as tools_check_inactive, decides that.", ""]
        lines += [line for item in outcome.listed for line in _entry(item)]
    lines += ["", "## Not checked", "", "A source failed for these, so they do not count as clean.", ""]
    lines += _grouped(outcome.unchecked) or ["Nothing."]
    if outcome.uncovered:
        lines += ["", "## Not covered", "", "A source has nothing to read for these. It is not a failure.", ""]
        lines += _grouped(outcome.uncovered)
    return "\n".join(lines) + "\n"


# What each source counts.
_UNITS = {"ubuntu": "pin(s) for a processor", "nvd": "CVE(s)", "kev": "CVE(s) in its catalog"}


def _entry(item: Item, note: str = "") -> list[str]:
    """Returns the list item of an item, with each paragraph past the first, and a note, indented under it (#294)."""
    first, *rest = escape.paragraphs(item.detail)
    lines = [f"- **{item.subject}** ({item.kind}): {first}"]
    for paragraph in [*rest, *(escape.paragraphs(note) if note else [])]:
        lines += ["", f"  {paragraph}"]
    return lines


def _grouped(entries: Sequence[Unchecked]) -> list[str]:
    """Returns one line for each source and reason, with the parts that it names."""
    groups: dict[tuple[str, str], list[str]] = {}
    for entry in entries:
        groups.setdefault((entry.source, entry.reason), []).append(entry.subject)
    lines = []
    for (source, reason), subjects in groups.items():
        if len(subjects) == 1:
            lines.append(f"- {subjects[0]}, from {source}: {reason}.")
        else:
            lines.append(f"- {len(subjects)} part(s), from {source}: {reason}. They are {', '.join(subjects)}.")
    return lines


def _finish(outcome: Outcome, out: str | None) -> Outcome:
    """Sets the exit status, and writes the report and its data under --out when the option names a folder."""
    if outcome.items:
        outcome.exit_code = EXIT_FOUND
    elif outcome.unchecked:
        outcome.exit_code = EXIT_UNCHECKED
    if out is None:
        return outcome
    folder = Path(out).expanduser()
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise ForePassError(f"The folder of --out, {folder}, is a link or a file.")
    folder.mkdir(parents=True, exist_ok=True)
    data = {
        "items": [item.__dict__ for item in outcome.items],
        "listed": [item.__dict__ for item in outcome.listed],
        "reviewed": [{**item.__dict__, "review": {**review.__dict__, "reviewed": review.reviewed.isoformat(),
                                                  "review_by": review.review_by.isoformat()}}
                     for item, review in outcome.reviewed],
        "unchecked": [part.__dict__ for part in outcome.unchecked],
        "uncovered": [part.__dict__ for part in outcome.uncovered],
        "checked": outcome.checked,
        "exit_code": outcome.exit_code,
    }
    # A job that reads the data goes by the schema, so ForePass never writes data that the schema does not allow.
    json_schema.check(data, SCHEMA_FILE)
    for name, text in ((REPORT_NAME, outcome.report), (DATA_NAME, json.dumps(data, indent=2) + "\n")):
        path = folder / name
        if path.is_symlink():
            raise ForePassError(f"The file {path} is a link, so ForePass did not write it.")
        path.write_text(text, encoding="utf-8")
        outcome.written.append(path)
    return outcome
