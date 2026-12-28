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
the package pins of the test VM.
"""

from __future__ import annotations

import json
import re
import subprocess
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import configuration, debian_version, http_fetch, test_vm
from forepass.core.errors import ForePassError

# Each source of the command, with the hosts that it reads.
SOURCES: dict[str, tuple[str, ...]] = {
    "ubuntu": ("api.launchpad.net",),
}
# GitHub's API, which the later sources read, and where a token of github_login goes.
GITHUB_HOST = "api.github.com"
TOKEN_VARIABLE = "FOREPASS_GITHUB_TOKEN"

# The exit statuses: nothing to look at, something to look at, a usage problem, and a check that is not complete.
EXIT_CLEAN = 0
EXIT_FOUND = 1
EXIT_UNCHECKED = 3

REPORT_NAME = "tools-check.md"
DATA_NAME = "tools-check.json"

# Launchpad's API for the binaries that the primary archive publishes, by name and by architecture.
_LAUNCHPAD = "https://api.launchpad.net/1.0"
# The form of a Debian version, of a Launchpad pocket, and of a page link. Text from a response that does not
# match its form never reaches the report.
_VERSION = re.compile(r"^[0-9][A-Za-z0-9.+:~-]{0,127}$")
_POCKETS = ("Release", "Security", "Updates", "Proposed", "Backports")
# The pockets that the test VM's apt reads, from the cloud image's /etc/apt/sources.list.d/ubuntu.sources: noble,
# noble-updates, noble-backports, and noble-security. A build only in Proposed cannot install there.
_INSTALLABLE = ("Release", "Security", "Updates", "Backports")
# The characters of an error's text that may reach the report. The text can hold a host or a reason from the network.
_PLAIN = re.compile(r"[^A-Za-z0-9 .,:;/'()+=~@#%&?!-]")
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
    """

    kind: str
    subject: str
    detail: str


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
        unchecked: Each part that a source did not check.
        checked: How many parts each source checked.
        report: The report, in Markdown.
        written: The files that the run wrote, under --out.
        exit_code: EXIT_FOUND with an item, else EXIT_UNCHECKED with a part not checked, else EXIT_CLEAN.
    """

    items: list[Item] = field(default_factory=list)
    unchecked: list[Unchecked] = field(default_factory=list)
    checked: dict[str, int] = field(default_factory=dict)
    report: str = ""
    written: list[Path] = field(default_factory=list)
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
    runner = run or (lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False))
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
    outcome = Outcome()
    if not config.tools_check_network():
        for name in chosen:
            outcome.unchecked.append(Unchecked(
                subject="each part", source=name,
                reason="the network is off, since the global file does not set tools_check_network = true",
            ))
        outcome.report = _report(outcome, chosen, stopped=True)
        return _finish(outcome, out)
    hosts = frozenset(host for name in chosen for host in SOURCES[name])
    client = fetcher or http_fetch.Fetcher(hosts=hosts)
    if "ubuntu" in chosen:
        _check_ubuntu(client, template or test_vm.files_dir() / "forepass-tests.yaml", outcome)
    outcome.report = _report(outcome, chosen, stopped=False)
    return _finish(outcome, out)


def _check_ubuntu(client: http_fetch.Fetch, template: Path, outcome: Outcome) -> None:
    """Checks each package pin of the test VM against what Ubuntu's archive publishes for each architecture."""
    text = template.read_text(encoding="utf-8")
    pins = test_vm.pins(template)
    series_match = _SERIES.search(text)
    arches = [_ARCHES[name] for name in _IMAGE_ARCH.findall(text) if name in _ARCHES]
    if series_match is None or not arches or not pins:
        outcome.unchecked.append(Unchecked(subject="the test VM's packages", source="ubuntu",
                                           reason=f"{template.name} names no Ubuntu series, processor, or pin"))
        return
    series = series_match.group(1)
    checked = 0
    for package, pinned in sorted(pins.items()):
        missing: list[str] = []
        newer: dict[str, set[str]] = {}
        offered: dict[str, set[str]] = {}
        for arch in arches:
            try:
                published = _published(client, package, series, arch)
            except http_fetch.FetchError as error:
                outcome.unchecked.append(Unchecked(subject=f"the test VM's package {package} for {arch}",
                                                   source="ubuntu", reason=plain(str(error)).rstrip(".")))
                continue
            if not published:
                outcome.unchecked.append(Unchecked(subject=f"the test VM's package {package} for {arch}",
                                                   source="ubuntu", reason=f"Ubuntu {series} publishes no such binary"))
                continue
            checked += 1
            if pinned not in {version for version, pocket in published if pocket in _INSTALLABLE}:
                missing.append(arch)
                # The builds that the report names are those of each processor that lacks the pin.
                for version, pocket in published:
                    offered.setdefault(version, set()).add(pocket)
            for version, pocket in published:
                if pocket in ("Security", "Updates") and debian_version.compare(version, pinned) > 0:
                    newer.setdefault(version, set()).add(pocket)
        named = _offered(offered)
        if missing:
            outcome.items.append(Item(
                kind="replaced-pin", subject=f"the test VM's package {package}",
                detail=(f"ForePass pins {package} {pinned}. For {', '.join(missing)}, Ubuntu {series} publishes it in"
                        " no pocket that the VM reads: Release, Updates, Backports, or Security. So forepass init"
                        " cannot create the VM until ForePass has a newer pin in"
                        " containers/test-vm/forepass-tests.yaml."
                        f" Ubuntu publishes {named or 'no build'}."),
            ))
        elif newer:
            outcome.items.append(Item(
                kind="newer-build", subject=f"the test VM's package {package}",
                detail=(f"ForePass pins {package} {pinned}, which Ubuntu {series} still publishes. Ubuntu also"
                        f" publishes a newer build: {_offered(newer)}. A build in Security fixes a vulnerability."),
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
    cleaned = _PLAIN.sub("?", text)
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
    hosts = ", ".join(host for name in sources for host in SOURCES[name])
    if stopped:
        lines += [
            "ForePass contacted no service, since the global file does not set `tools_check_network = true`."
            " With it, the command reads these hosts: " + hosts + ".",
            "",
        ]
    else:
        counts = ", ".join(f"{outcome.checked.get(name, 0)} part(s) from {name}" for name in sources)
        lines += [f"ForePass read {hosts}, and checked {counts}.", ""]
    lines += ["## What needs a look", ""]
    lines += [f"- **{item.subject}** ({item.kind}): {item.detail}" for item in outcome.items] or ["Nothing."]
    lines += ["", "## Not checked", ""]
    lines += [f"- {part.subject}, from {part.source}: {part.reason}." for part in outcome.unchecked] or ["Nothing."]
    return "\n".join(lines) + "\n"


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
        "unchecked": [part.__dict__ for part in outcome.unchecked],
        "checked": outcome.checked,
        "exit_code": outcome.exit_code,
    }
    for name, text in ((REPORT_NAME, outcome.report), (DATA_NAME, json.dumps(data, indent=2) + "\n")):
        path = folder / name
        if path.is_symlink():
            raise ForePassError(f"The file {path} is a link, so ForePass did not write it.")
        path.write_text(text, encoding="utf-8")
        outcome.written.append(path)
    return outcome
