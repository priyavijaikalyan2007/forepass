#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2b962e77-7b2c-444f-be57-c72e28134d01
# Created: 2026

# COMPONENT: ForePassKeycloakReleaseRefresh
# PURPOSE: Rewrites the pinned Keycloak release data from Maven Central and Keycloak's GitHub releases.
# RELATES: [[ForePassKeycloakReleaseData]], [[ForePassKeycloakVersionCheck]]
# FLOW: Maven Central metadata + GitHub releases -> keycloak_releases.py
# SECURITY: A maintainer runs it. It reads two public sources over HTTPS and writes one data module.
#   ForePass itself never runs it, so a scan stays offline.

"""Refreshes the pinned Keycloak release data.

The versions come from the `maven-metadata.xml` of `org.keycloak:keycloak-core`
on Maven Central, final releases only. The date and the CVE ids of each
release come from its GitHub release. A version with no GitHub release takes
the `Last-Modified` date of its pom on Maven Central, and no CVE ids.

Run it from the repository root:

    python3 scripts/refresh_keycloak_releases.py

Set `GITHUB_TOKEN` to raise GitHub's rate limit. Review the diff, then commit.
"""

import datetime
import email.utils
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

_CENTRAL = "https://repo1.maven.org/maven2/org/keycloak/keycloak-core"
_RELEASES = "https://api.github.com/repos/keycloak/keycloak/releases?per_page=100&page={page}"
_OUTPUT = Path("src/tool/forepass/runners/code_security/keycloak_releases.py")
_FINAL = re.compile(r"^\d+\.\d+\.\d+$")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_TIMEOUT_SECONDS = 30
_MAX_PAGES = 20

_HEADER = '''# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 15c16c14-de11-49d6-b69a-55f1a34fa420
# Created: 2026

# COMPONENT: ForePassKeycloakReleaseData
# PURPOSE: Pins the Keycloak releases, their dates, and the CVE ids that their release notes list.
# RELATES: [[ForePassKeycloakVersionCheck]], [[ForePassKeycloakReleaseRefresh]]
# FLOW: scripts/refresh_keycloak_releases.py -> this module -> keycloak_version
# SECURITY: Data only. scripts/refresh_keycloak_releases.py writes this file. Do not edit it by hand.

"""The Keycloak releases, as of `DATA_DATE`.

Each entry of `RELEASES` is a final release of `org.keycloak:keycloak-core` on
Maven Central: its version, its date, and the CVE ids that its GitHub release
notes list. A release without GitHub release notes has no CVE ids here, which
does not mean that it fixed none.
"""

'''


def _get(url: str, method: str = "GET") -> tuple[bytes, dict[str, str]]:
    """Fetches a URL over HTTPS and returns its body and headers."""
    headers = {"User-Agent": "forepass-release-refresh", "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:  # noqa: S310 - fixed HTTPS URLs
        return response.read(), dict(response.headers)


def _central_versions() -> list[str]:
    """Returns the final versions of keycloak-core on Maven Central."""
    body, _ = _get(f"{_CENTRAL}/maven-metadata.xml")
    versions = re.findall(r"<version>([^<]+)</version>", body.decode("utf-8"))
    return [version for version in versions if _FINAL.match(version)]


def _github_releases() -> dict[str, tuple[str, tuple[str, ...]]]:
    """Returns the date and the CVE ids of each published GitHub release, by tag."""
    releases: dict[str, tuple[str, tuple[str, ...]]] = {}
    for page in range(1, _MAX_PAGES + 1):
        body, _ = _get(_RELEASES.format(page=page))
        entries = json.loads(body)
        if not entries:
            break
        for entry in entries:
            if entry.get("draft") or entry.get("prerelease") or not _FINAL.match(entry.get("tag_name", "")):
                continue
            cves = tuple(sorted(set(_CVE.findall(entry.get("body") or ""))))
            releases[entry["tag_name"]] = (entry["published_at"][:10], cves)
    return releases


def _central_date(version: str) -> str:
    """Returns the Last-Modified date of a version's pom on Maven Central."""
    _, headers = _get(f"{_CENTRAL}/{version}/keycloak-core-{version}.pom", method="HEAD")
    modified = email.utils.parsedate_to_datetime(headers["Last-Modified"])
    return modified.date().isoformat()


def _key(version: str) -> tuple[int, ...]:
    """Returns a version's sort key."""
    return tuple(int(part) for part in version.split("."))


def main() -> int:
    """Writes the data module."""
    github = _github_releases()
    rows = []
    for version in sorted(set(_central_versions()), key=_key, reverse=True):
        date, cves = github.get(version) or (_central_date(version), ())
        rows.append((version, date, cves))
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    lines = [_HEADER, f'DATA_DATE = "{today}"', "", "RELEASES: tuple[tuple[str, str, tuple[str, ...]], ...] = ("]
    for version, date, cves in rows:
        if not cves:
            lines.append(f'    ("{version}", "{date}", ()),')
            continue
        lines.append(f'    ("{version}", "{date}", (')
        lines.extend(f'        "{cve}",' for cve in cves)
        lines.append("    )),")
    lines.append(")")
    _OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {len(rows)} releases to {_OUTPUT}, as of {today}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
