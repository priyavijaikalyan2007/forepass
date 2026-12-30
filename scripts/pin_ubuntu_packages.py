#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2ccb7357-4631-45b0-8c11-b1d3da7b2b0e
# Created: 2026

# COMPONENT: ForePassUbuntuPins
# PURPOSE: Writes the apt.txt lines of an image, with the time that Ubuntu published each version (#519).
# RELATES: [[ForePassImages]] [[ForePassPythonPins]]
# FLOW: name=version list -> Launchpad's getPublishedBinaries for arm64 and amd64 -> annotated lines
# SECURITY: Reads api.launchpad.net only, with a generic User-Agent. A maintainer runs it, and reviews its output
#           before committing it. It refuses a version that is younger than the age that it is given.

"""Writes the apt.txt lines of a ForePass image that installs Ubuntu packages.

apt.txt names each package that the image's apt install adds or changes, by
exact version, so the build installs exactly that set. A comment above each pin
records the time that Ubuntu first published that version, on both arm64 and
amd64, as the evidence of the seven-day rule. Ubuntu's snapshot archive does
not serve arm64, so the pins carry the age check.

Usage: scripts/pin_ubuntu_packages.py [--series noble] [--min-age-days 7] NAME=VERSION ...
"""

import argparse
import datetime as dt
import json
import sys
import urllib.parse
import urllib.request

_USER_AGENT = "forepass-tools-check"
_LAUNCHPAD = "https://api.launchpad.net/1.0"
ARCHES = ("arm64", "amd64")


def published(series: str, name: str, version: str, arch: str) -> dt.datetime | None:
    """Returns the first time that Ubuntu's primary archive published this binary version, or None."""
    query = urllib.parse.urlencode({
        "ws.op": "getPublishedBinaries", "binary_name": name, "version": version, "exact_match": "true",
        "distro_arch_series": f"{_LAUNCHPAD}/ubuntu/{series}/{arch}"})
    request = urllib.request.Request(f"{_LAUNCHPAD}/ubuntu/+archive/primary?{query}",
                                     headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        entries = json.load(response)["entries"]
    times = [entry["date_published"] for entry in entries
             if entry.get("binary_package_version") == version and entry.get("date_published")]
    return min((dt.datetime.fromisoformat(item) for item in times), default=None)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--series", default="noble")
    parser.add_argument("--min-age-days", type=int, default=7)
    parser.add_argument("pins", nargs="+", metavar="NAME=VERSION")
    options = parser.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    lines: list[str] = []
    young: list[str] = []
    for pin in options.pins:
        name, _, version = pin.partition("=")
        times = [published(options.series, name, version, arch) for arch in ARCHES]
        if None in times:
            print(f"Ubuntu {options.series} has not published {pin} for both arm64 and amd64.", file=sys.stderr)
            return 1
        newest = max(times)
        if now - newest < dt.timedelta(days=options.min_age_days):
            young.append(f"{pin}, published {newest:%Y-%m-%d %H:%M} UTC")
        lines += [f"# {name} {version}: published {newest:%Y-%m-%d %H:%M} UTC.", pin]
    print("\n".join(lines))
    if young:
        print("These are younger than the rule allows. An exception needs the user's approval, written above the"
              f" pin: {'; '.join(young)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
