#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: bc6e3258-632f-4bbe-b18e-dc8f77fe8252
# Created: 2026

# COMPONENT: ForePassPythonPins
# PURPOSE: Writes the hashed requirement lines of a Python image, with the upload time of each wheel (#319).
# RELATES: [[ForePassImages]] [[ForePassToolParts]]
# FLOW: name==version list -> PyPI JSON API -> wheels for CPython 3.12 on Linux x86_64 and aarch64 -> lines
# SECURITY: Reads pypi.org only, with a generic User-Agent. A maintainer runs it, and reviews its output before
#           committing it. It refuses a wheel younger than the age that it is given.

"""Writes the hashed requirement lines of a ForePass Python image.

Each line pins one package by exact version, with the SHA-256 of each wheel that
pip may pick in the image: CPython 3.12 on glibc Linux, x86_64 or aarch64, or a
pure Python wheel. A comment above each line records the newest upload time of
those wheels, as the evidence of the seven-day rule. The image build then checks
the age again with pip's --uploaded-prior-to.

Usage: scripts/pin_python_wheels.py [--min-age-days 7] NAME==VERSION ...
"""

import argparse
import datetime as dt
import json
import re
import sys
import urllib.request

_USER_AGENT = "forepass-tools-check"
# A wheel's file name: name-version(-build)?-python-abi-platform.whl.
_WHEEL = re.compile(
    r"^(?P<name>[^-]+)-(?P<version>[^-]+)(-\d[^-]*)?-(?P<python>[^-]+)-(?P<abi>[^-]+)-(?P<platform>[^-]+)\.whl$"
)
_ARCHES = ("x86_64", "aarch64")


def fits(filename: str) -> bool:
    """Returns whether pip in a CPython 3.12 image on glibc Linux may install this wheel."""
    match = _WHEEL.match(filename)
    if match is None:
        return False
    pythons, abi, platforms = match["python"].split("."), match["abi"], match["platform"].split(".")
    if "any" in platforms:
        return any(tag.startswith(("py3", "cp3")) for tag in pythons)
    linux = any(tag.startswith("manylinux") and tag.endswith(_ARCHES) for tag in platforms)
    # A Linux wheel fits as CPython 3.12's own, as a stable-ABI wheel for 3.12 or older, or with no ABI for any
    # Python 3, as Ruff's binary is.
    native = "cp312" in pythons or (abi == "abi3" and any(_abi3_fits(tag) for tag in pythons))
    return linux and (native or (abi == "none" and "py3" in pythons))


def _abi3_fits(tag: str) -> bool:
    match = re.fullmatch(r"cp3(\d+)", tag)
    return match is not None and int(match[1]) <= 12


def pin(spec: str, *, now: dt.datetime, min_age_days: int) -> str:
    """Returns the comment and the requirement line of one name==version.

    Raises:
        SystemExit: If the release has no wheel that fits, is yanked, or holds a wheel younger than the age.
    """
    name, _, version = spec.partition("==")
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = json.load(response)
    if data["info"].get("yanked"):
        raise SystemExit(f"{spec} is yanked.")
    wheels = [item for item in data["urls"] if item["packagetype"] == "bdist_wheel" and fits(item["filename"])]
    if not wheels:
        raise SystemExit(f"{spec} has no wheel for CPython 3.12 on Linux x86_64 or aarch64.")
    newest = max(dt.datetime.fromisoformat(item["upload_time_iso_8601"].replace("Z", "+00:00")) for item in wheels)
    if now - newest < dt.timedelta(days=min_age_days):
        raise SystemExit(f"{spec} has a wheel uploaded on {newest:%Y-%m-%d %H:%M} UTC, under {min_age_days} days.")
    hashes = sorted({item["digests"]["sha256"] for item in wheels})
    uploaded = f"{newest:%Y-%m-%d %H:%M}"
    lines = [f"# {data['info']['name']} {version}: {len(hashes)} wheel(s), the newest uploaded {uploaded} UTC.",
             f"{data['info']['name']}=={version} \\"]
    lines += [f"    --hash=sha256:{value}" + (" \\" if index < len(hashes) - 1 else "")
              for index, value in enumerate(hashes)]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--min-age-days", type=int, default=7)
    parser.add_argument("specs", nargs="+", metavar="NAME==VERSION")
    args = parser.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    for spec in args.specs:
        if "==" not in spec:
            print(f"{spec} names no exact version.", file=sys.stderr)
            return 2
        print(pin(spec, now=now, min_age_days=args.min_age_days))
    return 0


if __name__ == "__main__":
    sys.exit(main())
