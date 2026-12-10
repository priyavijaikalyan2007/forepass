# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f8816d02-3d0d-4ced-8d3f-f0219db18a22
# Created: 2026

# AGENT: Research step 6, phase 4. Selects the Nuclei templates that the
# read-only profile permits, from a checkout of nuclei-templates. A template
# is kept only when it sends plain GET requests to the target and nothing
# else: no other method, no payload lists, no fuzzing, no out-of-band
# callback, no request to another host, and no intrusive tag. The rules read
# lines, not YAML, so they need only the standard library. They err on the
# side of leaving a template out. Works for any target.
#
# Usage: python3 phase4-select-templates.py <templates-root> <out-list>

import re
import sys
from collections import Counter
from pathlib import Path

FOLDERS = ["http/exposures", "http/exposed-panels", "http/misconfiguration"]

REJECT_PATTERNS = {
    "method other than GET": re.compile(r"^\s*method:\s*(?!GET\b)\w+", re.M),
    "raw request other than GET": re.compile(r"^\s*(\|\s*)?(POST|PUT|PATCH|DELETE|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP/", re.M),
    "payload list": re.compile(r"^\s*payloads:", re.M),
    "fuzzing": re.compile(r"^\s*fuzzing:", re.M),
    "attack mode": re.compile(r"^\s*attack:", re.M),
    "out-of-band callback": re.compile(r"interactsh", re.I),
    "request to another host": re.compile(r"^\s*self-contained:\s*true", re.M),
    "other protocol": re.compile(r"^(headless|code|javascript|network|tcp|dns|ssl|websocket|file):", re.M),
    "flow script": re.compile(r"^flow:", re.M),
    "request body": re.compile(r"^\s*body:", re.M),
}

REJECT_TAGS = {"intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force",
               "default-login", "oast", "sqli", "xss", "rce", "lfi", "ssrf"}

TAGS_LINE = re.compile(r"^\s*tags:\s*(.+)$", re.M)


def reasons(text):
    found = [name for name, pattern in REJECT_PATTERNS.items() if pattern.search(text)]
    match = TAGS_LINE.search(text)
    if match:
        tags = {t.strip().lower() for t in match.group(1).split(",")}
        if tags & REJECT_TAGS:
            found.append("intrusive tag")
    if not re.search(r"^(http|requests):", text, re.M):
        found.append("no HTTP section")
    return found


def main():
    root = Path(sys.argv[1])
    out = Path(sys.argv[2])
    kept = []
    rejected = Counter()
    for folder in FOLDERS:
        for path in sorted((root / folder).rglob("*.yaml")):
            why = reasons(path.read_text(encoding="utf-8", errors="replace"))
            if why:
                rejected[why[0]] += 1
            else:
                kept.append(path.relative_to(root).as_posix())
    out.write_text("\n".join(kept) + "\n", encoding="utf-8")
    print(f"kept {len(kept)}")
    for folder in FOLDERS:
        print(f"  {folder}: {sum(1 for k in kept if k.startswith(folder + '/'))}")
    print(f"left out {sum(rejected.values())}")
    for name, count in rejected.most_common():
        print(f"  {name}: {count}")


if __name__ == "__main__":
    main()
