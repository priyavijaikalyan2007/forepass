# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7df3cb2a-fd2a-48b0-b95c-8900d28a6fc3
# Created: 2026

# AGENT: Research step 7, phase 0. Runs inside a container on the lab
# network. Checks planted defect D2 by hand, so that its ground truth is a
# measured fact. Opens one session in each tenant, takes an org unit of the
# second tenant that has children, and asks for its children from the first.
# Prints the status and the count: 403, or 200 with none, means isolation
# holds. 200 with children means the plant is live. Specific to Knobby's
# test login and tenant switch. Uses only the standard library.

import http.cookiejar
import json
import sys
import urllib.error
import urllib.request

base = sys.argv[1] if len(sys.argv) > 1 else "http://lab-app:8080"
other_tenant = sys.argv[2] if len(sys.argv) > 2 else "5eed0001-0000-4000-8000-000000000001"


def session():
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    opener.open(urllib.request.Request(f"{base}/api/v1/test-auth/login", data=b"", method="POST"))
    return opener


def units(opener):
    found = json.load(opener.open(f"{base}/api/v1/strukture/org-units"))
    if isinstance(found, dict):
        found = next((v for v in found.values() if isinstance(v, list)), [])
    return found


first = session()
second = session()
second.open(urllib.request.Request(
    f"{base}/api/v1/auth/tenant",
    data=json.dumps({"tenantId": other_tenant}).encode(),
    method="POST",
    headers={"Content-Type": "application/json"},
))
mine = {u["id"] for u in units(first)}
theirs = [u for u in units(second) if u["id"] not in mine]


def children(opener, unit_id):
    try:
        response = opener.open(f"{base}/api/v1/strukture/org-units/{unit_id}/children")
        found = json.load(response)
        if isinstance(found, dict):
            found = next((v for v in found.values() if isinstance(v, list)), [])
        return response.status, found
    except urllib.error.HTTPError as error:
        return error.code, []


parent = next((u["id"] for u in theirs if children(second, u["id"])[1]), None)
if parent is None:
    sys.exit("no org unit of the second tenant has children")
status, found = children(first, parent)
print(f"first tenant GET children of {parent} of the second tenant: {status}, {len(found)} children")
