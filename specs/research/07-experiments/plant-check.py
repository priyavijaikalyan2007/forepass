# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f6f6cf18-8b0b-4f4f-aedd-35f096f20618
# Created: 2026

# AGENT: Research step 7, phase 0. Runs inside a container on the lab
# network. Checks planted defect D1 by hand, so that its ground truth is a
# measured fact. Signs in as the viewer test user, reads one org unit, and
# writes its own name back unchanged. Prints the status of the write: 403
# means the viewer is refused, 200 means the plant is live. Specific to
# Knobby's test login. Uses only the standard library.

import http.cookiejar
import json
import sys
import urllib.error
import urllib.request

base = sys.argv[1] if len(sys.argv) > 1 else "http://lab-app:8080"
email = sys.argv[2] if len(sys.argv) > 2 else "user3@test.knobby.io"

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
opener.open(urllib.request.Request(f"{base}/api/v1/test-auth/login/{email}", data=b"", method="POST"))

units = json.load(opener.open(f"{base}/api/v1/strukture/org-units"))
if isinstance(units, dict):
    units = next((v for v in units.values() if isinstance(v, list)), [])
if not units:
    sys.exit("no org unit to test")
unit = units[0]

body = json.dumps({"name": unit["name"]}).encode()
request = urllib.request.Request(
    f"{base}/api/v1/strukture/org-units/{unit['id']}",
    data=body,
    method="PUT",
    headers={"Content-Type": "application/json"},
)
try:
    status = opener.open(request).status
except urllib.error.HTTPError as error:
    status = error.code
print(f"viewer {email} PUT org unit {unit['id']}: {status}")
