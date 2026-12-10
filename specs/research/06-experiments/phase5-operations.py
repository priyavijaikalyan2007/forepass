# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4ec4852b-5d2e-4c8c-8111-6715a239638d
# Created: 2026

# AGENT: Research step 6, phase 5. Sends each GET operation of an OpenAPI 3
# description to one host, without a token or a cookie, at a fixed rate. It
# fills path and required query parameters with fixed values by type. It
# follows no redirect, and skips operations whose path looks like logout or
# delete. It records the status, type, and size of each answer, and keeps a
# short sample only of answers with status 2xx. It uses only the standard
# library. Works for any target.
#
# Usage: python3 phase5-operations.py <openapi.json> <https://host> <out.jsonl> <requests-per-second>

import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SKIP = re.compile(r"(?i)(logout|log-out|signout|sign-out|delete|remove|destroy|revoke)")
USER_AGENT = "ForePass-research/step6 (owner-approved scan)"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def sample_value(schema):
    schema = schema or {}
    kind = schema.get("type")
    form = schema.get("format")
    if form == "uuid":
        return "00000000-0000-0000-0000-000000000000"
    if kind in ("integer", "number"):
        return "1"
    if kind == "boolean":
        return "true"
    if "enum" in schema and schema["enum"]:
        return str(schema["enum"][0])
    return "forepass"


def build_url(base, path, parameters):
    query = {}
    for p in parameters:
        value = sample_value(p.get("schema"))
        if p.get("in") == "path":
            path = path.replace("{" + p["name"] + "}", urllib.parse.quote(value, safe=""))
        elif p.get("in") == "query" and p.get("required"):
            query[p["name"]] = value
    url = base.rstrip("/") + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url


def main():
    spec = json.load(open(sys.argv[1], encoding="utf-8"))
    base = sys.argv[2]
    out = open(sys.argv[3], "w", encoding="utf-8")
    delay = 1.0 / float(sys.argv[4])
    opener = urllib.request.build_opener(NoRedirect)
    global_security = spec.get("security")

    for path, item in spec.get("paths", {}).items():
        operation = item.get("get")
        if operation is None:
            continue
        record = {"path": path, "operationId": operation.get("operationId"),
                  "declaresSecurity": bool(operation.get("security", global_security))}
        if SKIP.search(path):
            record["skipped"] = "path looks like logout or delete"
            out.write(json.dumps(record) + "\n")
            continue
        parameters = item.get("parameters", []) + operation.get("parameters", [])
        url = build_url(base, path, parameters)
        record["url"] = url
        record["time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            response = opener.open(request, timeout=15)
            status, headers, body = response.status, response.headers, response.read(65536)
        except urllib.error.HTTPError as error:
            status, headers, body = error.code, error.headers, error.read(65536)
        except Exception as error:
            status, headers, body = None, {}, b""
            record["error"] = type(error).__name__
        record["status"] = status
        record["contentType"] = headers.get("Content-Type") if headers else None
        record["location"] = headers.get("Location") if headers else None
        record["bytes"] = len(body)
        record["sha256"] = hashlib.sha256(body).hexdigest()
        if status is not None and 200 <= status < 300:
            record["sample"] = body[:300].decode("utf-8", errors="replace")
        out.write(json.dumps(record) + "\n")
        out.flush()
        time.sleep(delay)


if __name__ == "__main__":
    main()
