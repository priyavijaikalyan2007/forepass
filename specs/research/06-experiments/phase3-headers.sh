#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: dd471895-fd9b-4498-8705-ac440397056e
# Created: 2026

# AGENT: Research step 6, phase 3. Runs ZAP's spider and passive rules on
# each host in scope, one host at a time, without a login. The spider sends
# GET requests only. It submits no form and skips paths that look like
# logout or delete. No active rule runs. Works for any list of hosts.
# ZAP runs as the image's own user, 1000, with its home copied to a tmpfs,
# because the root file system is read-only.
#
# Usage: phase3-headers.sh <out-folder> <minutes-per-host> <host> [<host> ...]

set -euo pipefail

out="$1"
minutes="$2"
shift 2
image="ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"

mkdir -p "$out"
log="$out/requests.log"

for host in "$@"; do
  plan="$out/$host.plan.yaml"
  escaped="${host//./\\\\.}"
  cat > "$plan" <<EOF
env:
  contexts:
    - name: target
      urls: ["https://$host/"]
      includePaths: ["https://$escaped(/.*)?"]
      excludePaths: ["(?i).*(logout|log-out|signout|sign-out|delete|remove|destroy|revoke).*"]
  parameters:
    failOnError: true
    progressToStdout: true
jobs:
  - type: passiveScan-config
    parameters:
      scanOnlyInScope: true
      maxAlertsPerRule: 20
  - type: spider
    parameters:
      context: target
      maxDuration: $minutes
      threadCount: 2
      processForm: false
      postForm: false
      parseRobotsTxt: true
      parseSitemapXml: true
  - type: passiveScan-wait
    parameters:
      maxDuration: 5
  - type: report
    parameters:
      template: traditional-json
      reportDir: /out
      reportFile: $host.zap.json
  - type: report
    parameters:
      template: traditional-md
      reportDir: /out
      reportFile: $host.zap.md
EOF
  echo "$(date -u +%FT%TZ) start ZAP spider and passive rules for https://$host/" >> "$log"
  docker run --rm --init \
    --user 1000:1000 \
    --cap-drop=ALL \
    --security-opt no-new-privileges \
    --read-only \
    --tmpfs /tmp:exec,size=1g,mode=1777 \
    -v "$out":/out \
    "$image" sh -c 'cp -r /home/zap/.ZAP /tmp/zaphome && zap.sh -cmd -silent -dir /tmp/zaphome -autorun "/out/$1.plan.yaml"' _ "$host" \
    > "$out/$host.zap.log" 2>&1 || echo "ZAP returned $? for $host" >> "$log"
  echo "$(date -u +%FT%TZ) end ZAP for $host" >> "$log"
done
