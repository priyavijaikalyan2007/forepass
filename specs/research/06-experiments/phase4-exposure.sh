#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9a03ed46-b704-4152-a08d-481c19dcc688
# Created: 2026

# AGENT: Research step 6, phase 4. Runs the Nuclei templates that
# phase4-select-templates.py selected on each host in scope, one host at a
# time, at 2 requests each second with one connection. Out-of-band callbacks
# are off, and requests are not retried. Works for any list of hosts.
#
# Usage: phase4-exposure.sh <templates-root> <template-list> <out-folder> <host> [<host> ...]

set -euo pipefail

templates="$1"
list="$2"
out="$3"
shift 3
image="projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"

mkdir -p "$out"
log="$out/requests.log"

for host in "$@"; do
  echo "$(date -u +%FT%TZ) start Nuclei for https://$host/" >> "$log"
  docker run --rm --init \
    --user 65534:65534 \
    --cap-drop=ALL \
    --security-opt no-new-privileges \
    --read-only \
    --tmpfs /tmp:size=512m,mode=1777 \
    -e HOME=/tmp \
    -v "$templates":/templates:ro \
    -v "$list":/list.txt:ro \
    -v "$out":/out \
    -w /templates \
    "$image" -duc -ni -silent \
      -t /list.txt -u "https://$host/" \
      -rl 2 -c 1 -bs 1 -retries 0 -timeout 10 \
      -H "User-Agent: ForePass-research/step6 (owner-approved scan)" \
      -stats -sj -si 300 \
      -jsonl -o "/out/$host.jsonl" \
      > "$out/$host.nuclei.log" 2>&1 || echo "Nuclei returned $? for $host" >> "$log"
  echo "$(date -u +%FT%TZ) end Nuclei for $host" >> "$log"
done
