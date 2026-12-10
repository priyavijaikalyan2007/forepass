#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 76db32ea-609a-496d-aadf-946f3a4159cc
# Created: 2026

# AGENT: Research step 6, phase 1. Lists the names under one domain from
# passive public sources, then resolves each name through public DNS
# resolvers. No request reaches a host of the domain. Works for any domain.
# Writes a log of each batch with its start and end time in UTC.
#
# Usage: phase1-discovery.sh <domain> <out-folder>

set -euo pipefail

domain="$1"
out="$2"
image="projectdiscovery/subfinder@sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf"

mkdir -p "$out"
log="$out/requests.log"

run() {
  docker run --rm --init \
    --user 65534:65534 \
    --cap-drop=ALL \
    --security-opt no-new-privileges \
    --read-only \
    --tmpfs /tmp:size=64m,mode=1777 \
    -e HOME=/tmp \
    -v "$out":/out \
    "$image" -duc -silent "$@"
}

echo "$(date -u +%FT%TZ) start passive sources for $domain" >> "$log"
run -d "$domain" -all -cs -max-time 5 -oJ -o /out/passive.jsonl
echo "$(date -u +%FT%TZ) end passive sources" >> "$log"

echo "$(date -u +%FT%TZ) start DNS resolution through public resolvers" >> "$log"
run -d "$domain" -all -nW -oI -max-time 5 -oJ -o /out/resolved.jsonl
echo "$(date -u +%FT%TZ) end DNS resolution" >> "$log"
