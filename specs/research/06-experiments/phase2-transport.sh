#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 629f2fc8-d8a1-4197-94de-0982ca22debc
# Created: 2026

# AGENT: Research step 6, phase 2. Checks the TLS setup of each host in
# scope with testssl.sh, one host at a time and one address for each host.
# It runs as the image's own user, 1000, because the script is in its home.
# It checks protocols, cipher groups, forward secrecy, the server's
# preferences, and the certificate. It leaves out the vulnerability probes
# and the HTTP header check, which phase 3 does. Works for any list of hosts.
#
# Usage: phase2-transport.sh <out-folder> <host> [<host> ...]

set -euo pipefail

out="$1"
shift
image="drwetter/testssl.sh@sha256:4d416222ad11e88e16c715e99ebb159a8f535e2f052dd722099e0a3955202e82"

mkdir -p "$out"
log="$out/requests.log"

for host in "$@"; do
  echo "$(date -u +%FT%TZ) start testssl.sh for $host:443" >> "$log"
  docker run --rm --init \
    --platform linux/amd64 \
    --user 1000:1000 \
    --cap-drop=ALL \
    --security-opt no-new-privileges \
    --read-only \
    --tmpfs /tmp:size=256m,mode=1777 \
    -e HOME=/tmp \
    -v "$out":/out \
    "$image" \
      --quiet --color 0 --warnings batch --ip one \
      --protocols --std --fs --server-preference --server-defaults \
      --jsonfile "/out/$host.json" --logfile "/out/$host.log" \
      "$host:443" > /dev/null || echo "testssl.sh returned $? for $host" >> "$log"
  echo "$(date -u +%FT%TZ) end testssl.sh for $host" >> "$log"
done
