#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 803f6abe-4d2a-4005-90bc-3f5234610fc0
# Created: 2026

# AGENT: Research step 6, Steampipe experiment. Runs the queries in
# steampipe/ on one GCP project as a read-only service account. Steampipe
# publishes no container image, so its release binary runs inside the
# approved python:3.13-slim image. The binary is mounted read-only. Its
# install folder, the embedded database, and the plugin live on tmpfs and
# vanish after the run. The host mints a one-hour token by impersonation.
# The container writes it into the plugin's settings on tmpfs. Works for
# any GCP project and any read-only service account.
#
# The container runs as nobody, 65534. The embedded PostgreSQL refuses root,
# and its initdb fails for a user ID with no entry in /etc/passwd.
#
# The plugin lists Cloud Run in every region and fails on the first region
# that the project may not use. The user therefore lists the regions to read,
# and the script fills them into the queries in place of __REGIONS__.
#
# Usage: phase6-steampipe.sh <steampipe-binary> <project-id> <service-account-email> <regions,comma,separated> <out-folder>

set -euo pipefail

binary="$1"
project="$2"
account="$3"
regions="$4"
out="$5"
queries="$(cd "$(dirname "$0")" && pwd)/steampipe"
image="python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
plugin="gcp@1.15.0"

case "$regions" in
  *[!a-z0-9,-]*|'') echo "regions must be a comma-separated list of GCP region names" >&2; exit 2 ;;
esac
region_list="'$(printf '%s' "$regions" | sed "s/,/','/g")'"

mkdir -p "$out"
log="$out/requests.log"

token_file="$(mktemp)"
trap 'rm -f "$token_file"' EXIT
chmod 600 "$token_file"
printf 'GCP_ACCESS_TOKEN=%s\n' \
  "$(gcloud auth print-access-token --impersonate-service-account="$account" 2>/dev/null </dev/null)" > "$token_file"

# The inner script runs inside the container. Errors from the GCP API are
# not ignored beyond the plugin's own list of "not found" codes.
inner='
set -eu
export HOME=/tmp USER=forepass STEAMPIPE_INSTALL_DIR=/steampipe
export STEAMPIPE_UPDATE_CHECK=false STEAMPIPE_TELEMETRY=none
/opt/steampipe plugin install "$PLUGIN" > /out/plugin-install.log 2>&1
umask 077
printf "connection \"gcp\" {\n  plugin = \"%s\"\n  project = \"%s\"\n  impersonate_access_token = \"%s\"\n}\n" \
  "$PLUGIN" "$PROJECT" "$GCP_ACCESS_TOKEN" > /steampipe/config/gcp.spc
unset GCP_ACCESS_TOKEN
mkdir -p /tmp/queries
for q in /queries/*.sql; do
  sed "s/__REGIONS__/$REGIONS/g" "$q" > "/tmp/queries/$(basename "$q")"
done
for q in /tmp/queries/*.sql; do
  name=$(basename "$q" .sql)
  /opt/steampipe query "$q" --output json > "/out/$name.json" 2> "/out/$name.err" || echo "query $name returned $?" >> /out/requests.log
done
/opt/steampipe service stop --force > /dev/null 2>&1 || true
cp /steampipe/plugins/versions.json /out/plugin-versions.json 2>/dev/null || true
cp /steampipe/db/versions.json /out/db-versions.json 2>/dev/null || true
cp -r /steampipe/logs /out/logs 2>/dev/null || true
'

echo "$(date -u +%FT%TZ) start Steampipe for project $project as $account in regions $regions, one-hour token" >> "$log"
docker run --rm --init \
  --user 65534:65534 \
  --cap-drop=ALL \
  --security-opt no-new-privileges \
  --read-only \
  --tmpfs /tmp:size=256m,mode=1777 \
  --tmpfs /steampipe:exec,size=1g,uid=65534,gid=65534,mode=0700 \
  --env-file "$token_file" \
  -e PROJECT="$project" \
  -e PLUGIN="$plugin" \
  -e REGIONS="$region_list" \
  -v "$binary":/opt/steampipe:ro \
  -v "$queries":/queries:ro \
  -v "$out":/out \
  "$image" sh -c "$inner" \
  > "$out/steampipe.log" 2>&1 || echo "Steampipe returned $? for $project" >> "$log"
echo "$(date -u +%FT%TZ) end Steampipe for project $project" >> "$log"
