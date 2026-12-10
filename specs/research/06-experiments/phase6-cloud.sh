#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 56b963ac-4970-48df-8dca-bf288fd0adbc
# Created: 2026

# AGENT: Research step 6, phase 6. Runs Prowler's GCP checks on one project
# as a read-only service account. The host mints a one-hour access token for
# that account by impersonation. The container receives only that token,
# never the user's own credentials or a key file. Works for any GCP project
# and any read-only service account.
#
# Usage: phase6-cloud.sh <project-id> <service-account-email> <out-folder>

set -euo pipefail

project="$1"
account="$2"
out="$3"
image="prowlercloud/prowler@sha256:33c2e70cd610aa02d74df35f1db22f9e1f92d2a457599f01423e7ecd965a16dc"

mkdir -p "$out"
log="$out/requests.log"

token_file="$(mktemp)"
trap 'rm -f "$token_file"' EXIT
chmod 600 "$token_file"
printf 'CLOUDSDK_AUTH_ACCESS_TOKEN=%s\n' \
  "$(gcloud auth print-access-token --impersonate-service-account="$account" 2>/dev/null)" > "$token_file"

echo "$(date -u +%FT%TZ) start Prowler GCP for project $project as $account, one-hour token" >> "$log"
docker run --rm --init \
  --user 1000:1000 \
  --cap-drop=ALL \
  --security-opt no-new-privileges \
  --read-only \
  --tmpfs /tmp:size=512m,mode=1777 \
  --tmpfs /home/prowler/.cache:size=64m,uid=1000,gid=1000 \
  --env-file "$token_file" \
  -e GOOGLE_CLOUD_PROJECT="$project" \
  -v "$out":/out \
  "$image" gcp --project-id "$project" \
    --output-formats json-ocsf csv \
    --output-directory /out --output-filename "prowler-$project" \
    --no-banner \
  > "$out/prowler.log" 2>&1 || echo "Prowler returned $? for $project" >> "$log"
echo "$(date -u +%FT%TZ) end Prowler GCP for project $project" >> "$log"
