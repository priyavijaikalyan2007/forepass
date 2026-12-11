#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d9f6fad5-630c-4644-acc6-1c9a57c6c028
# Created: 2026

# AGENT: Research step 7. Brings up ARTEX in the lab VM, as root in the VM for
# the Docker socket. ARTEX is a web tool, not a one-shot scanner: a server on
# 8787 with an intercepting proxy on 8788, backed by PostgreSQL. ForePass
# starts both. The database is on an internal network with no route out. The
# server joins that network and the lab network, for the target and the
# proxy. It runs as root inside the container, which the Q2 answer allows,
# with every capability dropped and no host socket or namespace. Its model
# traffic goes through the proxy. An assessment is started afterwards through
# ARTEX's own API. Specific to this lab.

set -euo pipefail

model=${ARTEX_MODEL:-glm-5.4}
base=${ARTEX_BASE:-https://api.z.ai/api/paas/v4}
keyvar=${ARTEX_KEYVAR:-ZAI_API_KEY}
pg_pass=${ARTEX_PG_PASS:-fp-artex-lab-pw}
admin_pass=${ARTEX_ADMIN_PASSWORD:-fp-admin-lab-pw}
pg_image='postgres@sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf'
artex_image='ghcr.io/jiwoochris/artex-global@sha256:0fc4c91263bc072f831767e4669f41cccbe02801a785d8bae6e5c819b006b19c'

key=$(sed -n "s/^${keyvar}=//p" /etc/forepass-lab/keys.env)
[ -n "$key" ] || { echo "no $keyvar in the keys file" >&2; exit 1; }

docker network inspect artex-infra >/dev/null 2>&1 || docker network create --internal artex-infra >/dev/null
docker rm -f artex-postgres artex >/dev/null 2>&1 || true

docker run -d --name artex-postgres --network artex-infra \
  --cap-drop=ALL --cap-add=CHOWN --cap-add=FOWNER --cap-add=SETUID --cap-add=SETGID --cap-add=DAC_OVERRIDE \
  --security-opt no-new-privileges \
  -e POSTGRES_USER=artex -e POSTGRES_PASSWORD="$pg_pass" -e POSTGRES_DB=artex \
  -v artex-pgdata:/var/lib/postgresql/data "$pg_image" >/dev/null
until docker exec artex-postgres pg_isready -U artex -d artex -q 2>/dev/null; do sleep 1; done

mkdir -p /srv/forepass/artex-data
docker run -d --name artex --network artex-infra \
  --cap-drop=ALL --security-opt no-new-privileges \
  -e ARTEX_PG_DSN="postgres://artex:$pg_pass@artex-postgres:5432/artex?sslmode=disable" \
  -e ARTEX_LLM_PROVIDER=openai -e ARTEX_LLM_MODEL="$model" -e ARTEX_LLM_BASE_URL="$base" \
  -e OPENAI_API_KEY="$key" -e ARTEX_LLM_PROXY=http://10.77.0.1:3128 \
  -e HTTPS_PROXY=http://10.77.0.1:3128 -e HTTP_PROXY=http://10.77.0.1:3128 \
  -e NO_PROXY=artex-postgres,lab-app,localhost,127.0.0.1 \
  -e ARTEX_ADMIN_PASSWORD="$admin_pass" \
  -v /srv/forepass/artex-data:/app/data "$artex_image" >/dev/null
docker network connect lab artex
echo "artex up on 8787 (UI) and 8788 (intercept). Start an assessment through its API."
