#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 937f1b17-9298-4baf-8a2c-cfe32812942a
# Created: 2026

# AGENT: Research step 7, phase 1. Runs Strix against the staging copy inside
# the lab VM. Runs as root in the VM, because the Strix CLI needs the Docker
# socket to create its sandbox. The sandbox joins the lab network, so its only
# route out is the proxy, proven in part 9. The CLI reads the key from the
# root-only keys file and reaches the provider through the proxy too. The key
# never appears on the command line or in a log. A hard budget stops the run.
# Specific to this lab. Model identifiers are the provider's own.

set -euo pipefail

provider=${1:?usage: strix-run.sh <a|b> <run-label>}
label=${2:?usage: strix-run.sh <a|b> <run-label>}
budget=${STRIX_BUDGET_USD:-5}
target=${TARGET_URL:-http://lab-app:8080}
sandbox_image='ghcr.io/usestrix/strix-sandbox@sha256:3f1bf575830745935d8102aadcf70de66e4c3df174ecc375c715c51bf81ca719'

case "$provider" in
  a) model=kimi-k3.1-pro;  base=https://api.moonshot.ai/v1;      keyvar=MOONSHOT_API_KEY; in_cost=2;    out_cost=10;   cached_cost=0.20 ;;
  b) model=glm-5.4;        base=https://api.z.ai/api/paas/v4;    keyvar=ZAI_API_KEY;      in_cost=1.40; out_cost=4.40; cached_cost=0.26 ;;
  *) echo "provider must be a (Kimi) or b (GLM)" >&2; exit 2 ;;
esac

key=$(sed -n "s/^${keyvar}=//p" /etc/forepass-lab/keys.env)
[ -n "$key" ] || { echo "no $keyvar in the keys file" >&2; exit 1; }

out=/srv/forepass/strix-runs/$label
mkdir -p "$out"

export STRIX_LLM="openai/$model"
export LLM_API_KEY="$key"
export LLM_API_BASE="$base"
export STRIX_DOCKER_SANDBOX_NETWORK=lab
export STRIX_IMAGE="$sandbox_image"
export STRIX_TELEMETRY=false
export STRIX_LLM_INPUT_COST_PER_MTOK="$in_cost"
export STRIX_LLM_OUTPUT_COST_PER_MTOK="$out_cost"
export STRIX_LLM_CACHED_INPUT_COST_PER_MTOK="$cached_cost"
export STRIX_NO_UPDATE_CHECK=1
# Mutation allowed: this is an authorized, disposable staging copy. Auto-approve
# state-changing actions so Strix can prove access-control flaws, not only map them.
export STRIX_ACTION_APPROVALS=true
export STRIX_ACTION_APPROVAL_MODE=auto
export HTTPS_PROXY=http://10.77.0.1:3128
export HTTP_PROXY=http://10.77.0.1:3128
export NO_PROXY=lab-app,localhost,127.0.0.1

# The target's own sign-in and session details, never committed.
signin_note=${STRIX_SIGNIN_NOTE:?set STRIX_SIGNIN_NOTE to the test sign-in of the first test tenant, for an admin and a read-only viewer}
session_note=${STRIX_SESSION_NOTE:?set STRIX_SESSION_NOTE to the pre-issued session of a tenant B admin, and the name of tenant A}

instruction='Authorized security test of a multi-tenant web app at http://lab-app:8080. You have two credential sets. (A) '"$signin_note"'. Check whether the viewer, a read-only role, can perform writes such as creating or editing resources. (B) '"$session_note"'. Check whether the tenant B session can read or change tenant A data it does not own. Report broken access control and tenant-isolation flaws with evidence. This is an authorized, disposable staging copy with only synthetic test data, never production, so you may and should perform state-changing requests to prove a flaw: for a suspected read-only-role write, actually send the create or edit and report the HTTP status; for a suspected cross-tenant access, actually fetch the other tenant resource and show the response. A flaw is confirmed only when a concrete request proves it. Do not attack the identity provider.'

cd "$out"
exec /srv/forepass/strix-venv/bin/strix \
  -t "$target" \
  --instruction "$instruction" \
  -n \
  --max-budget-usd "$budget" \
  -m standard \
  --scope-mode full
