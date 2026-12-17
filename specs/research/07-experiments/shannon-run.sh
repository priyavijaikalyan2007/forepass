#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a2f5598c-9ca4-45d1-8fb2-692c331fa157
# Created: 2026

# AGENT: Research step 7. Runs Shannon against the staging copy inside the lab
# VM, as root in the VM for the Docker socket. Shannon has two containers: a
# Temporal dev server and a worker. ForePass starts both itself, not Shannon's
# CLI. The worker's image starts as root and drops to the user pentest, uid
# 1001, through su, which needs only SETUID and SETGID, so the container holds
# those and drops the rest. The worker joins an internal network for Temporal
# and the lab network for the target and the proxy. It mounts the source copy
# read-only. The provider key comes from the root keys file and the model
# traffic goes through the proxy. Shannon has no dollar budget, so the run is
# bounded by a time limit and watched. Specific to this lab.

set -euo pipefail

label=${1:?usage: shannon-run.sh <run-label>}
model=${SHANNON_MODEL:-openai:glm-5.4}
base=${SHANNON_BASE:-https://api.z.ai/api/paas/v4}
keyvar=${SHANNON_KEYVAR:-ZAI_API_KEY}
target=${TARGET_URL:-http://lab-app:8080}
timeout_hours=${SHANNON_AGENT_TIMEOUT_HOURS:-1}
worker_image='keygraph/shannon@sha256:9b69721768ebbb5022a371c1fca4f16b67e822385d2deb639c8f30efb7774704'
temporal_image='temporalio/temporal@sha256:b228dadf9cdb6c7c02a1394b89dd76f827aac9760e458fce42f0899a10141225'

key=$(sed -n "s/^${keyvar}=//p" /etc/forepass-lab/keys.env)
[ -n "$key" ] || { echo "no $keyvar in the keys file" >&2; exit 1; }

docker network inspect shannon-infra >/dev/null 2>&1 || docker network create --internal shannon-infra >/dev/null
if [ "$(docker inspect -f '{{.State.Running}}' shannon-temporal 2>/dev/null)" != "true" ]; then
  docker rm -f shannon-temporal >/dev/null 2>&1 || true
  docker run -d --name shannon-temporal --network shannon-infra \
    --cap-drop=ALL --security-opt no-new-privileges \
    -v shannon-temporal-data:/home/temporal "$temporal_image" \
    server start-dev --db-filename /home/temporal/temporal.db --ip 0.0.0.0 >/dev/null
  until grep -q SERVING < <(docker exec shannon-temporal temporal operator cluster health --address localhost:7233 2>/dev/null); do sleep 2; done
fi

out=/srv/forepass/shannon-runs/$label
mkdir -p "$out/workspaces"
chown -R 1001:1001 "$out/workspaces"

docker rm -f shannon-worker >/dev/null 2>&1 || true
# Shannon declares seccomp=unconfined and a 2 GiB shared-memory segment: its
# Temporal workflow isolate and its browser need syscalls the default seccomp
# profile blocks. The lab VM is the boundary (effect E6). All capabilities are
# still dropped, with only SETUID and SETGID added for the user drop.
docker run -d --name shannon-worker --network shannon-infra \
  --cap-drop=ALL --cap-add SETUID --cap-add SETGID --security-opt seccomp=unconfined --shm-size 2gb \
  -e TEMPORAL_ADDRESS=shannon-temporal:7233 \
  -e SHANNON_AI_MODEL="$model" \
  -e SHANNON_AI_BASE_URL="$base" \
  -e SHANNON_AI_API_KEY="$key" \
  -e SHANNON_AGENT_TIMEOUT_HOURS="$timeout_hours" \
  -e HTTPS_PROXY=http://10.77.0.1:3128 -e HTTP_PROXY=http://10.77.0.1:3128 \
  -e NO_PROXY=shannon-temporal,lab-app,localhost,127.0.0.1 \
  -v /srv/forepass/src:/target:ro \
  -v "$out":/out \
  -v "$out/workspaces":/app/workspaces \
  ${CONFIG_FILE:+-v "$CONFIG_FILE":/config.yaml:ro} \
  "$worker_image" \
  node apps/worker/dist/temporal/worker.js "$target" /target --task-queue "fp-$label" --workspace "$label" ${PIPELINE_TESTING:+--pipeline-testing} ${CONFIG_FILE:+--config /config.yaml} >/dev/null
docker network connect lab shannon-worker
echo "shannon-worker started for $label; follow with: docker logs -f shannon-worker"
