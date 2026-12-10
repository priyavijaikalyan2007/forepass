#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: cf1e5632-67ba-4920-8922-acd1d12ebfba
# Created: 2026

# AGENT: Research step 5. Installs graphify and everystate, then maps one
# read-only copy of a target with graphify and the marker index. Only the
# phase "setup" has network access. Every container runs as a user that is
# not root.
#
# Usage: run.sh setup <work-folder>
#        run.sh map <target-copy> <work-folder> <name>

set -euo pipefail

py="python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
node="node@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f"
scripts="$(cd "$(dirname "$0")/../../../scripts" && pwd)"

run() {
  local network="$1"
  shift
  docker run --rm --init --user 65534:65534 --cap-drop=ALL \
    --security-opt no-new-privileges --read-only \
    --tmpfs /tmp:exec,size=2g,mode=1777 --network "$network" -e HOME=/tmp "$@"
}

case "$1" in
  setup)
    work="$2"
    mkdir -p "$work/everystate"
    run bridge -v "$work":/work "$py" sh -c '
      python -m venv /work/venv
      /work/venv/bin/pip install --quiet --only-binary=:all: \
        --uploaded-prior-to 2026-12-02T00:00:00Z graphifyy==0.9.124
      /work/venv/bin/pip freeze > /work/graphify-freeze.txt'
    run bridge -e npm_config_cache=/tmp/npm-cache -v "$work/everystate":/tools "$node" \
      sh -c 'cd /tools && npm init -y >/dev/null && npm install --ignore-scripts --save-exact everystate@0.4.6'
    ;;
  map)
    target="$2"; work="$3"; name="$4"
    mkdir -p "$work/out-$name" "$work/idx-$name"
    # GRAPHIFY_BACKEND=none keeps graphify from choosing an LLM by itself.
    run none -e GRAPHIFY_BACKEND=none -e GRAPHIFY_OUT=/out \
      -v "$target":/src:ro -v "$work/venv":/work/venv:ro -v "$work/out-$name":/out \
      -w /src "$py" /work/venv/bin/graphify extract . --code-only
    run none -e _REPO_INDEX_ROOT=/src -e _REPO_INDEX_DIR=/out \
      -v "$target":/src:ro -v "$scripts":/scripts:ro -v "$work/idx-$name":/out \
      "$py" python /scripts/repo-index.py build
    ;;
esac
