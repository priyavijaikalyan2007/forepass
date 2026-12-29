#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0b34de3b-3ee1-469a-9b3e-f2722bc14f32
# Created: 2026

# COMPONENT: npm lock writer
# PURPOSE: Write the package-lock.json of a Node image, with each package at least seven days old (#519).
# FLOW: package.json -> a build stage on the image's own pinned base -> npm install --package-lock-only --before
#       -> package-lock.json beside package.json.
# SECURITY: npm runs as the node user with --ignore-scripts, so no package's script runs. The stage uses the base
#           that the image's Dockerfile pins by digest. The script refuses a lock with a package from another
#           registry or without a SHA-512 integrity hash.

set -Eeuo pipefail

usage()
{
    printf '%s\n' \
        'Usage: scripts/lock_npm_packages.sh <folder> [<cutoff>]' \
        '' \
        'Writes <folder>/package-lock.json from <folder>/package.json. npm takes only the versions published on or' \
        'before the cutoff, which is seven days before now by default, as 2026-12-23T00:00:00Z. Review the diff,' \
        'then commit it.'
}

if [[ $# -lt 1 || $# -gt 2 || "$1" == "--help" ]]; then
    usage
    [[ "${1:-}" == "--help" ]] && exit 0
    exit 1
fi

folder="$(cd -- "$1" && pwd)"
seven_days_ago()
{
    python3 -I -c '
import datetime as d
print(f"{d.datetime.now(d.timezone.utc) - d.timedelta(days=7):%Y-%m-%dT%H:%M:%SZ}")'
}
cutoff="${2:-$(seven_days_ago)}"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
base="$(awk '/^FROM node:[^ ]+@sha256:[0-9a-f]{64}/ { print $2; exit }' "${folder}/Dockerfile")"
if [[ -z "${base}" ]]; then
    printf '%s/Dockerfile pins no node base image by digest.\n' "${folder}" >&2
    exit 1
fi

out="$(mktemp -d)"
trap 'rm -rf -- "${out:?}"' EXIT
printf 'Locking %s on %s, with packages published on or before %s\n' "${folder}" "${base}" "${cutoff}" >&2
"${runtime}" build --output "type=local,dest=${out}" --file - "${folder}" <<DOCKERFILE
FROM ${base} AS lock
USER node
WORKDIR /home/node/lock
COPY --chown=node:node package.json ./
RUN npm install --package-lock-only --ignore-scripts --no-audit --no-fund --omit=dev --before="${cutoff}"
FROM scratch
COPY --from=lock /home/node/lock/package-lock.json /
DOCKERFILE

# The lock must name npm's own registry and a SHA-512 hash for each package.
python3 -I -c '
import json, sys
packages = json.load(open(sys.argv[1], encoding="utf-8"))["packages"]
bad = [name for name, item in packages.items() if name and (
    not item.get("resolved", "").startswith("https://registry.npmjs.org/")
    or not item.get("integrity", "").startswith("sha512-"))]
if bad:
    sys.exit(f"These packages come from another registry or have no SHA-512 hash: {bad}")
print(f"{len(packages) - 1} package(s), each from registry.npmjs.org with a SHA-512 hash.", file=sys.stderr)
' "${out}/package-lock.json"
cp "${out}/package-lock.json" "${folder}/package-lock.json"
printf 'Wrote %s/package-lock.json\n' "${folder}" >&2
