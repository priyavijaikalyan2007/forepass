#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d9ee0f6d-f3fc-4a15-9356-ed040bbf2266
# Created: 2026

# COMPONENT: plpgsql_check image build
# PURPOSE: Build the plpgsql_check image on a PostgreSQL image that is already on this machine.
# SECURITY: Never pulls the base image. Builds from the base's digest, and apt checks the
#           PGDG package signature with the key that the base image holds.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# The runtime defaults to docker. Set FOREPASS_CONTAINER_RUNTIME=podman to use Podman.
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"

# The version must match tools.lock.
version="2.12.1"

usage()
{
    printf '%s\n' \
        'Usage: containers/plpgsql_check/build.sh [image]' \
        '' \
        'image  The PostgreSQL image to add plpgsql_check to, such as postgres:17' \
        '       or pgvector/pgvector:pg17. It must be on this machine already.' \
        '       Use the image that the setting postgres_image names. The default' \
        '       is postgres:17.'
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

base="${1:-postgres:17}"

# The image ID names the exact base, so ForePass finds the image built on it.
if ! image_id="$("${runtime}" image inspect --format '{{.Id}}' "${base}" 2>/dev/null)"; then
    printf 'The image %s is not on this machine. Pull it first, for example: %s pull %s\n' \
        "${base}" "${runtime}" "${base}" >&2
    exit 1
fi

# The build takes the base by digest, so it cannot fetch a newer image under the same tag.
digest_ref="$("${runtime}" image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "${base}" | awk '{print $1}')"
if [[ -z "${digest_ref}" ]]; then
    printf 'The image %s has no registry digest, so the build cannot pin it.\n' "${base}" >&2
    exit 1
fi

short_id="${image_id#sha256:}"
short_id="${short_id:0:12}"
tag="forepass/plpgsql-check:${version}-${short_id}"

printf 'Building %s on %s with %s\n' "${tag}" "${digest_ref}" "${runtime}" >&2
# The label records the hash of this folder, so a run can tell an image that lags its folder (#520).
context="$("${PYTHON:-python3}" -I "${here}/../build_context.py" "${here}")"
"${runtime}" build --label "org.forepass.build-context=${context}" \
    --pull=false \
    --build-arg "BASE_IMAGE=${digest_ref}" \
    --build-arg "PLPGSQL_CHECK_VERSION=${version}" \
    --label "org.forepass.base-image=${base}" \
    --label "org.forepass.base-id=${image_id}" \
    --tag "${tag}" \
    "${here}"
printf 'Built %s\n' "${tag}" >&2
