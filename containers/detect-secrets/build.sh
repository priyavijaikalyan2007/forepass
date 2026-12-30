#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7fb332b3-224b-43ee-b1c4-d13d38a99d8f
# Created: 2026

# COMPONENT: detect-secrets image build
# PURPOSE: Build the self-built detect-secrets image that ForePass runs.
# SECURITY: Builds from a pinned base image and a pinned tool version.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# The runtime defaults to docker. Set FOREPASS_CONTAINER_RUNTIME=podman to use Podman.
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"

# The tag must match the source in tools.lock.
tag="forepass/detect-secrets:1.5.0"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
# The label records the hash of this folder, so a run can tell an image that lags its folder (#520).
context="$("${PYTHON:-python3}" -I "${here}/../build_context.py" "${here}")"
"${runtime}" build --label "org.forepass.build-context=${context}" --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
