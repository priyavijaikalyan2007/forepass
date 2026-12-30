#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f8c9dd7e-1a1e-4de0-9cc7-679b233b4bda
# Created: 2026

# COMPONENT: compose image build
# PURPOSE: Build the self-built Docker Compose image that ForePass runs.
# SECURITY: Builds from a pinned base image and a release binary pinned by checksum.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# The runtime defaults to docker. Set FOREPASS_CONTAINER_RUNTIME=podman to use Podman.
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"

# The tag must match the source in tools.lock.
tag="forepass/compose:5.8.1"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
# The label records the hash of this folder, so a run can tell an image that lags its folder (#520).
context="$("${PYTHON:-python3}" -I "${here}/../build_context.py" "${here}")"
"${runtime}" build --label "org.forepass.build-context=${context}" --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
