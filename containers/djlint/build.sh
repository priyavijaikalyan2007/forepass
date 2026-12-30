#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 3936df3e-aa0b-4c57-8a4e-006fa2ae657c
# Created: 2026

# COMPONENT: djLint image build
# PURPOSE: Build the self-built djLint image that ForePass runs.
# SECURITY: Builds from a pinned base image and pinned package versions.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"

tag="forepass/djlint:1.54.8"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
# The label records the hash of this folder, so a run can tell an image that lags its folder (#520).
context="$("${PYTHON:-python3}" -I "${here}/../build_context.py" "${here}")"
"${runtime}" build --label "org.forepass.build-context=${context}" --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
