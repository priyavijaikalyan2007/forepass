#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a3833041-065c-4da4-a6a8-a21e38bd44a6
# Created: 2026

# COMPONENT: java-build image build
# PURPOSE: Build the self-built image of ForePass's own Java build: Temurin 17, 21, and 25, with Apache Maven and git.
# SECURITY: The base is pinned by digest. Maven is checked by SHA-512 and by its PGP signature.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/java-build:3.10.3-jdk17-jdk25"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
# The label records the hash of this folder, so a run can tell an image that lags its folder (#520).
context="$("${PYTHON:-python3}" -I "${here}/../build_context.py" "${here}")"
"${runtime}" build --label "org.forepass.build-context=${context}" --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
