#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 09bfbb3b-cf3f-4868-baa1-1a7f699a6431
# Created: 2026

# COMPONENT: velocity image build
# PURPOSE: Build the self-built image of the ForePass Velocity parse: Temurin 21 with Velocity 2.5.
# SECURITY: The base is pinned by digest. Each jar is checked by SHA-256 and by its PGP signature.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/velocity:2.5"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
