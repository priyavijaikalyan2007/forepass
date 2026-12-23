#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: cdeb2264-a91f-450c-bff1-39de2d00d25d
# Created: 2026

# COMPONENT: osv-scanner image build
# PURPOSE: Build the self-built osv-scanner image: Temurin 21 with the osv-scanner 2.7.1 release binary.
# SECURITY: The base is pinned by digest. The binary is checked by SHA-256.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/osv-scanner:2.7.1"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
