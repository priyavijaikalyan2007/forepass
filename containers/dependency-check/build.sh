#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 522a12d3-a717-4cae-aa0f-8e3bcc5308d7
# Created: 2026

# COMPONENT: Dependency-Check image build
# PURPOSE: Build the self-built Dependency-Check image: Temurin 21 with the Dependency-Check 13.1.0 CLI release.
# SECURITY: The base is pinned by digest. The release zip is checked by SHA-256.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/dependency-check:13.1.0"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
