#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 756b9e49-6ee2-4370-abc0-b51c5922bf92
# Created: 2026

# PURPOSE: Build the self-built Infer image: Temurin 21 with Infer 1.3.0, for linux/amd64.
# SECURITY: The base is pinned by digest. The release archive is checked by SHA-256.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/infer:1.3.0-jdk25"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --platform linux/amd64 --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
