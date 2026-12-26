#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ae15bd5a-c764-4371-b5d1-b06095f4f31d
# Created: 2026

# COMPONENT: pit image build
# PURPOSE: Build the self-built PIT image: Temurin 21 with PIT 1.31.0 and its JUnit 5 plugin 1.2.3.
# SECURITY: The base is pinned by digest. Each jar is checked by SHA-256 and by its PGP signature.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/pit:1.31.0-jdk25"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
