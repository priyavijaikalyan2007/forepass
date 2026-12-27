#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0b07880f-5319-4123-b547-36b60349e56c
# Created: 2026

# COMPONENT: archunit image build
# PURPOSE: Build the self-built image of ForePass's ArchUnit reader: Temurin 21 with ArchUnit 1.5.1.
# SECURITY: The base is pinned by digest. Each jar is checked by SHA-256 and by its PGP signature.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/archunit:1.5.1"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
