#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6e0b5464-881a-4757-937e-81512c3535ef
# Created: 2026

# COMPONENT: spotbugs image build
# PURPOSE: Build the self-built SpotBugs image: Temurin 21 with SpotBugs 4.10.5 and Find Security Bugs 1.14.0.
# SECURITY: The base is pinned by digest. Each download is checked by SHA-256, and the jars by their PGP signatures.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/spotbugs:4.10.5-jdk25"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
