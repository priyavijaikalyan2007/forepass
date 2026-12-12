#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0859cb5e-a9ee-4390-86fe-1023a20cda56
# Created: 2026

# COMPONENT: opengrep image build
# PURPOSE: Build the self-built Opengrep image that ForePass runs.
# SECURITY: Downloads the pinned binary and verifies its checksum at build time.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"
tag="forepass/opengrep:2.1.0"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
