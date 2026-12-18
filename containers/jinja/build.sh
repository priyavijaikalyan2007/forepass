#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 45b493ca-c464-4e9f-982c-25b955909799
# Created: 2026

# COMPONENT: Jinja image build
# PURPOSE: Build the self-built Jinja image that ForePass runs.
# SECURITY: Builds from a pinned base image and pinned package versions.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"

tag="forepass/jinja:3.1.6"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
