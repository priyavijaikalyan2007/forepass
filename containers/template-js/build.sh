#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 519e3b02-94c9-4d6c-a2bd-ef5a1817a6b5
# Created: 2026

# COMPONENT: template checker (Nunjucks, Handlebars, and EJS) image build
# PURPOSE: Build the self-built template checker (Nunjucks, Handlebars, and EJS) image that ForePass runs.
# SECURITY: Builds from a pinned base image and pinned package versions.

set -Eeuo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"

tag="forepass/template-js:1.0.0"

printf 'Building %s with %s\n' "${tag}" "${runtime}" >&2
"${runtime}" build --tag "${tag}" "${here}"
printf 'Built %s\n' "${tag}" >&2
