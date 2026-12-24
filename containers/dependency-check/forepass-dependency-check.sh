#!/bin/sh
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b2b90cc9-b388-4ddd-8db2-46ce9a3b8675
# Created: 2026

# COMPONENT: Dependency-Check entry point
# PURPOSE: Run Dependency-Check, and hand it the NVD API key, when one is set, through a file on /tmp.
# SECURITY: Dependency-Check reads its key only from an option or a properties file. An option would show the key in
#   the process list, so the key goes into a file that only this user can read, on the temporary file system of the
#   container. Nothing writes the key to the host.

set -eu

launcher=/opt/dependency-check/bin/dependency-check.sh

if [ -n "${NVD_API_KEY:-}" ]; then
    umask 077
    properties="$(mktemp /tmp/forepass-nvd.XXXXXX)"
    printf 'nvd.api.key=%s\n' "${NVD_API_KEY}" > "${properties}"
    unset NVD_API_KEY
    exec "${launcher}" --propertyfile "${properties}" "$@"
fi

exec "${launcher}" "$@"
