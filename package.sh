#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: ForePass
# File GUID: c514a8d4-40c6-40ef-bfc2-573faef73915
# Created: 2026

# COMPONENT: package operation
# PURPOSE: Build the forepass wheel and source archive into dist/.
# RELATES: PROJECT.md, SETUP.md, pyproject.toml
# FLOW: Check .venv -> build the wheel and the source archive.
# SECURITY: The script builds and never publishes. Only the release pipeline
#           publishes, as the design brief requires.

set -Eeuo pipefail

repository_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

log()
{
    printf '%s [%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" "$2" >&2
}

fail()
{
    log ERROR "$1"
    exit "${2:-1}"
}

trap 'fail "Unexpected command failure at line ${LINENO}."' ERR

usage()
{
    printf '%s\n' \
        'Usage: ./package.sh' \
        '' \
        'Build the forepass wheel and source archive into dist/. The build backend' \
        'is downloaded into an isolated environment. The script never publishes.' \
        'Run ./build.sh first.'
}

main()
{
    if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
        usage
        return 0
    fi
    if [[ $# -gt 0 ]]; then
        usage >&2
        fail 'This operation accepts only --help.'
    fi
    log INFO "package selected."

    local python_bin="${repository_root}/.venv/bin/python"
    if [[ ! -x "${python_bin}" ]]; then
        fail 'The virtual environment is missing. Run ./build.sh first.'
    fi

    if ! "${python_bin}" -m build --outdir "${repository_root}/dist" "${repository_root}"; then
        fail 'The package build failed. Check the output above.'
    fi
    log INFO "package completed. The files are in dist/."
}

main "$@"
