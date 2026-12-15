#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: ForePass
# File GUID: 2c59dd9e-04b2-4ab5-9a3d-f22c16e69666
# Created: 2026

# COMPONENT: run operation
# PURPOSE: Start the forepass command from the source tree.
# RELATES: PROJECT.md, SETUP.md, build.sh
# FLOW: Check the installed command -> pass each argument through unchanged.
# The script contains no analysis logic, as the design brief requires.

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
        'Usage: ./run.sh [--] <forepass arguments>' \
        '' \
        'Start the forepass command from .venv and pass each argument through.' \
        'The exit status is the status of forepass.' \
        'Run ./build.sh first. Use ./run.sh -- --help for the help of forepass.'
}

main()
{
    if [[ $# -eq 1 && ( "$1" == "--help" || "$1" == "-h" ) ]]; then
        usage
        return 0
    fi
    if [[ "${1:-}" == "--" ]]; then
        shift
    fi

    local forepass_bin="${repository_root}/.venv/bin/forepass"
    if [[ ! -x "${forepass_bin}" ]]; then
        fail 'The forepass command is not installed in .venv. Run ./build.sh first.'
    fi

    exec "${forepass_bin}" "$@"
}

main "$@"
