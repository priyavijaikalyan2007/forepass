#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: ForePass
# File GUID: 29d374c8-abab-4fb2-bfcc-67d8a3666cde
# Created: 2026

# COMPONENT: clean operation
# PURPOSE: Remove the generated output that this project owns.
# RELATES: PROJECT.md, SETUP.md, .gitignore
# FLOW: Validate arguments -> remove a fixed list of generated paths.
# SECURITY: Removes only fixed paths inside the repository. It keeps .venv,
#           local/, and .git, and it never follows a path from an argument.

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
        'Usage: ./clean.sh' \
        '' \
        'Remove the generated output: each __pycache__ folder, .pytest_cache,' \
        'src/tool/forepass.egg-info, build/, and dist/. Keep .venv and local/.'
}

# The fixed top-level paths that a build, a test run, or a package build writes.
generated_paths=(
    ".pytest_cache"
    "src/tool/forepass.egg-info"
    "build"
    "dist"
)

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
    log INFO "clean selected."

    local path
    for path in "${generated_paths[@]}"; do
        if [[ -e "${repository_root}/${path}" ]]; then
            rm -rf -- "${repository_root:?}/${path}"
            log INFO "Removed ${path}."
        fi
    done

    # Python writes __pycache__ next to each module. Skip the folders that
    # clean.sh keeps, so the virtual environment stays usable.
    local removed=0
    while IFS= read -r -d '' path; do
        rm -rf -- "${path}"
        removed=$((removed + 1))
    done < <(find "${repository_root}" \
        \( -path "${repository_root}/.venv" -o -path "${repository_root}/.git" -o -path "${repository_root}/local" \) -prune \
        -o -type d -name __pycache__ -print0)
    log INFO "Removed ${removed} __pycache__ folder(s)."

    log INFO "clean completed."
}

main "$@"
