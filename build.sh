#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: ForePass
# File GUID: 06ad40a0-3bf3-4995-8545-5c2413f9fd3f
# Created: 2026

# COMPONENT: build operation
# PURPOSE: Install the forepass package into .venv, or build the tool images on request.
# RELATES: PROJECT.md, SETUP.md, containers/README.md
# FLOW: Validate arguments -> check Python -> create .venv -> install the package.
# SECURITY: The default build downloads Python packages. Image builds pull pinned
#           base images, so they run only when the user asks for them.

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
        'Usage: ./build.sh [images]' \
        '' \
        'With no argument, create .venv when it is absent and install the forepass' \
        'package in editable mode with its dev extras. This downloads Python packages.' \
        'Set PYTHON to choose the interpreter. ForePass needs Python 3.11 or later.' \
        '' \
        'images  Build each self-built tool image under containers/. This pulls the' \
        '        pinned base images. Set FOREPASS_CONTAINER_RUNTIME=podman to use Podman.'
}

build_package()
{
    local python_bin="${PYTHON:-python3}"
    local venv="${repository_root}/.venv"

    if ! "${python_bin}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        fail "ForePass needs Python 3.11 or later. Set PYTHON to a newer interpreter."
    fi

    if [[ ! -x "${venv}/bin/python" ]]; then
        log INFO "Creating the virtual environment in .venv."
        if ! "${python_bin}" -m venv "${venv}"; then
            fail 'Could not create .venv. Check that the venv module is installed.'
        fi
    fi

    # Each package must be at least seven days old, as for the tool images (#319). pip 26.1 or later reads the age,
    # so an older pip first installs the pip of pip.txt, pinned by hash, as each Python image does.
    if ! pip_checks_age "${venv}"; then
        log INFO "Installing the pinned pip of pip.txt, which checks the age of each package."
        if ! "${venv}/bin/python" -m pip install --disable-pip-version-check --only-binary=:all: --no-deps \
            --require-hashes -r "${repository_root}/pip.txt"; then
            fail 'The install of the pinned pip failed. Check the network and the pip output above.'
        fi
        if ! pip_checks_age "${venv}"; then
            fail 'The pip of .venv has no --uploaded-prior-to, so it cannot check the seven-day rule.'
        fi
    fi
    log INFO "Installing the forepass package with its dev extras, each at least seven days old."
    if ! "${venv}/bin/python" -m pip install --uploaded-prior-to P7D --editable "${repository_root}[dev]"; then
        fail 'The package install failed. Check the network and the pip output above.'
    fi
}

# Succeeds when the pip of a virtual environment has --uploaded-prior-to. The help text is read whole first, since
# grep -q in a pipe could end pip early, and pipefail would then fail the check (SC2337).
pip_checks_age()
{
    local help
    help="$("$1/bin/python" -m pip install --help)" || return 1
    grep -q -- '--uploaded-prior-to' <<< "${help}"
}

build_images()
{
    local script
    local found=0
    local failed=()

    # One image that cannot build, such as plpgsql_check on a PostgreSQL image whose server is too old, does not
    # stop the others. The script names each failed build at the end.
    for script in "${repository_root}"/containers/*/build.sh; do
        [[ -e "${script}" ]] || continue
        found=1
        log INFO "Building the image in ${script#"${repository_root}/"}."
        if ! "${script}"; then
            log ERROR "The image build failed: ${script#"${repository_root}/"}."
            failed+=("${script#"${repository_root}/"}")
        fi
    done

    if [[ "${found}" -eq 0 ]]; then
        fail 'No image build script was found under containers/.'
    fi
    if [[ "${#failed[@]}" -gt 0 ]]; then
        fail "These image builds failed: ${failed[*]}. Each one's output above names its cause."
    fi
}

main()
{
    if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
        usage
        return 0
    fi
    if [[ $# -gt 1 || ( $# -eq 1 && "$1" != "images" ) ]]; then
        usage >&2
        fail 'This operation accepts only images or --help.'
    fi

    log INFO "build selected."
    if [[ $# -eq 1 ]]; then
        build_images
    else
        build_package
    fi
    log INFO "build completed."
}

main "$@"
