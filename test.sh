#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: ForePass
# File GUID: bb7040b1-e3c5-41c2-b331-d7f3c27ff87f
# Created: 2026

# COMPONENT: test operation
# PURPOSE: Run the tool test suite, the root script tests, or both.
# RELATES: PROJECT.md, SETUP.md, containers/test/
# FLOW: Validate arguments -> run pytest on the host -> run BATS in the test image.
# SECURITY: The script tests run in a container as a non-root user, with no
#           network and the repository mounted read-only.

set -Eeuo pipefail

repository_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# The image that containers/test/build.sh builds.
test_image="forepass/test:bats-1.14.0"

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
        'Usage: ./test.sh [tool|scripts|all]' \
        '' \
        'tool     Run the tool test suite with pytest. This is the default.' \
        '         It uses .venv when present, otherwise the system python3.' \
        'scripts  Run the BATS tests for the root scripts in the test image.' \
        '         Build the image first with ./containers/test/build.sh.' \
        'all      Run both.'
}

test_tool()
{
    # Prefer the local virtual environment. Fall back to the system interpreter.
    local python_bin="${repository_root}/.venv/bin/python"
    if [[ ! -x "${python_bin}" ]]; then
        python_bin="python3"
    fi

    log INFO "Running the tool test suite with pytest."
    if ! ( cd -- "${repository_root}" && "${python_bin}" -m pytest ); then
        fail 'The tool test suite failed.'
    fi
}

test_scripts()
{
    # The runtime defaults to docker. Set FOREPASS_CONTAINER_RUNTIME=podman to use Podman.
    local runtime="${FOREPASS_CONTAINER_RUNTIME:-docker}"

    if ! "${runtime}" image inspect "${test_image}" > /dev/null 2>&1; then
        fail "The test image ${test_image} is not present. Build it with ./containers/test/build.sh."
    fi

    # The image must be built from containers/test/ as it is now, so the tests never run in an older image (#520).
    local label wanted
    label="$("${runtime}" image inspect --format '{{index .Config.Labels "org.forepass.build-context"}}' \
        "${test_image}" 2> /dev/null || true)"
    if ! wanted="$(python3 -I "${repository_root}/containers/build_context.py" \
        "${repository_root}/containers/test")"; then
        fail 'Could not compute the hash of containers/test/.'
    fi
    if [[ "${label}" != "${wanted}" ]]; then
        fail "The test image ${test_image} lags containers/test/. Build it again with ./containers/test/build.sh."
    fi

    log INFO "Running the root script tests with BATS in ${test_image}."
    if ! "${runtime}" run --rm --init \
        --user 1000:1000 \
        --network none \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges \
        --tmpfs /tmp:rw,exec,size=256m \
        --volume "${repository_root}:/repo:ro" \
        --workdir /repo \
        "${test_image}" /repo/test/scripts; then
        fail 'The root script tests failed.'
    fi
}

main()
{
    if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
        usage
        return 0
    fi
    local selection="${1:-tool}"
    if [[ $# -gt 1 || ! "${selection}" =~ ^(tool|scripts|all)$ ]]; then
        usage >&2
        fail 'This operation accepts only tool, scripts, all, or --help.'
    fi
    log INFO "test selected: ${selection}."

    if [[ "${selection}" == "tool" || "${selection}" == "all" ]]; then
        test_tool
    fi
    if [[ "${selection}" == "scripts" || "${selection}" == "all" ]]; then
        test_scripts
    fi
    log INFO "test completed."
}

main "$@"
