#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d274987b-4471-46a3-aa59-35b027e2579a
# Created: 2026

load helpers

setup()
{
    copy_script test.sh
}

@test "test.sh --help exits with status 0 and shows usage" {
    run "${SCRATCH}/test.sh" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage: ./test.sh"* ]]
}

@test "test.sh rejects an unknown argument with status 1" {
    run "${SCRATCH}/test.sh" nonsense
    [ "$status" -eq 1 ]
}

@test "test.sh scripts fails with status 1 and names the build script when the image is missing" {
    make_fake_command fake-runtime 1
    export FOREPASS_CONTAINER_RUNTIME="${SCRATCH}/fake-runtime"
    run "${SCRATCH}/test.sh" scripts
    [ "$status" -eq 1 ]
    [[ "$output" == *"containers/test/build.sh"* ]]
}

@test "test.sh scripts fails with status 1 when the image lags containers/test/" {
    make_fake_runtime "$(printf '0%.0s' {1..64})"
    export FOREPASS_CONTAINER_RUNTIME="${SCRATCH}/fake-runtime"
    run "${SCRATCH}/test.sh" scripts
    [ "$status" -eq 1 ]
    [[ "$output" == *"lags containers/test/. Build it again with ./containers/test/build.sh."* ]]
    ! grep -qF "fake-runtime run " "${FAKE_LOG}"
}

@test "test.sh scripts runs the tests in the image without network or root" {
    make_fake_runtime ""
    make_fake_runtime "$(python3 -I "${SCRATCH}/containers/build_context.py" "${SCRATCH}/containers/test")"
    export FOREPASS_CONTAINER_RUNTIME="${SCRATCH}/fake-runtime"
    run "${SCRATCH}/test.sh" scripts
    [ "$status" -eq 0 ]
    grep -F "fake-runtime run " "${FAKE_LOG}" | grep -qF -- "--network none"
    grep -F "fake-runtime run " "${FAKE_LOG}" | grep -qF -- "--user 1000:1000"
    grep -F "fake-runtime run " "${FAKE_LOG}" | grep -qF -- "${SCRATCH}:/repo:ro"
}
