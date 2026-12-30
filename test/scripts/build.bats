#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2bac0bee-36c3-447c-979e-650f8a2f7f2d
# Created: 2026

load helpers

setup()
{
    copy_script build.sh
    make_fake_python
    export PYTHON="${FAKE_PYTHON}"
}

@test "build.sh --help exits with status 0 and shows usage" {
    run "${SCRATCH}/build.sh" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage: ./build.sh"* ]]
}

@test "build.sh rejects an unknown argument with status 1" {
    run "${SCRATCH}/build.sh" nonsense
    [ "$status" -eq 1 ]
}

@test "build.sh creates .venv and installs the package with the dev extras" {
    run "${SCRATCH}/build.sh"
    [ "$status" -eq 0 ]
    [ -x "${SCRATCH}/.venv/bin/python" ]
    grep -qxF -- "-m pip install --uploaded-prior-to P7D --editable ${SCRATCH}[dev]" "${FAKE_LOG}"
}

@test "build.sh installs the pinned pip first when the pip of .venv cannot check the age of a package" {
    export FAKE_OLD_PIP=1
    run "${SCRATCH}/build.sh"
    [ "$status" -eq 0 ]
    [ "$(head -n 1 "${FAKE_LOG}")" = "-m pip install --disable-pip-version-check --only-binary=:all: --no-deps --require-hashes -r ${SCRATCH}/pip.txt" ]
    grep -qxF -- "-m pip install --uploaded-prior-to P7D --editable ${SCRATCH}[dev]" "${FAKE_LOG}"
}

@test "build.sh fails with status 1 when the pip of .venv still cannot check the age of a package" {
    export FAKE_OLD_PIP=1 FAKE_PIP_STAYS_OLD=1
    run "${SCRATCH}/build.sh"
    [ "$status" -eq 1 ]
    [[ "$output" == *"--uploaded-prior-to"* ]]
    ! grep -qF -- "--editable" "${FAKE_LOG}"
}

@test "build.sh fails with status 1 when Python is older than 3.11" {
    export FAKE_OLD_PYTHON=1
    run "${SCRATCH}/build.sh"
    [ "$status" -eq 1 ]
    [[ "$output" == *"Python 3.11"* ]]
    [ ! -e "${SCRATCH}/.venv" ]
}

@test "build.sh fails with status 1 when the install fails" {
    export FAKE_STATUS=1
    run "${SCRATCH}/build.sh"
    [ "$status" -eq 1 ]
}

@test "build.sh images runs the build script of each image" {
    make_fake_command containers/alpha/build.sh 0
    make_fake_command containers/beta/build.sh 0
    run "${SCRATCH}/build.sh" images
    [ "$status" -eq 0 ]
    grep -qxF "containers/alpha/build.sh " "${FAKE_LOG}"
    grep -qxF "containers/beta/build.sh " "${FAKE_LOG}"
}

@test "build.sh images fails with status 1 when an image build fails" {
    make_fake_command containers/alpha/build.sh 1
    run "${SCRATCH}/build.sh" images
    [ "$status" -eq 1 ]
}

@test "build.sh images builds every other image after a failed build, and names each failed one" {
    make_fake_command containers/alpha/build.sh 1
    make_fake_command containers/beta/build.sh 0
    make_fake_command containers/gamma/build.sh 1
    run "${SCRATCH}/build.sh" images
    [ "$status" -eq 1 ]
    grep -qxF "containers/beta/build.sh " "${FAKE_LOG}"
    [[ "$output" == *"These image builds failed: containers/alpha/build.sh containers/gamma/build.sh."* ]]
}
