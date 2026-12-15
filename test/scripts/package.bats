#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 8c9a6734-7790-4a2d-b273-d96896c89682
# Created: 2026

load helpers

setup()
{
    copy_script package.sh
}

install_fake_venv()
{
    make_fake_python
    mkdir -p "${SCRATCH}/.venv/bin"
    cp "${FAKE_PYTHON}" "${SCRATCH}/.venv/bin/python"
}

@test "package.sh --help exits with status 0 and shows usage" {
    run "${SCRATCH}/package.sh" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage: ./package.sh"* ]]
}

@test "package.sh rejects an unknown argument with status 1" {
    run "${SCRATCH}/package.sh" nonsense
    [ "$status" -eq 1 ]
}

@test "package.sh fails with status 1 when .venv is missing" {
    run "${SCRATCH}/package.sh"
    [ "$status" -eq 1 ]
    [[ "$output" == *"./build.sh"* ]]
}

@test "package.sh builds the wheel and source archive into dist" {
    install_fake_venv
    run "${SCRATCH}/package.sh"
    [ "$status" -eq 0 ]
    grep -qxF -- "-m build --outdir ${SCRATCH}/dist ${SCRATCH}" "${FAKE_LOG}"
}

@test "package.sh fails with status 1 when the build fails" {
    install_fake_venv
    export FAKE_STATUS=1
    run "${SCRATCH}/package.sh"
    [ "$status" -eq 1 ]
}
