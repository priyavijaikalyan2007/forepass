#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5f29d81b-9976-4175-9bb2-09165cccad63
# Created: 2026

load helpers

setup()
{
    copy_script clean.sh
}

@test "clean.sh --help exits with status 0 and shows usage" {
    run "${SCRATCH}/clean.sh" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage: ./clean.sh"* ]]
}

@test "clean.sh rejects an unknown argument with status 1" {
    run "${SCRATCH}/clean.sh" nonsense
    [ "$status" -eq 1 ]
}

@test "clean.sh removes the generated output" {
    mkdir -p "${SCRATCH}/src/tool/forepass/__pycache__" "${SCRATCH}/.pytest_cache" \
        "${SCRATCH}/src/tool/forepass.egg-info" "${SCRATCH}/build/lib" "${SCRATCH}/dist"
    run "${SCRATCH}/clean.sh"
    [ "$status" -eq 0 ]
    [ ! -e "${SCRATCH}/src/tool/forepass/__pycache__" ]
    [ ! -e "${SCRATCH}/.pytest_cache" ]
    [ ! -e "${SCRATCH}/src/tool/forepass.egg-info" ]
    [ ! -e "${SCRATCH}/build" ]
    [ ! -e "${SCRATCH}/dist" ]
}

@test "clean.sh keeps .venv, local/, and source files" {
    mkdir -p "${SCRATCH}/.venv/lib/__pycache__" "${SCRATCH}/local" "${SCRATCH}/src/tool/forepass"
    touch "${SCRATCH}/local/repo-index.sqlite" "${SCRATCH}/src/tool/forepass/cli.py"
    run "${SCRATCH}/clean.sh"
    [ "$status" -eq 0 ]
    [ -d "${SCRATCH}/.venv/lib/__pycache__" ]
    [ -f "${SCRATCH}/local/repo-index.sqlite" ]
    [ -f "${SCRATCH}/src/tool/forepass/cli.py" ]
}

@test "clean.sh succeeds when there is nothing to remove" {
    run "${SCRATCH}/clean.sh"
    [ "$status" -eq 0 ]
}
