#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 65b12e90-6544-4069-b9ad-c9233096fd2f
# Created: 2026

load helpers

setup()
{
    copy_script run.sh
}

@test "run.sh --help exits with status 0 and shows usage" {
    run "${SCRATCH}/run.sh" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage: ./run.sh"* ]]
}

@test "run.sh fails with status 1 when forepass is not installed" {
    run "${SCRATCH}/run.sh" code .
    [ "$status" -eq 1 ]
    [[ "$output" == *"./build.sh"* ]]
}

@test "run.sh passes each argument to forepass unchanged" {
    make_fake_command .venv/bin/forepass 0
    run "${SCRATCH}/run.sh" code "a target" --out /tmp/x
    [ "$status" -eq 0 ]
    grep -qxF ".venv/bin/forepass code a target --out /tmp/x" "${FAKE_LOG}"
}

@test "run.sh passes --help to forepass after a separator" {
    make_fake_command .venv/bin/forepass 0
    run "${SCRATCH}/run.sh" -- --help
    [ "$status" -eq 0 ]
    grep -qxF ".venv/bin/forepass --help" "${FAKE_LOG}"
}

@test "run.sh returns the exit status of forepass" {
    make_fake_command .venv/bin/forepass 1
    run "${SCRATCH}/run.sh" code .
    [ "$status" -eq 1 ]
}
