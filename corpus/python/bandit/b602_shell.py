# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: bd3c743b-cd9f-4d2a-8331-a9b069a45d7a
# Created: 2026

# COMPONENT: ForePassCorpusBanditShell
# PURPOSE: The defective case and the clean case of Bandit's B602, a subprocess call with shell=True (#301).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

# ruleid: bandit:bandit.B404
import subprocess


def run(command):
    # ruleid: bandit:bandit.B602, opengrep:forepass.python.subprocess-shell-true
    return subprocess.call(command, shell=True)


def run_list(arguments):
    # ok: bandit:bandit.B602, opengrep:forepass.python.subprocess-shell-true
    # ruleid: bandit:bandit.B603
    return subprocess.call(arguments)
