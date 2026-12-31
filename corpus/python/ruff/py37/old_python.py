# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 27cd2aab-e9bf-44c0-834d-c7c42f056973
# Created: 2026

# COMPONENT: ForePassCorpusRuffOldPython
# PURPOSE: The cases that need Python 3.7: PLE0116, and syntax that the version lacks (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

def loop(values):
    for value in values:
        try:
            print(value)
        finally:
            # ruleid: ruff:ruff.PLE0116, ruff:ruff.B012
            continue
    for value in values:
        try:
            print(value)
        finally:
            # ok: ruff:ruff.PLE0116
            print("done")


def describe(value):
    # ruleid: ruff:ruff.unsupported-syntax
    match value:
        case 1:
            return "one"
    # ok: ruff:ruff.unsupported-syntax
    if value == 1:
        return "one"
    return "other"
