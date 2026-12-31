# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 358acf5b-acc5-4d41-90af-7fd6abc1e8a1
# Created: 2026

# COMPONENT: ForePassCorpusForePassUndefined
# PURPOSE: An undefined name under a project whose settings hide F821. ForePass drops the setting (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

def total():
    # ruleid: ruff:ruff.F821
    return undefined_value
