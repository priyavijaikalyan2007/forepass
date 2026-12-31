# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2181c24c-fff6-4df9-b395-a7373447c22a
# Created: 2026

# COMPONENT: ForePassCorpusRuffAllClean
# PURPOSE: The clean cases of PLE0605 and RUF068 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

class Exported:
    pass


# ok: ruff:ruff.PLE0605, ruff:ruff.RUF068, ruff:ruff.F822
__all__ = ["Exported"]
