# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a921525c-eec4-4bee-835a-4fdb7fb37f76
# Created: 2026

# COMPONENT: ForePassCorpusRuffAllDuplicate
# PURPOSE: The defective case of RUF068, a name twice in __all__ (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

class Exported:
    pass


class Other:
    pass


# ruleid: ruff:ruff.RUF068
__all__ = ["Exported", "Other", "Exported"]
