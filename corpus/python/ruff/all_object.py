# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 74efc39d-99bc-4036-8387-e70dfc6dd5fd
# Created: 2026

# COMPONENT: ForePassCorpusRuffAllObject
# PURPOSE: The defective case of PLE0604, an object in __all__ (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

class Exported:
    pass


# ruleid: ruff:ruff.PLE0604
__all__ = [Exported]
# ok: ruff:ruff.PLE0604
__all__ += ["Exported"]
