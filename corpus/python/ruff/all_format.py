# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b1c4b54a-bd5b-4650-8ceb-939dc7d498f8
# Created: 2026

# COMPONENT: ForePassCorpusRuffAllFormat
# PURPOSE: The defective case of PLE0605, a string as __all__ (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

class Exported:
    pass


# ruleid: ruff:ruff.PLE0605
__all__ = "Exported"
