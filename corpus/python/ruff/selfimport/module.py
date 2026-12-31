# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: fc8f85b8-55e9-491e-bbbe-4385d23acbdb
# Created: 2026

# COMPONENT: ForePassCorpusRuffModule
# PURPOSE: The cases of PLW0406, a module that imports itself, which needs a package (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

# ruleid: ruff:ruff.PLW0406
from selfimport import module
# ok: ruff:ruff.PLW0406
import os

MODULES = (module, os)
