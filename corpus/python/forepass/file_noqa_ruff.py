# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6e2310ec-5a5e-4c48-8305-5123cd2952b3
# Created: 2026

# COMPONENT: ForePassCorpusForePassFileNoqaRuff
# PURPOSE: The case of a file-level ruff noqa comment (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

# Ruff honors this comment in the default mode, so it reports no F821 in this file.
# ruleid: forepass:forepass.suppression-comment
# ruff: noqa
value = undefined_name
