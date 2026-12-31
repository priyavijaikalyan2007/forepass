# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0fe8a7f9-6645-47df-a7d3-761ca2aed75d
# Created: 2026

# COMPONENT: ForePassCorpusForePassFileNoqaFlake8
# PURPOSE: The case of a file-level flake8 noqa comment (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

# Ruff honors this comment in the default mode, so it reports no F821 in this file.
# ruleid: forepass:forepass.suppression-comment
# flake8: noqa
value = undefined_name
