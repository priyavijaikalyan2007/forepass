# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 8f51aec7-6af5-404f-8984-6d13aacb16fc
# Created: 2026

# COMPONENT: ForePassRunners
# PURPOSE: Groups the runner contract and the per-concern tool runners.
# RELATES: [[ForePassPackage]] [[ForePassRunner]]

"""The ForePass runners.

`base` holds the runner contract and the registry. Each detection concern has a
subpackage, such as `secrets`, with one module per tool runner. A tool's own
output-to-SARIF converter lives beside its runner, because each tool's format is
unique. Shared SARIF construction lives in `forepass.core.sarif`.
"""
