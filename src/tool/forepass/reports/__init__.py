# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6abb3570-e566-4eac-a41b-843f29734380
# Created: 2026

# COMPONENT: ForePassReports
# PURPOSE: Groups the writers that turn run results into the report files.
# RELATES: [[ForePassPackage]]

"""The ForePass report writers.

Each writer turns the normalized run results into one report file in the output
folder. The run writer produces the SARIF file, the summary, and the not-tested
report. The prose it writes follows instructions/LANGUAGE.md.
"""
