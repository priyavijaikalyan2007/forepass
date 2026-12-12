# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ed932641-9535-4a59-a3c9-8553bd52a20b
# Created: 2026

# COMPONENT: ForePassCore
# PURPOSE: Groups the cross-cutting infrastructure that every track and runner uses.
# RELATES: [[ForePassPackage]]

"""Cross-cutting infrastructure for ForePass.

This package holds the pieces that every track and runner depends on: the error
hierarchy, the output layout, the configuration hierarchy, the tools.lock
format, and, as they arrive, the shared SARIF model and the process boundary.
"""
