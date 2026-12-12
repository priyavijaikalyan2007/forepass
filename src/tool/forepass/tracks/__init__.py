# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: c455a04f-b7b2-433a-8e1e-59d2915a8248
# Created: 2026

# COMPONENT: ForePassTracks
# PURPOSE: Groups the track orchestrators (code, live, cloud, artifact).
# RELATES: [[ForePassPackage]] [[ForePassRunner]]

"""The ForePass tracks.

A track orchestrates the runners for one kind of target, collects their
results, and writes the reports. The code track is the first one built.
"""
