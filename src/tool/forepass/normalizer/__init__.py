# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ac8c541f-81e3-4602-8305-ae04723e74a6
# Created: 2026

# COMPONENT: ForePassNormalizer
# PURPOSE: Groups the normalizer: deduplication, suppression, and baseline labeling.
# RELATES: [[ForePassPackage]] [[ForePassRunner]]

"""The ForePass normalizer.

The normalizer merges the runner results, removes duplicates by fingerprint,
applies the suppression list while recording what it removed, and labels each
finding against a baseline as new, existing, or fixed.
"""
