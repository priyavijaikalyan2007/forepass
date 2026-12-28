# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6b2c4d39-4bf1-4c72-9190-20300ade42f0
# Created: 2026

# COMPONENT: ForePassDebianVersion
# PURPOSE: Compares two Debian package versions, as dpkg does, for the test VM's pins in `forepass tools check`.
# RELATES: [[ForePassToolsCheck]]
# FLOW: tools check -> compare(pinned, published) -> -1, 0, or 1

"""Debian's version order, from Debian Policy section 5.6.12, "Version".

A version is `[epoch:]upstream_version[-debian_revision]`. The epoch compares as
a number. The upstream version and the revision compare by the same rule: runs
of non-digits compare by character, where a letter sorts before a non-letter and
`~` sorts before anything, even the end. Runs of digits compare as numbers.
"""

from __future__ import annotations


def _order(char: str) -> int:
    """Returns the weight of one character of a non-digit run, or of the end of the string."""
    if not char or char.isdigit():
        return 0
    if char == "~":
        return -1
    if char.isascii() and char.isalpha():
        return ord(char)
    return ord(char) + 256


def _compare_part(left: str, right: str) -> int:
    """Compares two upstream versions or two revisions, as dpkg's verrevcmp does."""
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            a = _order(left[i] if i < len(left) else "")
            b = _order(right[j] if j < len(right) else "")
            if a != b:
                return -1 if a < b else 1
            i += 1
            j += 1
        start_i = i
        while i < len(left) and left[i].isdigit():
            i += 1
        start_j = j
        while j < len(right) and right[j].isdigit():
            j += 1
        a_number = int(left[start_i:i] or "0")
        b_number = int(right[start_j:j] or "0")
        if a_number != b_number:
            return -1 if a_number < b_number else 1
    return 0


def _split(version: str) -> tuple[int, str, str]:
    """Returns the epoch, the upstream version, and the revision of a version."""
    epoch = 0
    if ":" in version:
        head, version = version.split(":", 1)
        epoch = int(head) if head.isdigit() else 0
    upstream, _, revision = version.rpartition("-") if "-" in version else (version, "", "")
    return epoch, upstream, revision


def compare(left: str, right: str) -> int:
    """Returns -1, 0, or 1 as the left Debian version sorts before, equal to, or after the right one."""
    left_epoch, left_upstream, left_revision = _split(left)
    right_epoch, right_upstream, right_revision = _split(right)
    if left_epoch != right_epoch:
        return -1 if left_epoch < right_epoch else 1
    return _compare_part(left_upstream, right_upstream) or _compare_part(left_revision, right_revision)
