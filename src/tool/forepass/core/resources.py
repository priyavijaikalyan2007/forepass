# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e16422a7-9598-4d03-b3f2-2db6c317bb95
# Created: 2026

# COMPONENT: ForePassResources
# PURPOSE: Finds the files that a scan reads: tools.lock, the global settings, the rules, and the image folders.
# RELATES: [[ForePassCodeTrack]] [[ForePassContainer]] [[ForePassTestVm]]
# FLOW: reader -> resources.root() -> the installation's bundle, or the checkout that holds this module
# SECURITY: ForePass reads its pins only from its own installation or checkout, never from the working folder,
#           so a target cannot choose the images that scan it.

"""The files that ForePass reads beside tools.lock (#515).

An installed wheel holds them in the package folder `forepass/_bundle`, which the build copies from the
repository. A checkout holds them at the repository root, above this module. ForePass never looks in the working
folder, since a scan usually runs there, in the target.
"""

from pathlib import Path

from forepass.core.errors import ForePassError

# The folder of the files that the build copies into the package.
BUNDLE = Path(__file__).resolve().parent.parent / "_bundle"
LOCK_NAME = "tools.lock"
# The files and folders that the bundle holds, each relative to the repository root.
BUNDLED = (
    "tools.lock",
    "tools.parts.toml",
    "tools.reviewed.toml",
    "config/global.toml",
    "rules/opengrep",
    "containers",
    "corpus",
)


def root() -> Path:
    """Returns the folder that holds tools.lock: the installation's bundle, or the checkout's root.

    Raises:
        ForePassError: If neither holds tools.lock.
    """
    if (BUNDLE / LOCK_NAME).is_file():
        return BUNDLE
    checkout = _checkout_root()
    if checkout is not None and (checkout / LOCK_NAME).is_file():
        return checkout
    raise ForePassError(
        "Could not find tools.lock. ForePass reads it from its installation, or from the ForePass checkout that holds"
        " this module. Reinstall ForePass from a wheel that holds forepass/_bundle."
    )


def _checkout_root() -> Path | None:
    """Returns the repository root when this module sits in a checkout, at src/tool/forepass/core, or None.

    Only that one folder counts. A search of every parent would let an installation inside a target read the
    target's own tools.lock.
    """
    here = Path(__file__).resolve()
    root = here.parents[4]
    return root if here.parents[1] == root / "src" / "tool" / "forepass" else None


def tools_lock() -> Path:
    """Returns the path of tools.lock."""
    return root() / LOCK_NAME


def installed() -> bool:
    """Returns whether ForePass reads its files from an installed bundle, not from a checkout."""
    return root() == BUNDLE
