#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7fae9d65-1d11-461d-b80a-bf7f0b755710
# Created: 2026

# COMPONENT: ForePassBuildContext
# PURPOSE: Gives the hash of an image's build folder, which each build.sh writes into its image as a label (#520).
# RELATES: [[ForePassImages]] [[ForePassImageGuard]]
# FLOW: build.sh -> this script -> --label org.forepass.build-context=<hash>; a run -> the same hash -> the label
# SECURITY: Reads the files of one folder, and follows no link out of it. It writes nothing.

"""Gives the hash of a self-built image's build folder.

Each build.sh labels its image with this hash. Before a run uses the image, ForePass computes the hash of the folder
that it ships, with this same file, and compares the two. A Dockerfile, a pin file, or a helper that changed since
the build then stops the tool with a hint to build it again, so a run never uses an image that lags its folder.

Usage: build_context.py <folder>
"""

import hashlib
import sys
from pathlib import Path

LABEL = "org.forepass.build-context"
# Files that a test or the host writes into a folder, and that no build reads.
_SKIPPED_PARTS = frozenset({"__pycache__", ".DS_Store", ".pytest_cache"})


def context_hash(folder: Path) -> str:
    """Returns the SHA-256 of each file's relative path and content in the folder, in a fixed order.

    Raises:
        ValueError: If the folder holds a link, since a link can name a file outside it.
    """
    digest = hashlib.sha256()
    for path in sorted(folder.rglob("*"), key=lambda item: item.relative_to(folder).as_posix()):
        relative = path.relative_to(folder)
        if _SKIPPED_PARTS.intersection(relative.parts) or path.suffix == ".pyc":
            continue
        if path.is_symlink():
            raise ValueError(f"{relative.as_posix()} is a link, so the hash of {folder} would depend on its target.")
        if path.is_file():
            content = hashlib.sha256(path.read_bytes()).hexdigest()
            digest.update(f"{relative.as_posix()}\0{content}\n".encode("utf-8"))
    return digest.hexdigest()


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not Path(argv[1]).is_dir():
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 1
    print(context_hash(Path(argv[1])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
