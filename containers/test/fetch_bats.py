# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f75d4a4f-a8f4-4b38-b39f-322a38f6180a
# Created: 2026

# COMPONENT: bats-core fetch for the test image
# PURPOSE: Download the pinned bats-core archive and verify its digest.
# SECURITY: Writes the archive only when its sha256 matches the pin, so a
#           changed or substituted archive fails the image build.

"""Downloads the bats-core release archive and checks it against the pinned digest."""

import hashlib
import os
import sys
import urllib.request

ARCHIVE_PATH = "/tmp/bats.tar.gz"


def main() -> int:
    version = os.environ["BATS_VERSION"]
    expected = os.environ["BATS_SHA256"]
    url = f"https://github.com/bats-core/bats-core/archive/refs/tags/v{version}.tar.gz"

    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()

    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        print(f"The bats-core archive digest {actual} does not match the pin {expected}.", file=sys.stderr)
        return 1

    with open(ARCHIVE_PATH, "wb") as archive:
        archive.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
