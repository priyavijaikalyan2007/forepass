# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 777b0e75-798e-464c-a79c-34c6e4fd419a
# Created: 2026

# COMPONENT: ForePassBuild
# PURPOSE: Copies the files that a scan reads into the package, so that an installed wheel can scan (#515).
# RELATES: [[ForePassResources]]
# FLOW: setuptools build_py -> copy each bundled file -> build/lib/forepass/_bundle
# SECURITY: The copy goes to the build output only, never the source tree, so the checkout keeps one copy.

"""The build step that adds ForePass's bundle to the package. pyproject.toml holds the rest of the build."""

import shutil
import sys
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(_ROOT / "src" / "tool"))
from forepass.core.resources import BUNDLED  # noqa: E402

# The build output of Python, which no bundle needs.
_SKIP = shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store")


class BuildWithBundle(build_py):
    """Builds the package, then copies each bundled file into forepass/_bundle of the build output."""

    def run(self) -> None:
        super().run()
        bundle = Path(self.build_lib) / "forepass" / "_bundle"
        for name in BUNDLED:
            source = _ROOT / name
            target = bundle / name
            if source.is_dir():
                shutil.copytree(source, target, ignore=_SKIP, dirs_exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)


setup(cmdclass={"build_py": BuildWithBundle})
