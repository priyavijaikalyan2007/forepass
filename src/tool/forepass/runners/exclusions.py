# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 827978ca-1b57-47d3-8639-af32901b7103
# Created: 2026

# COMPONENT: ForePassExclusions
# PURPOSE: The default paths a code-track scan skips, such as vendored and build output.
# RELATES: [[ForePassRunners]]
# FLOW: Runner -> exclusions.detect_secrets_regex -> tool exclude argument
# SECURITY: Skipping vendored and build output reduces noise and run time, not coverage of the source.

"""The default exclusions for a code-track scan.

Some directories carry no first-party source and make a scan slow and noisy:
dependency trees, build output, caches, and binary assets. ForePass skips them
by default. Each tool has its own exclude syntax, so this module holds the
shared set and builds the form each tool needs.
"""

import re

# Directory names that hold no first-party source. A scan skips them by default.
DEFAULT_EXCLUDE_DIRS: tuple[str, ...] = (
    ".git",
    "node_modules",
    ".venv",
    "venv",
    ".tox",
    "dist",
    "build",
    "out",
    "target",
    "vendor",
    ".next",
    ".nuxt",
    ".cache",
    "coverage",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
    "bin",
    "obj",
)

# File suffixes that are generated, minified, or binary, and carry no source.
DEFAULT_EXCLUDE_SUFFIXES: tuple[str, ...] = (
    ".min.js",
    ".min.css",
    ".map",
    ".lock",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".7z",
    ".pdf",
    ".mp4",
    ".mov",
)

# Specific generated files that are large and carry no first-party source.
DEFAULT_EXCLUDE_FILES: tuple[str, ...] = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
)


def detect_secrets_regex() -> str:
    """Builds the exclude-files regex for detect-secrets.

    Returns:
        A single regular expression that matches any default-excluded path.
    """
    dirs = "|".join(re.escape(name) for name in DEFAULT_EXCLUDE_DIRS)
    suffixes = "|".join(re.escape(suffix) for suffix in DEFAULT_EXCLUDE_SUFFIXES)
    files = "|".join(re.escape(name) for name in DEFAULT_EXCLUDE_FILES)
    return rf"(^|/)({dirs})/|({suffixes})$|(^|/)({files})$"
