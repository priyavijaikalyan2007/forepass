# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 827978ca-1b57-47d3-8639-af32901b7103
# Created: 2026

# COMPONENT: ForePassExclusions
# PURPOSE: The default paths a code-track scan skips, such as vendored and build output.
# RELATES: [[ForePassRunners]]
# FLOW: Runner -> exclusions builder -> tool exclude argument or config
# SECURITY: Skipping vendored and build output reduces noise and run time, not coverage of the source.

"""The default exclusions for a code-track scan.

Some directories carry no first-party source and make a scan slow and noisy:
dependency trees, build output, caches, and binary assets. ForePass skips them
by default. Each tool has its own exclude syntax, so this module holds the one
shared set of patterns and builds the form each tool needs.
"""

import re
from collections.abc import Callable
from pathlib import Path

# Directory names that hold no first-party source. A scan skips them by default.
DEFAULT_EXCLUDE_DIRS: tuple[str, ...] = (
    # The default ForePass output folder. A run never scans an earlier run.
    ".forepass",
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
    # The accepted-risk register. Its fingerprints read as high-entropy strings.
    "forepass-risks.toml",
)


# Lines that hold a hash, not a secret: a digest pin, a checksum, or a hash list.
# detect-secrets drops each secret on such a line, so each pattern needs a hash
# keyword beside a hex value, or a line that holds only a sha256 value. A
# keyword alone is never enough, so `shared_secret = "..."` still matches.
DIGEST_LINE_PATTERNS: tuple[str, ...] = (
    # A digest pin, such as image@sha256:<hex> or digest = "sha256:<hex>".
    r"\bsha(?:1|224|256|384|512):[0-9a-fA-F]{40,128}\b",
    # A hash key with a hex value, such as ARG BATS_SHA256=<hex>, "checksum": "<hex>",
    # "commit_sha": "<hex>", or a ForePass fingerprint in forepass-risks.toml.
    r"(?i)(?:^|[^a-z])(?:sha(?:1|224|256|384|512)?(?:sum)?|checksums?|digests?|integrity|fingerprints?)"
    r"['\"]?\s*[:=]\s*['\"]?[0-9a-f]{7,128}\b",
    # A line that holds only a sha256 value, such as an element of a hash list.
    r"^\s*['\"]?[0-9a-f]{64}['\"]?,?\s*$",
    # A line of a checksum file, such as SHA256SUMS: the hash, then the file name.
    r"^(?:[0-9a-f]{64}|[0-9a-f]{128})\s+\*?\S+\s*$",
    # A checksum check, such as echo "<hex>  file" | sha256sum -c.
    r"(?i)\bsha(?:1|224|256|384|512)sum\b",
)


# The folders that a build copy leaves out at any depth: caches and tool environments, which no build reads.
# A name such as `build`, `target`, `out`, or `vendor` can be a source folder or a Java package, so a build copy
# keeps it, except for the output folders below.
BUILD_COPY_SKIP_DIRS = frozenset(
    {
        ".forepass",
        ".git",
        "node_modules",
        ".venv",
        "venv",
        ".tox",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".gradle",
        ".next",
        ".nuxt",
        ".cache",
    }
)

# The output folders that a build copy leaves out only beside the build file that writes them, so the copy
# builds fresh: Maven's `target`, Gradle's `build`, and the `bin` and `obj` of a .NET project.
_BUILD_OUTPUTS: dict[str, Callable[[list[str]], bool]] = {
    "target": lambda names: "pom.xml" in names,
    "build": lambda names: "build.gradle" in names or "build.gradle.kts" in names,
    "bin": lambda names: any(name.lower().endswith((".csproj", ".vbproj", ".fsproj")) for name in names),
    "obj": lambda names: any(name.lower().endswith((".csproj", ".vbproj", ".fsproj")) for name in names),
}


def build_copy_ignore(output_root: Path) -> Callable[[str, list[str]], set[str]]:
    """Returns a `shutil.copytree` filter for a copy of a target that a build runs on.

    The filter leaves out caches and tool environments at any depth, each build output folder beside the build
    file that writes it, and ForePass's output folder, under any name the user picks. Leaving that folder out by
    its resolved path stops the copy from recursing into its own destination.
    """
    resolved_root = output_root.resolve()

    def ignore(directory: str, names: list[str]) -> set[str]:
        skipped: set[str] = set()
        for name in names:
            beside = _BUILD_OUTPUTS.get(name)
            if name in BUILD_COPY_SKIP_DIRS or (beside is not None and beside(names)):
                skipped.add(name)
                continue
            try:
                if Path(directory, name).resolve() == resolved_root:
                    skipped.add(name)
            except OSError:
                skipped.add(name)
        return skipped

    return ignore


def default_patterns() -> list[str]:
    """Returns the default exclusions as a list of path regular expressions."""
    patterns = [rf"(^|/){re.escape(name)}/" for name in DEFAULT_EXCLUDE_DIRS]
    patterns += [rf"{re.escape(suffix)}$" for suffix in DEFAULT_EXCLUDE_SUFFIXES]
    patterns += [rf"(^|/){re.escape(name)}$" for name in DEFAULT_EXCLUDE_FILES]
    return patterns


def detect_secrets_regex() -> str:
    """Builds the single exclude-files regex for detect-secrets."""
    return "|".join(default_patterns())


def detect_secrets_digest_args() -> list[str]:
    """Builds the exclude-lines options for detect-secrets, one per digest line pattern."""
    return [part for pattern in DIGEST_LINE_PATTERNS for part in ("--exclude-lines", pattern)]


def trufflehog_exclude_paths() -> str:
    """Builds the exclude-paths file content for TruffleHog, one regex per line."""
    return "\n".join(default_patterns()) + "\n"


def bandit_exclude_globs() -> str:
    """Builds the comma-separated exclude globs for Bandit.

    Bandit matches an exclude entry against a path with a substring test as well
    as a glob, so a bare directory name like "bin" would drop any file whose
    path merely contains it. The `*/name/*` form only matches a real path
    segment, because a slash cannot appear inside one, so it excludes the
    directory without that risk.
    """
    return ",".join(f"*/{name}/*" for name in DEFAULT_EXCLUDE_DIRS)


def eslint_ignore_patterns() -> list[str]:
    """Builds the ignore-pattern globs for ESLint, one per excluded directory.

    ESLint matches an ignore pattern as a glob, so the `**/name/**` form skips a
    directory wherever it sits in the tree.
    """
    return [f"**/{name}/**" for name in DEFAULT_EXCLUDE_DIRS]


def opengrep_exclude_args() -> list[str]:
    """Builds the exclude options for Opengrep, one per default exclusion.

    Opengrep reads each pattern with gitignore syntax, so `name/` skips a
    folder at any depth. ForePass also turns off Opengrep's own ignore files,
    so these patterns are the whole list, the same as for the other tools.
    """
    patterns = [f"{name}/" for name in DEFAULT_EXCLUDE_DIRS]
    patterns += [f"*{suffix}" for suffix in DEFAULT_EXCLUDE_SUFFIXES]
    patterns += list(DEFAULT_EXCLUDE_FILES)
    return [f"--exclude={pattern}" for pattern in patterns]


def gitleaks_config_toml() -> str:
    """Builds a gitleaks config that keeps the default rules and adds a path allowlist."""
    # TOML literal strings (single quotes) do not process backslash escapes, so
    # the regex metacharacters from re.escape survive to gitleaks unchanged.
    path_list = ",\n".join(f"    '{pattern}'" for pattern in default_patterns())
    return (
        "# Generated by ForePass. It extends the gitleaks default rules and adds\n"
        "# a path allowlist so a scan skips vendored and generated files.\n"
        "[extend]\n"
        "useDefault = true\n\n"
        "[[allowlists]]\n"
        'description = "ForePass default path excludes"\n'
        "paths = [\n"
        f"{path_list}\n"
        "]\n"
    )
