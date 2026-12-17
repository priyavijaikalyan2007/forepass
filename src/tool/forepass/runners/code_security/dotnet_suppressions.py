# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6c3abfd1-8026-4b48-9bf2-6b9752eb2ee1
# Created: 2026

# COMPONENT: ForePassDotnetSuppressions
# PURPOSE: Finds analyzers a target has disabled, so the report shows every suppression.
# RELATES: [[ForePassDotnetRunner]] [[ForePassSarif]]
# FLOW: target files (.editorconfig, project, props) -> disabled_notes -> note findings
# SECURITY: Reads only configuration files for rule identifiers, never source code.

"""The .NET disabled-analyzer reader.

The .NET analyzers run inside the target's own build, so a target can turn a
rule off. A rule set to the "none" severity never appears in the compiler
output at all, so the scan cannot see that it was skipped. The brief requires
that every suppression is shown, so this reader finds the disabled rules by a
static read of the target's configuration and reports each one as a note.

It reads three places: the "none" severity in an .editorconfig or .globalconfig,
and the NoWarn list in a project file or a props file. It reports only the rules
in the families the runner injects and the compiler's logic warnings, so a
disabled plain compiler warning is not noise.
"""

import os
import re
from pathlib import Path

from forepass.core import sarif
from forepass.normalizer import categories
from forepass.runners import exclusions

_DISABLED_RULE_ID = "dotnet.analyzer-disabled"

# The analyzer families the runner injects. A disabled rule outside these is not
# reported, because it is not a security analyzer this runner would have run.
_TRACKED_PREFIX = re.compile(r"^(?:CA|SCS|RCS)\d+$")

# dotnet_diagnostic.<ID>.severity = none in an editorconfig or globalconfig.
_PER_RULE_NONE = re.compile(
    r"dotnet_diagnostic\.([A-Za-z]+\d+)\.severity\s*=\s*none", re.IGNORECASE
)
# A bulk switch that disables all analyzer diagnostics, or a whole category.
_BULK_NONE = re.compile(
    r"dotnet_analyzer_diagnostic(?:\.category-[A-Za-z]+)?\.severity\s*=\s*none",
    re.IGNORECASE,
)
# The contents of a <NoWarn> element in a project or props file.
_NOWARN = re.compile(r"<NoWarn>(.*?)</NoWarn>", re.IGNORECASE | re.DOTALL)

_EDITORCONFIG_NAMES = (".editorconfig", ".globalconfig")
_PROJECT_SUFFIXES = (".csproj", ".vbproj", ".fsproj", ".props", ".targets")
_SKIP_DIRS = frozenset(exclusions.DEFAULT_EXCLUDE_DIRS) | {".forepass"}


def _tracked(rule: str) -> bool:
    """Returns whether a disabled rule is one the runner reports: an injected family or a logic warning."""
    return bool(_TRACKED_PREFIX.match(rule)) or rule.upper() in categories.DOTNET_LOGIC_RULES


def disabled_notes(target_path: Path) -> list[sarif.Finding]:
    """Returns one note per analyzer the target has disabled.

    Args:
        target_path: The target root to read, unchanged.

    Returns:
        A note finding for each disabled rule, deduplicated by rule and file.
    """
    notes: list[sarif.Finding] = []
    seen: set[tuple[str, str]] = set()
    for path in _config_files(target_path):
        relative = path.relative_to(target_path).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule in _disabled_rules(path.name, text):
            key = (rule, relative)
            if key not in seen:
                seen.add(key)
                notes.append(_note(rule, relative))
    return notes


def _config_files(target_path: Path):
    """Yields the editorconfig, project, and props files under the target."""
    for dirpath, dirnames, filenames in os.walk(target_path):
        dirnames[:] = [name for name in dirnames if name not in _SKIP_DIRS]
        base = Path(dirpath)
        for name in filenames:
            if name in _EDITORCONFIG_NAMES or Path(name).suffix.lower() in _PROJECT_SUFFIXES:
                yield base / name


def _disabled_rules(file_name: str, text: str) -> list[str]:
    """Returns the tracked rule identifiers a file disables."""
    rules: list[str] = []
    if file_name in _EDITORCONFIG_NAMES:
        rules += [rule for rule in _PER_RULE_NONE.findall(text) if _tracked(rule)]
        if _BULK_NONE.search(text):
            rules.append("all-analyzers")
    else:
        for block in _NOWARN.findall(text):
            for token in re.split(r"[;,\s]+", block):
                token = token.strip()
                # NoWarn takes a compiler warning by its number alone, such as 1718.
                if token.isdigit():
                    token = f"CS{int(token):04d}"
                if _tracked(token):
                    rules.append(token)
    return rules


def _note(rule: str, relative_path: str) -> sarif.Finding:
    """Builds a note finding that records one disabled analyzer."""
    if rule == "all-analyzers":
        message = f"All analyzer diagnostics are disabled in {relative_path}, so this scan could not run them."
    else:
        message = f"Analyzer {rule} is disabled in {relative_path}, so this scan could not report it."
    return sarif.Finding(
        rule_id=_DISABLED_RULE_ID,
        message=message,
        uri=relative_path,
        start_line=None,
        level="note",
        fingerprint_key=f"{rule}:{relative_path}",
    )
