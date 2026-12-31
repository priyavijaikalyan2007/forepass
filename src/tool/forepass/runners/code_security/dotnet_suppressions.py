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

It reads four places: the severity "none" or "silent" in an .editorconfig or a
global config, the NoWarn list in a project file or a props file, and the actions
"None" and "Hidden" in a rule set. The compiler's log shows no trace of its own
warnings once they are hidden, so this reader is the only check of them (#541). It reports only the rules
in the families the runner injects and the compiler's logic warnings, so a
disabled plain compiler warning is not noise.
"""

import os
import re
from pathlib import Path

from forepass.core import sarif
from forepass.normalizer import categories
from forepass.runners import exclusions

DISABLED_RULE_ID = "dotnet.analyzer-disabled"
GENERATED_RULE_ID = "dotnet.generated-code"

# The analyzer families the runner injects. A disabled rule outside these is not
# reported, because it is not a security analyzer this runner would have run.
_TRACKED_PREFIX = re.compile(r"^(?:CA|SCS|RCS)\d+$")

# dotnet_diagnostic.<ID>.severity = none in an editorconfig or globalconfig. The severity "silent" hides a rule's
# findings as "none" does, though the build still runs the rule (#541).
_PER_RULE_NONE = re.compile(
    r"dotnet_diagnostic\.([A-Za-z]+\d+)\.severity\s*=\s*(?:none|silent)\b", re.IGNORECASE
)
# A bulk switch that disables all analyzer diagnostics, or a whole category.
_BULK_NONE = re.compile(
    r"dotnet_analyzer_diagnostic(?:\.category-[A-Za-z]+)?\.severity\s*=\s*(?:none|silent)\b",
    re.IGNORECASE,
)
# The contents of a <NoWarn> element in a project or props file.
_NOWARN = re.compile(r"<NoWarn>(.*?)</NoWarn>", re.IGNORECASE | re.DOTALL)

_EDITORCONFIG_NAMES = (".editorconfig", ".globalconfig")
# A global config can have any name, such as quiet.globalconfig, and a project names it.
_GLOBALCONFIG_SUFFIX = ".globalconfig"
_RULE_SET_SUFFIX = ".ruleset"
# A rule that a rule set turns off or hides.
_RULE_SET_OFF = re.compile(r"<Rule\s+Id\s*=\s*\"([A-Za-z]+\d+)\"\s+Action\s*=\s*\"(?:None|Hidden)\"", re.IGNORECASE)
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
            if _config_kind(name) is not None:
                yield base / name


def _config_kind(name: str) -> str | None:
    """Returns the kind of a file that can disable a rule: "config", "rule set", or "project", or None."""
    suffix = Path(name).suffix.lower()
    if name in _EDITORCONFIG_NAMES or suffix == _GLOBALCONFIG_SUFFIX:
        return "config"
    if suffix == _RULE_SET_SUFFIX:
        return "rule set"
    return "project" if suffix in _PROJECT_SUFFIXES else None


def _disabled_rules(file_name: str, text: str) -> list[str]:
    """Returns the tracked rule identifiers a file disables."""
    rules: list[str] = []
    kind = _config_kind(file_name)
    if kind == "rule set":
        rules += [rule for rule in _RULE_SET_OFF.findall(text) if _tracked(rule)]
    elif kind == "config":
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
        rule_id=DISABLED_RULE_ID,
        message=message,
        uri=relative_path,
        start_line=None,
        level="note",
        fingerprint_key=f"{rule}:{relative_path}",
    )


# The markers that make Roslyn call a file generated, from its GeneratedCodeUtilities. Security Code Scan and
# Roslynator skip generated code, so a marker on hand-written code hides their findings (#541).
_GENERATED_SUFFIXES = (".designer", ".generated", ".g", ".g.i")
_GENERATED_PREFIX = "temporarygeneratedfile_"
_GENERATED_HEADER = re.compile(r"<auto-?generated", re.IGNORECASE)
# The bare name, so a namespace such as Visual Basic's Global., and a place after another attribute, still match. A
# rare extra note is better than a silent miss.
_GENERATED_ATTRIBUTE = re.compile(r"\bGeneratedCode(?:Attribute)?\s*\(")
_GENERATED_CONFIG = re.compile(r"^\s*generated_code\s*=\s*true\s*(?:[#;].*)?$", re.IGNORECASE | re.MULTILINE)
_SOURCE_SUFFIXES = (".cs", ".vb")
_ANALYZERS = "the analyzers that skip generated code, such as Security Code Scan and Roslynator,"


def generated_notes(target_path: Path, check: bool) -> list[sarif.Finding]:
    """Returns one note per file that a generated-code marker keeps from the analyzers that skip generated code.

    With `check`, the runner overrides the markers of a name, a header, and an .editorconfig in the build's copy,
    so only the `[GeneratedCode]` attribute still hides code. With `skip`, each marker does.

    Args:
        target_path: The target root to read, unchanged.
        check: Whether the setting `dotnet_generated_code` is "check".

    Returns:
        A note finding for each marked file, at the attribute's line when the attribute marks it.
    """
    notes: list[sarif.Finding] = []
    for dirpath, dirnames, filenames in os.walk(target_path):
        dirnames[:] = sorted(name for name in dirnames if name not in _SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            relative = path.relative_to(target_path).as_posix()
            if name == ".editorconfig":
                if not check and _GENERATED_CONFIG.search(_read(path)):
                    notes.append(_generated_note(relative, None, f"{relative} marks files as generated, so "
                                                                 f"{_ANALYZERS} did not check them."))
                continue
            if not name.lower().endswith(_SOURCE_SUFFIXES):
                continue
            text = _read(path)
            line = _attribute_line(text)
            if line is not None:
                notes.append(_generated_note(relative, line, f"{relative} marks code with [GeneratedCode], so "
                                                             f"{_ANALYZERS} did not check it."))
            elif not check and (_generated_name(name) or _GENERATED_HEADER.search(_leading_comments(text))):
                notes.append(_generated_note(relative, None, f"{relative} is marked as generated, so {_ANALYZERS} "
                                                             'did not check it. The setting dotnet_generated_code = '
                                                             '"check" checks it.'))
    return notes


def _read(path: Path) -> str:
    """Returns a file's text, or "" when it cannot be read."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _attribute_line(text: str) -> int | None:
    """Returns the line of the first [GeneratedCode] attribute in a source file, outside a comment line, or None."""
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.lstrip().startswith(("//", "'", "*", "/*")) and _GENERATED_ATTRIBUTE.search(line):
            return number
    return None


def _generated_name(name: str) -> bool:
    """Returns whether Roslyn calls a file generated by its name, such as Digest.g.cs."""
    lowered = name.lower()
    stem = lowered.rsplit(".", 1)[0]
    return lowered.startswith(_GENERATED_PREFIX) or stem.endswith(_GENERATED_SUFFIXES)


def _leading_comments(text: str) -> str:
    """Returns the comment lines at the start of a source file, where Roslyn looks for an <auto-generated> header."""
    lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if not stripped.startswith(("//", "/*", "*", "'")):
            break
        lines.append(stripped)
    return "\n".join(lines)


def _generated_note(relative_path: str, line: int | None, message: str) -> sarif.Finding:
    """Builds a note finding that records code that the analyzers of generated code skipped."""
    return sarif.Finding(
        rule_id=GENERATED_RULE_ID,
        message=message,
        uri=relative_path,
        start_line=line,
        level="note",
        fingerprint_key=f"generated:{relative_path}",
    )
