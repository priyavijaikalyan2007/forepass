# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: c6554af5-fb79-47bc-992b-fd4bf1ea4267
# Created: 2026

# COMPONENT: ForePassDotnetConverter
# PURPOSE: Converts the Roslyn compiler SARIF (ErrorLog) into ForePass findings.
# RELATES: [[ForePassDotnetRunner]] [[ForePassSarif]]
# FLOW: compiler ErrorLog SARIF files -> to_findings_from_dir -> list of sarif.Finding
# SECURITY: Reads the rule, file, line, and message through sarif_input, which treats each log as untrusted (#522).
#           It reads only regular files of the log folder, each under a size cap. It never reads a region snippet.

"""The .NET output converter.

The .NET compiler writes SARIF through its ErrorLog property, one file per
project and per target framework. Each file holds the analyzer diagnostics for
that compilation. This converter reads those files and keeps the findings that
belong in a security pre-pass.

It keeps the built-in security analyzer rules (the CA prefix) and the Security
Code Scan rules (the SCS prefix). It keeps the Roslynator rules (the RCS prefix),
the built-in performance rules (the CA18xx range), and the dispose rules. It
lowers them to the note level by default, because they are maintainability,
performance, and resource use, per decision D33. The setting `note_categories`
can keep the compiler's level for them instead. It drops the plain compiler
diagnostics (the CS prefix) and any other prefix, which would otherwise flood a
security report.

A SARIF result region can carry a code snippet, which may hold a secret. This
converter never reads the region snippet, so no source text reaches a report.
"""

import re
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer import categories
from forepass.runners import base, sarif_input

_SARIF_LEVELS = {"error", "warning", "note"}

# The category map decides which rules the runner keeps: the security rules, the
# logic rules, Roslynator, and the performance and dispose rules. A rule in a
# note category is a note unless the setting `note_categories` leaves its
# category out. A rule with no category, such as a plain compiler warning, is
# dropped.
_CATEGORY_MAP = categories.CategoryMap()

_LABEL = "A SARIF log of the compiler"
# Security Code Scan reports a Web.config or an .aspx finding at no location, and names the file and line in its
# message, such as "Request validation has been disabled in /work/src/Web.config(4): <pages ... />." (#538).
_FILE_IN_MESSAGE = re.compile(r"^(?P<head>.+?) in (?P<path>/\S.*?)\((?P<line>[1-9][0-9]{0,8})\): ")


def to_findings_from_dir(
    directory: Path,
    *,
    mount_prefix: str = "/work/src",
    honor_in_source: bool = True,
    source_root: Path | None = None,
    note_categories: frozenset[str] = categories.NOTE_CATEGORIES,
    unreadable: list[str] | None = None,
) -> list[sarif.Finding]:
    """Converts every SARIF file in a directory into findings, deduplicated.

    A build writes one SARIF file per project and per target framework, so the
    same finding can appear in several files. This collapses duplicates by the
    rule, the file, and the line, so a multi-framework build reports each
    finding once.

    Args:
        directory: The folder that holds the compiler SARIF files.
        mount_prefix: The container path at which the scratch source was
            mounted, stripped from each file path.
        honor_in_source: Whether to drop a result that the source suppressed.
        source_root: The target root, read to key each finding on its source
            line, so the fingerprint survives a line move. None keeps no key.
        note_categories: The categories reported as notes, from the setting
            `note_categories`.
        unreadable: A list that gets the name of each SARIF file that does not parse (#503).

    Returns:
        The deduplicated findings from every SARIF file in the folder.
    """
    if not directory.is_dir():
        return []
    seen: set[tuple[str, str, int | None]] = set()
    findings: list[sarif.Finding] = []
    for path in sorted(directory.glob("*.sarif")):
        try:
            # The build wrote the folder, so a link or a file past the size cap is not a log of the compiler.
            if path.is_symlink() or not path.is_file() or path.stat().st_size > sarif_input.MAX_LOG_BYTES:
                raise base.UnreadableOutput(f"{_LABEL} is not a regular file under the size cap.")
            text = path.read_text(encoding="utf-8")
            read = to_findings(
                text, mount_prefix=mount_prefix, honor_in_source=honor_in_source, note_categories=note_categories
            )
        except (OSError, UnicodeDecodeError, base.UnreadableOutput):
            if unreadable is not None:
                unreadable.append(path.name)
            continue
        for finding in read:
            key = (finding.rule_id, finding.uri, finding.start_line)
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return line_keys.with_line_keys(findings, source_root)


def to_findings(
    text: str,
    *,
    mount_prefix: str = "/work/src",
    honor_in_source: bool = True,
    note_categories: frozenset[str] = categories.NOTE_CATEGORIES,
) -> list[sarif.Finding]:
    """Converts one compiler SARIF document into findings.

    The compiler applies `#pragma warning disable` and `SuppressMessage` itself,
    and it keeps each such result in its log with an "inSource" suppression. The
    default inline mode drops those results. A stricter mode keeps them.

    Args:
        text: The SARIF log as text.
        mount_prefix: The container path to strip from each file path.
        honor_in_source: Whether to drop a result that the source suppressed.
        note_categories: The categories reported as notes.

    Returns:
        The kept findings.

    Raises:
        base.UnreadableOutput: If the text is not a SARIF log with a list of runs, as the compiler always writes.
    """
    findings: list[sarif.Finding] = []
    for run in sarif_input.read_runs(text, _LABEL):
        levels = sarif.rule_levels(run)
        for result in sarif_input.results_of(run, _LABEL):
            if honor_in_source and sarif.suppressed_in_source(result):
                continue
            finding = _finding_from_result(result, mount_prefix, levels, note_categories)
            if finding is not None:
                findings.append(finding)
    return findings


def enabled_rules(text: str) -> frozenset[str]:
    """Returns the rules that a build ran and that ForePass reports, from the compiler's SARIF log (#298).

    The log describes each analyzer rule with its default configuration. Its invocation lists each rule whose
    configuration differs in the build, such as a rule that an AnalysisMode or a global config turned on. Such an
    override replaces the default: a rule that is off by default and on in the build has the override
    `{"level": "warning"}` alone. A rule is enabled unless its configuration says `"enabled": false` or the level
    "none". The compiler's own warnings have no
    descriptor, so the rules of the logic category that the compiler gives are added.

    Raises:
        base.UnreadableOutput: If the text is not a SARIF log with a list of runs, as the compiler always writes.
    """
    enabled: set[str] = set()
    for run in sarif_input.read_runs(text, _LABEL):
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        rules = driver.get("rules") if isinstance(driver, dict) else None
        invocations = run.get("invocations")
        overrides: dict[str, dict] = {}
        for invocation in invocations if isinstance(invocations, list) else []:
            items = invocation.get("ruleConfigurationOverrides") if isinstance(invocation, dict) else None
            for item in items if isinstance(items, list) else []:
                descriptor = item.get("descriptor") if isinstance(item, dict) else None
                configuration = item.get("configuration") if isinstance(item, dict) else None
                if isinstance(descriptor, dict) and isinstance(configuration, dict):
                    overrides[str(descriptor.get("id"))] = configuration
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
                continue
            default = rule.get("defaultConfiguration")
            configuration = overrides.get(rule["id"], default if isinstance(default, dict) else {})
            on = configuration.get("enabled", True) is not False and configuration.get("level") != "none"
            if on and _CATEGORY_MAP.category_of("dotnet", rule["id"]) is not None:
                enabled.add(rule["id"])
    return frozenset(enabled | {rule for rule in categories.DOTNET_LOGIC_RULES if rule.startswith("CS")})


def _finding_from_result(
    result: dict, mount_prefix: str, levels: dict[str, str], note_categories: frozenset[str]
) -> sarif.Finding | None:
    """Builds a finding from one result, or None when it is dropped or names no file.

    Raises:
        base.UnreadableOutput: If a field that ForePass reads has the wrong shape, or the path leaves the target.
    """
    rule_id = sarif_input.rule_id(result, _LABEL)
    if not rule_id:
        return None
    level = _level_for(rule_id, sarif.result_level(result, levels), note_categories)
    if level is None:
        return None  # a rule prefix we do not report
    location = sarif_input.physical_location(result, _LABEL)
    uri = sarif_input.artifact_uri(location, _LABEL) if location is not None else None
    if location is None or uri is None:
        return _finding_from_message(result, rule_id, mount_prefix, level)
    return sarif.Finding(
        rule_id=rule_id,
        message=sarif_input.message_text(result, _LABEL) or rule_id,
        uri=sarif_input.target_path(uri, mount_prefix, _LABEL),
        start_line=sarif_input.region_line(location, "startLine", _LABEL),
        level=level,
    )


def _finding_from_message(result: dict, rule_id: str, mount_prefix: str, level: str) -> sarif.Finding | None:
    """Builds a finding from a result with no location whose message names a file of the target, or returns None.

    The message keeps only its text before the file, since the rest quotes the file's line, which can hold a value.

    Raises:
        base.UnreadableOutput: If the path that the message names leaves the target.
    """
    match = _FILE_IN_MESSAGE.match(sarif_input.message_text(result, _LABEL) or "")
    if match is None or not match.group("path").startswith(mount_prefix.rstrip("/") + "/"):
        return None
    return sarif.Finding(
        rule_id=rule_id,
        message=f"{match.group('head')}.",
        uri=sarif_input.target_path(match.group("path"), mount_prefix, _LABEL),
        start_line=int(match.group("line")),
        level=level,
    )


def _level_for(rule_id: str, raw_level: object, note_categories: frozenset[str]) -> str | None:
    """Returns the report level for a rule, or None when the rule is dropped."""
    category = _CATEGORY_MAP.category_of("dotnet", rule_id)
    if category is None:
        return None
    if category in note_categories:
        return "note"
    # A category that the setting took off the note list keeps the tool's level.
    return raw_level if raw_level in _SARIF_LEVELS else "warning"
