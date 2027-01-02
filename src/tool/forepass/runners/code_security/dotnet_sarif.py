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

import os
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from forepass.core import line_keys, sarif
from forepass.normalizer import categories
from forepass.runners import base, sarif_input

_SARIF_LEVELS = {"error", "warning", "note"}
_LEVEL_RANK = {"note": 0, "warning": 1, "error": 2}

# The category map decides which rules the runner keeps: the security rules, the
# logic rules, Roslynator, and the performance and dispose rules. A rule in a
# note category is a note unless the setting `note_categories` leaves its
# category out. A rule with no category, such as a plain compiler warning, is
# dropped.
_CATEGORY_MAP = categories.CategoryMap()

_LABEL = "A SARIF log of the compiler"
# The SARIF level that the compiler writes for each default severity. It writes Hidden as "note", like Info.
_SEVERITY_LEVELS = {"Hidden": "note", "Info": "note", "Warning": "warning", "Error": "error"}
_SEVERITY_RANK = {"Hidden": 0, "Info": 1, "Warning": 2, "Error": 3}
_PROJECT_SUFFIXES = frozenset({".csproj", ".vbproj", ".fsproj"})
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
    floors: dict[str, str] | None = None,
    dropped: frozenset[str] = frozenset(),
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
        floors: The lowest level of each rule, from the image's baseline, so a target cannot lower a finding (#541).
        dropped: The rules whose findings the settings keep out of the report, from `dropped_rules` (#546).

    Returns:
        The deduplicated findings from every SARIF file in the folder.
    """
    if not directory.is_dir():
        return []
    seen: set[tuple[str, str, int | None]] = set()
    findings: list[sarif.Finding] = []
    for path, project in logs_with_projects(directory, source_root):
        try:
            # The build wrote the folder, so a link or a file past the size cap is not a log of the compiler.
            if path.is_symlink() or not path.is_file() or path.stat().st_size > sarif_input.MAX_LOG_BYTES:
                raise base.UnreadableOutput(f"{_LABEL} is not a regular file under the size cap.")
            text = path.read_text(encoding="utf-8")
            read = to_findings(
                text, mount_prefix=mount_prefix, honor_in_source=honor_in_source, note_categories=note_categories,
                project=project, floors=floors, dropped=dropped,
            )
        except (OSError, UnicodeDecodeError, base.UnreadableOutput):
            if unreadable is not None:
                unreadable.append(path.relative_to(directory).as_posix())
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
    project: str | None = None,
    floors: dict[str, str] | None = None,
    dropped: frozenset[str] = frozenset(),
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
        project: The target-relative project file that the log belongs to, which a result with no location names,
            or None to drop such a result.
        floors: The lowest level of each rule. A target's configuration can lower a rule, such as to the severity
            suggestion, but a finding keeps the level of ForePass's own configuration (#541).
        dropped: The rules whose findings the settings keep out of the report (#546).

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
            if sarif_input.rule_id(result, _LABEL) in dropped:
                continue
            finding = _finding_from_result(result, mount_prefix, levels, note_categories, project, floors or {})
            if finding is not None:
                findings.append(finding)
    return findings


def read_rule_defaults(text: str) -> dict[str, frozenset[tuple[str, bool]]]:
    """Reads the image's table of each analyzer rule's default severity (#540).

    Each line holds a rule, its default severity, and whether it is enabled by default, split by tabs. Two analyzers
    can describe one rule in two ways, so a rule can hold more than one row.

    Raises:
        base.UnreadableOutput: If a line does not hold the three fields, or the table holds no rule.
    """
    rows: dict[str, set[tuple[str, bool]]] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 3 or fields[1] not in _SEVERITY_LEVELS or fields[2] not in ("True", "False"):
            raise base.UnreadableOutput("A line of the .NET rule table is not a rule.")
        rows.setdefault(fields[0], set()).add((fields[1], fields[2] == "True"))
    if not rows:
        raise base.UnreadableOutput("The .NET rule table holds no rule.")
    return {rule: frozenset(found) for rule, found in rows.items()}


def dropped_rules(defaults: dict[str, frozenset[tuple[str, bool]]], *, taste: str = "drop",
                  hidden: str = "report") -> frozenset[str]:
    """Returns the rules whose findings the settings keep out of the report (#546).

    Args:
        defaults: Each rule's default severity and enabled state, from the image's table.
        taste: The setting `taste_rules`. "drop" drops each style and naming rule.
        hidden: The setting `hidden_rules`. "drop" drops each rule whose authors made it Hidden, by each of its rows.
    """
    dropped = set(categories.DOTNET_TASTE_RULES) if taste == "drop" else set()
    if hidden == "drop":
        dropped.update(rule for rule, rows in defaults.items() if rows and all(row[0] == "Hidden" for row in rows))
    return frozenset(dropped)


def enabled_rules(text: str, defaults: dict[str, frozenset[tuple[str, bool]]],
                  dropped: frozenset[str] | None = None) -> frozenset[str]:
    """Returns the rules that a build reports and that ForePass reports, from the compiler's SARIF log (#298).

    The compiler's own warnings have no descriptor, so the compiler warnings that ForePass names are added: its
    logic warnings and its maintainability warnings (#546). See `reported_levels`.

    Args:
        text: The SARIF log of a build.
        defaults: Each rule's default severity and enabled state, from the image's table.
        dropped: The rules that the settings keep out of the report, or None for the default settings.

    Raises:
        base.UnreadableOutput: As `reported_levels` does.
    """
    dropped = dropped_rules(defaults) if dropped is None else dropped
    rules = frozenset(reported_levels(text, defaults)) - dropped
    named = {rule for rule in categories.DOTNET_LOGIC_RULES if rule.startswith("CS")}
    return rules | named | categories.DOTNET_COMPILER_MAINTAINABILITY


def reported_levels(text: str, defaults: dict[str, frozenset[tuple[str, bool]]], *,
                    known_only: bool = False) -> dict[str, str]:
    """Returns each analyzer rule that a build reports and that ForePass reports, with its level in the build.

    The log describes each analyzer rule with its default configuration. Its invocation lists each rule whose
    configuration differs in the build, such as a rule that an AnalysisMode or a global config turned on. Such an
    override replaces the default: a rule that is off by default and on in the build has the override
    `{"level": "warning"}` alone. A rule is enabled unless its configuration says `"enabled": false` or the level
    "none".

    The log writes a rule that is Hidden by default with the level "note", the same as an Info rule, and the build
    never reports a Hidden rule. So a rule with no override counts only when the image's table says it is not
    Hidden (#540). The log writes an override only when the build's configuration differs from the default. So an
    override of "note" on an Info rule that is on by default means Hidden, and on a Hidden rule it means Info (#541).
    On an Info rule that is off by default, it means Info (#546).

    Args:
        text: The SARIF log of a build.
        defaults: Each rule's default severity and enabled state, from `read_rule_defaults`.
        known_only: Whether to read a rule that the table does not place by the log's own level, in place of
            failing. A target can bring its own analyzer, or its own version of one, which the table does not
            describe. Such a rule keeps the log's level, since only the table tells Info from Hidden.

    Raises:
        base.UnreadableOutput: If the text is not a SARIF log with a list of runs, as the compiler always writes, or
            if the table has no single row for a reported rule, or a row that disagrees with the log, unless
            `known_only` is set.
    """
    reported: dict[str, str] = {}
    for run in sarif_input.read_runs(text, _LABEL):
        overrides = _overrides(run)
        for rule in _descriptors(run):
            if _CATEGORY_MAP.category_of("dotnet", rule["id"]) is None:
                continue
            default = rule.get("defaultConfiguration")
            default = default if isinstance(default, dict) else {}
            try:
                severity: str | None = _default_severity(rule["id"], default, defaults)
            except base.UnreadableOutput:
                if not known_only:
                    raise
                severity = None
            configuration = overrides.get(rule["id"])
            if configuration is None:
                configuration = default
                if severity == "Hidden":
                    continue
            elif severity == "Info" and configuration.get("level") == "note" and default.get("enabled", True):
                # The override of an Info rule that is on by default changes its severity, so "note" means Hidden.
                # On a rule that is off by default, it turns the rule on as Info, as the image's config does (#546).
                continue
            if configuration.get("enabled", True) is not False and configuration.get("level") != "none":
                level = configuration.get("level", default.get("level", "warning"))
                level = level if level in _SARIF_LEVELS else "warning"
                # Two analyzers can describe one rule, and the build reports it at the higher level (#546).
                earlier = reported.get(rule["id"])
                if earlier is None or _LEVEL_RANK[level] > _LEVEL_RANK[earlier]:
                    reported[rule["id"]] = level
    return reported


# The start of the compiler's message for AD0001. The rest holds the exception's stack trace, which ForePass never
# quotes. A .NET type name holds only these characters.
_ANALYZER_FAILURE = re.compile(r"Analyzer '([\w.+`]{1,200})' threw an exception of type '([\w.+`]{1,200})'")
# The compiler ends the message with the IDs of the rules of the analyzer that threw, from CreateDisablingMessage in
# Roslyn's AnalyzerExecutor.cs (#550).
_ANALYZER_RULES = re.compile(r"Suppress the following diagnostics to disable this analyzer: ([\w, ]{1,20000})")
_RULE_ID = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")


@dataclass(frozen=True)
class AnalyzerFailure:
    """An analyzer that threw an exception during a build (#549).

    Attributes:
        analyzer: The analyzer's full type name, or None when the message does not name it in the compiler's form.
        exception: The full type name of the exception, or None with the analyzer.
        rules: The IDs of the analyzer's rules, or None when the message does not list them (#550).
    """

    analyzer: str | None
    exception: str | None
    rules: frozenset[str] | None


def analyzer_failures(text: str) -> list[AnalyzerFailure]:
    """Returns each analyzer that threw an exception during a build (#549).

    The compiler logs each failure as AD0001, once for each symbol where the analyzer threw. The last line of its
    message lists the analyzer's rules.

    Raises:
        base.UnreadableOutput: If the text is not a SARIF log with a list of runs.
    """
    failures: list[AnalyzerFailure] = []
    for run in sarif_input.read_runs(text, _LABEL):
        results = run.get("results")
        for result in results if isinstance(results, list) else []:
            if not isinstance(result, dict) or result.get("ruleId") != "AD0001":
                continue
            message = result.get("message")
            body = str(message.get("text", "")) if isinstance(message, dict) else ""
            match = _ANALYZER_FAILURE.match(body)
            lines = body.strip().splitlines()
            listed = _ANALYZER_RULES.fullmatch(lines[-1].strip()) if lines else None
            rules = frozenset(part.strip() for part in listed.group(1).split(",")) if listed else None
            if rules is not None and not all(_RULE_ID.fullmatch(rule) for rule in rules):
                rules = None
            failures.append(AnalyzerFailure(analyzer=match.group(1) if match else None,
                                            exception=match.group(2) if match else None, rules=rules))
    return failures


# The compiler's own warnings for a source generator that threw while it started or ran, from the C# compiler
# (CS8784, CS8785) and the Visual Basic compiler (BC42501, BC42502). The message names only the generator's short
# type name, and a generator can drop code that the analyzers read, so each counts as a gap in the scan, whoever
# added the generator, per decision D50 (#550).
_GENERATOR_FAILURES = frozenset({"CS8784", "CS8785", "BC42501", "BC42502"})
_CREATE_FAILURE = re.compile(r"An instance of analyzer [\w.+`]{1,200} cannot be created from (.{1,500}?) : ")
_NEWER_COMPILER = re.compile(r"Analyzer assembly '(.{1,500}?)' cannot be used because ")
# The warnings for an analyzer assembly that did not run, with the pattern of the assembly's path in the message, from
# the resources of the image's compilers: an analyzer that the compiler could not create (CS8032, BC42376), an
# assembly that it could not load (CS8034, BC42378), and one that needs a newer compiler (CS9057, BC42506) (#550).
_ASSEMBLY_FAILURES = {
    "CS8032": _CREATE_FAILURE,
    "BC42376": _CREATE_FAILURE,
    "CS8034": re.compile(r"Unable to load Analyzer assembly (.{1,500}?) : "),
    "BC42378": re.compile(r"Unable to load analyzer assembly (.{1,500}?) : "),
    "CS9057": _NEWER_COMPILER,
    "BC42506": _NEWER_COMPILER,
}
# The folders that the image's own analyzers load from: the SDK and its packs, and the image's package folder, which
# holds Roslynator and Security Code Scan. A target's own packages restore under the work mount (#550).
_IMAGE_TOOL_ROOTS = ("/usr/share/dotnet/", "/forepass/")


def _generator_head(step: str) -> re.Pattern[str]:
    """Returns the pattern of a generator failure's message up to the exception's type, for a step such as
    "initialize"."""
    return re.compile(rf"(Generator '[\w.+`]{{1,200}}' failed to {step}\. .{{1,200}}? Exception was of type "
                      r"'[\w.+`]{1,200}')")


# Each part of such a message before the exception's message, from the resources of the image's compilers. The rest
# quotes the exception's message and stack trace, which can hold any text, so a report never shows it (#550).
_TOOL_FAILURE_HEADS = {
    "CS8032": re.compile(r"(An instance of analyzer [\w.+`]{1,200} cannot be created from )(.{1,500}?) : "),
    "BC42376": re.compile(r"(An instance of analyzer [\w.+`]{1,200} cannot be created from )(.{1,500}?) : "),
    "CS8034": re.compile(r"(Unable to load Analyzer assembly )(.{1,500}?) : "),
    "BC42378": re.compile(r"(Unable to load analyzer assembly )(.{1,500}?) : "),
    "CS8784": _generator_head("initialize"),
    "BC42501": _generator_head("initialize"),
    "CS8785": _generator_head("generate source"),
    "BC42502": _generator_head("generate source"),
}


def tool_failure_message(rule_id: str, text: str) -> str:
    """Returns the message of a compiler warning for a tool that did not run, without the exception's text (#550).

    An assembly keeps only its file name. A message of another form keeps only the warning's ID.
    """
    pattern = _TOOL_FAILURE_HEADS.get(rule_id)
    if pattern is None:
        return text
    match = pattern.match(text)
    if match is None:
        return f"The compiler reported {rule_id}, a tool that did not run."
    if match.lastindex == 2:
        return f"{match.group(1)}{PurePosixPath(match.group(2)).name}."
    return f"{match.group(1)}."


def tool_failure_gaps(text: str) -> frozenset[str]:
    """Returns each compiler warning of the log for a tool that did not run, whose failure is a gap in the scan (#550).

    A source generator's failure always is. An analyzer assembly's failure is a gap when the assembly is one of the
    image's own, or when the message names no path. The failure of a target's own assembly loses no finding that
    ForePass reports: the comparison with the image's stub build names an image rule that did not run.

    Raises:
        base.UnreadableOutput: If the text is not a SARIF log with a list of runs.
    """
    found: set[str] = set()
    for run in sarif_input.read_runs(text, _LABEL):
        results = run.get("results")
        for result in results if isinstance(results, list) else []:
            rule_id = result.get("ruleId") if isinstance(result, dict) else None
            if rule_id in _GENERATOR_FAILURES:
                found.add(str(rule_id))
            elif rule_id in _ASSEMBLY_FAILURES:
                message = result.get("message")
                body = str(message.get("text", "")) if isinstance(message, dict) else ""
                match = _ASSEMBLY_FAILURES[str(rule_id)].match(body)
                if match is None or posixpath.normpath(match.group(1)).startswith(_IMAGE_TOOL_ROOTS):
                    found.add(str(rule_id))
    return frozenset(found)


@dataclass(frozen=True)
class LogEvidence:
    """What one project's log shows about the analyzers that ran on it (#541).

    Attributes:
        descriptors: Each rule that an analyzer of the build described, so each rule that could run.
        hidden: Each rule whose findings the build's configuration hid, such as with the severity "silent", NoWarn,
            or a warning level of 0. The compiler marks such a rule as suppressed by an "external" source.
    """

    descriptors: frozenset[str]
    hidden: frozenset[str]


def log_evidence(text: str) -> LogEvidence:
    """Reads what one project's log shows about the analyzers that ran on it.

    Raises:
        base.UnreadableOutput: If the text is not a SARIF log with a list of runs.
    """
    descriptors: set[str] = set()
    hidden: set[str] = set()
    for run in sarif_input.read_runs(text, _LABEL):
        for rule in _descriptors(run):
            descriptors.add(rule["id"])
            properties = rule.get("properties")
            if not isinstance(properties, dict) or str(properties.get("isEverSuppressed")).lower() != "true":
                continue
            kinds = properties.get("suppressionKinds")
            if isinstance(kinds, list) and "external" in kinds:
                hidden.add(rule["id"])
    return LogEvidence(descriptors=frozenset(descriptors), hidden=frozenset(hidden))


def _descriptors(run: dict) -> list[dict]:
    """Returns each rule descriptor of a run that has a string ID."""
    driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
    rules = driver.get("rules") if isinstance(driver, dict) else None
    return [rule for rule in rules if isinstance(rule, dict) and isinstance(rule.get("id"), str)] \
        if isinstance(rules, list) else []


def _overrides(run: dict) -> dict[str, dict]:
    """Returns the configuration that the build gave each rule that differs from its default."""
    overrides: dict[str, dict] = {}
    invocations = run.get("invocations")
    for invocation in invocations if isinstance(invocations, list) else []:
        items = invocation.get("ruleConfigurationOverrides") if isinstance(invocation, dict) else None
        for item in items if isinstance(items, list) else []:
            descriptor = item.get("descriptor") if isinstance(item, dict) else None
            configuration = item.get("configuration") if isinstance(item, dict) else None
            if isinstance(descriptor, dict) and isinstance(configuration, dict):
                overrides[str(descriptor.get("id"))] = configuration
    return overrides


def _default_severity(rule: str, default: dict, defaults: dict[str, frozenset[tuple[str, bool]]]) -> str:
    """Returns a rule's default severity from the image's table, checked against the log's default configuration.

    Two analyzers can describe one rule, as two of the SDK's source generators do. The rows that fit the log's
    default count, and the highest of them wins, as in the image's global config (#546).

    Raises:
        base.UnreadableOutput: If the table has no row for the rule, or no row that fits the log, so the table does
            not belong to the image that built the log.
    """
    rows = defaults.get(rule, frozenset())
    if not rows:
        raise base.UnreadableOutput(f"The .NET rule table has no row for {rule}.")
    # The log leaves out the level "warning" and the state "enabled", since those are SARIF's defaults.
    fitting = [severity for severity, on in rows
               if _SEVERITY_LEVELS[severity] == default.get("level", "warning") and on == default.get("enabled", True)]
    if not fitting:
        raise base.UnreadableOutput(f"The .NET rule table disagrees with the build log on {rule}.")
    return max(fitting, key=_SEVERITY_RANK.__getitem__)


def _finding_from_result(
    result: dict, mount_prefix: str, levels: dict[str, str], note_categories: frozenset[str],
    project: str | None = None, floors: dict[str, str] | None = None,
) -> sarif.Finding | None:
    """Builds a finding from one result, or None when it is dropped or names no file.

    Raises:
        base.UnreadableOutput: If a field that ForePass reads has the wrong shape, or the path leaves the target.
    """
    rule_id = sarif_input.rule_id(result, _LABEL)
    if not rule_id:
        return None
    level = _level_for(rule_id, sarif.result_level(result, levels), note_categories, (floors or {}).get(rule_id))
    if level is None:
        return None  # a rule prefix we do not report
    location = sarif_input.physical_location(result, _LABEL)
    uri = sarif_input.artifact_uri(location, _LABEL) if location is not None else None
    if location is None or uri is None:
        return _finding_from_message(result, rule_id, mount_prefix, level, project)
    return sarif.Finding(
        rule_id=rule_id,
        message=sarif_input.message_text(result, _LABEL) or rule_id,
        uri=sarif_input.target_path(uri, mount_prefix, _LABEL),
        start_line=sarif_input.region_line(location, "startLine", _LABEL),
        level=level,
    )


def _finding_from_message(result: dict, rule_id: str, mount_prefix: str, level: str,
                          project: str | None = None) -> sarif.Finding | None:
    """Builds a finding from a result with no location, or returns None.

    A message that names a file of the target gives that file and line. The message keeps only its text before the
    file, since the rest quotes the file's line, which can hold a value. Any other result is about the whole
    assembly, such as CA1824, so it names the project file of its log with no line (#539).

    Raises:
        base.UnreadableOutput: If the path that the message names leaves the target.
    """
    text = tool_failure_message(rule_id, sarif_input.message_text(result, _LABEL) or "")
    match = _FILE_IN_MESSAGE.match(text)
    if match is None or not match.group("path").startswith(mount_prefix.rstrip("/") + "/"):
        if project is None:
            return None
        return sarif.Finding(rule_id=rule_id, message=text or rule_id, uri=project, start_line=None, level=level)
    return sarif.Finding(
        rule_id=rule_id,
        message=f"{match.group('head')}.",
        uri=sarif_input.target_path(match.group("path"), mount_prefix, _LABEL),
        start_line=int(match.group("line")),
        level=level,
    )


def logs_with_projects(directory: Path, source_root: Path | None) -> list[tuple[Path, str | None]]:
    """Returns each SARIF log under the folder, with the target-relative project file that it belongs to, or None.

    analyzers.targets writes each log to <project path>/<framework>.sarif, so the folder names its project exactly
    (#542). A log at the top of the folder, or under a folder that names no project file of the target, has no
    project. The walk does not follow a link, since the build wrote the folder.
    """
    logs: list[tuple[Path, str | None]] = []
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames.sort()
        folder = Path(dirpath)
        project = project_of_log(f"{folder.relative_to(directory).as_posix()}/log.sarif", source_root)
        logs += [(folder / name, project) for name in sorted(filenames) if name.endswith(".sarif")]
    return logs


def project_of_log(relative: str, source_root: Path | None) -> str | None:
    """Returns the target-relative project file of a log, from its path under the folder of logs, or None.

    The folder of a log is its project's path, such as A/App.csproj for A/App.csproj/net10.0.sarif (#542). A
    file-based program's virtual project is the program's path with .csproj added, so the folder A/app.cs.csproj
    names the program A/app.cs when the target holds no such project file (#548).
    """
    folder = PurePosixPath(relative).parent
    if source_root is None or folder.suffix not in _PROJECT_SUFFIXES:
        return None
    if (source_root / folder).is_file():
        return folder.as_posix()
    program = folder.with_suffix("")
    if folder.suffix == ".csproj" and program.suffix == ".cs" and (source_root / program).is_file():
        return program.as_posix()
    return None


def _level_for(rule_id: str, raw_level: object, note_categories: frozenset[str],
               floor: str | None = None) -> str | None:
    """Returns the report level for a rule, or None when the rule is dropped.

    A category that the setting took off the note list keeps the tool's level, but never below the rule's floor.
    """
    category = _CATEGORY_MAP.category_of("dotnet", rule_id)
    if category is None:
        return None
    if category in note_categories:
        return "note"
    level = raw_level if raw_level in _SARIF_LEVELS else "warning"
    if floor in _LEVEL_RANK and _LEVEL_RANK[floor] > _LEVEL_RANK[level]:
        return floor
    return level
