# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 721bf24e-d82e-43a3-b19a-c63a99fc494d
# Created: 2026

# COMPONENT: ForePassRunWriter
# PURPOSE: Writes the SARIF, summary, not-tested, and diff files for one run.
# RELATES: [[ForePassReports]] [[ForePassOutputLayout]] [[ForePassNormalizerCore]]
# FLOW: Track -> normalize -> write_run(layout, report, results) -> files
# SECURITY: Writes only through the layout guard, and reports every suppression.

"""The run report writer.

This writer takes the normalization report and the raw runner results and writes
the report files: the combined SARIF, a human summary, the not-tested report,
the diff from the baseline, and last the run record, run.json. It writes every
file through the layout's containment guard. The prose follows
instructions/LANGUAGE.md.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import file_kinds, sarif
from forepass.core.output_layout import OutputLayout
from forepass.normalizer.categories import category_counts
from forepass.normalizer.core import NormalizationReport
from forepass.reports import agent_brief, coverage, diff_report, escape, html_report, run_comparison, run_record
from forepass.runners import base
from forepass.runners.scan_scope import ScanScope

_LEVELS = ("error", "warning", "note")


def write_run(
    layout: OutputLayout,
    report: NormalizationReport,
    results: Sequence[base.RunnerResult],
    *,
    inputs: run_record.RunInputs,
    previous: run_comparison.RunView | None = None,
) -> dict[str, Path]:
    """Writes the report files for one run.

    Args:
        layout: The output layout for the run.
        report: The normalized findings, fixed fingerprints, and suppressions.
        results: The raw results of each runner, used for the not-tested report.
        inputs: The start time, the target, and the pinned tools, for run.json.
        previous: The baseline, as `forepass diff` would read it, or None for a run with no baseline.

    Returns:
        A mapping of the logical report name to the path written.
    """
    layout.ensure_inside(layout.run_dir)
    layout.run_dir.mkdir(parents=True, exist_ok=True)
    slice_paths = inputs.run_slice.get("paths", ()) if inputs.run_slice is not None else ()
    current = run_comparison.current_view(
        report, excluded=inputs.scope.excluded_prefixes(), slice_paths=slice_paths, suppressed=inputs.suppressed,
        suppression_entries=inputs.suppression_entries,
    )
    # With no baseline, each suppression entry is new, so the reports name it (D27).
    no_baseline = run_comparison.RunView(entries=[], suppression_entries=())
    compared = run_comparison.compare_runs(previous or no_baseline, current)

    written: dict[str, Path] = {}
    written["findings"] = _write(layout, "findings", _findings_sarif(report))
    if report.unchecked_entries:
        written["unchecked"] = _write(layout, "unchecked", _entries_sarif(report.unchecked_entries))
    written["summary"] = _write(layout, "summary", _summary_markdown(report, results, inputs, compared))
    written["agent_brief"] = _write(layout, "agent_brief", agent_brief.render(report))
    # What the run did not examine: the categories, the files, and the assets (#517).
    examined = coverage.assess(results, inputs.files, opengrep=inputs.opengrep_claims, templates=inputs.templates)
    narrowed = inputs.scope.has_exclusions()
    written["not_tested"] = _write(layout, "not_tested", _not_tested_markdown(results, examined, narrowed=narrowed))
    written["diff"] = _write(layout, "diff", diff_report.render_comparison(compared))
    written["report"] = _write(
        layout, "report", html_report.render(report, results, run_id=layout.run_id, examined=examined)
    )
    # run.json hashes every other file, so it is written last.
    record = run_record.build(
        inputs, run_id=layout.run_id, run_dir=layout.run_dir, results=results, examined=examined
    )
    written["run"] = _write(layout, "run", record, atomic=True)
    return written


def _write(layout: OutputLayout, name: str, content: str, *, atomic: bool = False) -> Path:
    """Writes one report file inside the guarded run directory.

    An atomic write renames a whole temporary file into place. run.json marks a finished run, so a later run never
    reads half of it (#504).
    """
    path = layout.ensure_inside(layout.report_path(name))
    if not atomic:
        path.write_text(content, encoding="utf-8")
        return path
    partial = layout.ensure_inside(path.with_name(f".{path.name}.partial"))
    partial.write_text(content, encoding="utf-8")
    partial.replace(path)
    return path


def _findings_sarif(report: NormalizationReport) -> str:
    """Builds one SARIF log, with a run per tool, from the present findings."""
    return _entries_sarif([(finding.tool_name, finding.result) for finding in report.findings])


def _entries_sarif(entries: Sequence[tuple[str, dict]]) -> str:
    """Builds one SARIF log, with a run per tool, from (tool name, SARIF result) pairs."""
    by_tool: dict[str, list[dict]] = {}
    for tool_name, result in entries:
        by_tool.setdefault(tool_name, []).append(result)

    runs: list[dict] = []
    for tool_name, results in by_tool.items():
        rules: dict[str, dict] = {}
        for result in results:
            rule_id = str(result.get("ruleId", ""))
            rules.setdefault(rule_id, {"id": rule_id})
        runs.append({"tool": {"driver": {"name": tool_name, "rules": list(rules.values())}}, "results": results})

    log = {"version": sarif.SARIF_VERSION, "$schema": sarif.SARIF_SCHEMA, "runs": runs}
    return json.dumps(log, indent=2, sort_keys=True) + "\n"


def _summary_markdown(
    report: NormalizationReport,
    results: Sequence[base.RunnerResult],
    inputs: run_record.RunInputs,
    compared: run_comparison.RunComparison,
) -> str:
    """Builds the human summary: counts, suppressions, and runner status."""
    merged = report.merged()
    counts = report.counts_by_state()
    # A fixed issue counts once, as a new one does, whatever tools reported it (#505).
    counts["fixed"] = compared.fixed_issues()
    levels = _level_counts(merged)

    lines = ["# ForePass run summary", "", "## Findings by state", ""]
    lines += [
        f"- new: {counts['new']}",
        f"- updated: {counts['updated']}",
        f"- existing: {counts['existing']}",
        f"- fixed: {counts['fixed']}",
        "",
    ]
    if report.unchecked:
        # A runner that did not run, or a unit that it could not check, says nothing about its earlier findings.
        lines[-1:-1] = [f"- not checked: {len(report.unchecked)}, since their runner or unit did not run"]
    lines += ["## Findings by level", ""]
    lines += [f"- {level}: {levels[level]}" for level in _LEVELS]
    if inputs.finding_level != "high":
        # The default fails only on an error, so a lower level says which new findings fail this run (#516).
        chosen = [level for level in _LEVELS if level in run_record.FINDING_LEVELS[inputs.finding_level]]
        failing = " or ".join(chosen) if len(chosen) < 3 else f"{', '.join(chosen[:-1])}, or {chosen[-1]}"
        lines += ["", f"A new {failing} fails this run, since its option is --finding-level {inputs.finding_level}."]
    lines += ["", *category_table(merged)]
    lines += ["", "## Suppressions", ""]
    lines.append(f"Active suppressions removed {report.suppressed_count()} finding(s).")
    lines.append("")
    for suppressed in report.suppressed:
        source = "a ForePass comment" if suppressed.origin == "comment" else "the suppression list"
        lines.append(
            f"- {suppressed.tool_name} {escape.code(suppressed.rule_id)} {escape.code(suppressed.uri)},"
            f" by {source}"
        )
    if report.suppressed:
        lines.append("")
    lines += _entry_lines(compared)
    lines += _accepted_risk_lines(report, inputs)
    lines += _scope_lines(inputs)
    lines += file_kind_lines(inputs.files)
    lines += _findings_lines(merged)
    lines += ["## Runners", "", "| Tool | Status | Complete | Note |", "|---|---|---|---|"]
    for result in results:
        lines.append(f"| {result.tool_id} | {result.status.name} | {_completeness(result)} | {_cell(result.message)} |")
    lines.append("")
    return "\n".join(lines)


# The most suffixes with no language that the summary names. run.json counts each one.
_MAX_SUFFIXES = 20


def file_kind_lines(detection: file_kinds.Detection | None) -> list[str]:
    """Builds the summary lines of the languages and the kinds of the files in the scope (#305)."""
    if detection is None:
        return []
    lines = ["## Languages and file kinds", ""]
    if not detection.files:
        return [*lines, "The scope holds no file.", ""]
    lines.append(f"ForePass detected these from the {len(detection.files)} file(s) in the scope, by their names, their"
                 " folders, and their first bytes. The setting file_kinds corrects a wrong detection.")
    lines += ["", "| Language | Files |", "|---|---|"]
    lines += [f"| {language} | {count} |" for language, count in detection.languages()]
    unnamed = detection.unnamed()
    if unnamed:
        shown = unnamed[:_MAX_SUFFIXES]
        # file_kinds shows only the safe characters of a suffix, since it is target text.
        names = ", ".join(f"{suffix} ({count})" for suffix, count in shown)
        more = f", and {len(unnamed) - len(shown)} more" if len(unnamed) > len(shown) else ""
        lines += ["", f"No language rule names {sum(count for _s, count in unnamed)} file(s): {names}{more}."]
    lines += ["", "| Kind | Files |", "|---|---|"]
    lines += [f"| {kind} | {count} |" for kind, count in detection.kinds()]
    if detection.corrected():
        lines += ["", f"The setting file_kinds set the language or the kind of {detection.corrected()} file(s)."]
    lines.append("")
    return lines


def _pattern_lines(scope: ScanScope) -> list[str]:
    """Builds the scan scope lines for the `.forepassignore` files and the setting exclude_patterns."""
    if not (scope.ignore_files or scope.exclude_patterns):
        return ["- No .forepassignore file or setting exclude_patterns excludes a path."]
    sources = [escape.code(path) for path in scope.ignore_files]
    if scope.exclude_patterns:
        sources.append(f"the setting exclude_patterns ({len(scope.exclude_patterns)} pattern(s))")
    return [f"- ForePass patterns from {', '.join(sources)}. {_cell(scope.pattern_message)}"]


def _slice_lines(inputs: run_record.RunInputs) -> list[str]:
    """Builds the scan scope lines of a slice: what the run covered, and the findings outside it."""
    if not inputs.run_slice or not any(inputs.run_slice.values()):
        return [f"- The run covered the whole target, with the command forepass {inputs.track}."]
    parts = []
    for key, label in (("paths", "path(s)"), ("modules", "module(s)"), ("classes", "class glob(s)")):
        values = inputs.run_slice.get(key, ())
        if values:
            parts.append(f"the {label} " + ", ".join(escape.code(value) for value in values))
    lines = [f"- The run covered a slice, with the command forepass {inputs.track}: {' and '.join(parts)}."]
    if "paths" in inputs.run_slice:
        lines.append(
            f"- The tools reported {inputs.outside_slice} finding(s) outside the slice, and the run dropped them."
            " A run of the slice compares only with the last run of the same slice."
        )
    return lines


def _scope_lines(inputs: run_record.RunInputs) -> list[str]:
    """Builds the scan scope section: the configured exclusions and the ignored files."""
    scope = inputs.scope
    lines = ["## Scan scope", ""]
    if scope.exclude_paths:
        excluded = ", ".join(escape.code(path) for path in scope.exclude_paths)
        lines.append(f"- The setting exclude_paths and an output folder inside the target exclude: {excluded}.")
    else:
        lines.append("- The setting exclude_paths and the output folder exclude nothing more.")
    lines += _pattern_lines(scope)
    lines.append(f"- Files that git ignores: {scope.ignored_state}. {_cell(scope.message)}")
    lines.append(f"- The tools reported {inputs.out_of_scope} finding(s) out of the scope, and the run dropped them.")
    lines += _slice_lines(inputs)
    if inputs.unmasked:
        lines.append(
            f"- {inputs.unmasked} path(s) out of the scope were past the most that a container can hide. So the tools"
            " that scan in a container read them, and the run still dropped their findings."
        )
    lines.append("")
    if inputs.unread_settings:
        names = ", ".join(escape.code(name) for name in inputs.unread_settings)
        lines += ["## Settings with no effect", ""]
        pronoun = "it" if len(inputs.unread_settings) == 1 else "them"
        lines.append(
            f"The configuration sets {names}. No command that ForePass runs reads {pronoun} yet, so the run"
            f" ignored {pronoun}."
        )
        lines.append("")
    return lines


def _accepted_risk_lines(report: NormalizationReport, inputs: run_record.RunInputs) -> list[str]:
    """Builds the accepted-risk section: accepted findings, expired entries, and unmatched entries.

    An entry names a fingerprint, not a path. So a run of a slice, or of the tools of one command, cannot tell
    an entry for a finding outside it from an entry that matches nothing anywhere, and the section says so.
    """
    lines = ["## Accepted risks", ""]
    accepted = report.accepted_risks
    if not accepted and not report.expired_risks and not report.unmatched_risks and not report.acceptance_ended:
        return lines + ["The accepted-risk register covers no finding in this run.", ""]

    lines.append(f"The register accepts {len(accepted)} finding(s). An accepted finding does not fail a run.")
    lines.append(f"New entries since the baseline: {len(report.newly_accepted)}.")
    lines.append("")
    if report.acceptance_ended:
        lines.append(
            f"Acceptance ended: {len(report.acceptance_ended)} finding(s) that the baseline accepted are active"
            " again. A high one fails each run while its entry has expired."
        )
        lines.append("")
    if accepted:
        newly = set(report.newly_accepted)
        lines += ["| Rule | Location | Reason | Review date | New |", "|---|---|---|---|---|"]
        for finding, entry in sorted(accepted, key=lambda pair: (pair[0].uri, pair[0].rule_id)):
            location = _finding_location(finding)
            new = "yes" if finding.fingerprint in newly else "no"
            review = entry.review_date.isoformat()
            rule, where = escape.code(finding.rule_id), escape.code(location)
            lines.append(f"| {rule} | {where} | {_cell(entry.reason)} | {review} | {new} |")
        lines.append("")
    if report.expired_risks:
        lines.append(f"Expired entries: {len(report.expired_risks)}. Their findings are active again.")
        lines.append("")
        for entry in report.expired_risks:
            lines.append(f"- {entry.fingerprint[:16]}, review date {entry.review_date.isoformat()}, expired")
        lines.append("")
    if report.unmatched_risks:
        lines.append(f"Entries that match no finding in this run: {len(report.unmatched_risks)}.")
        if inputs.track != "code" or (inputs.run_slice and any(inputs.run_slice.values())):
            lines.append(
                f"This run of forepass {inputs.track} covered only part of the checks or of the target. An entry for"
                " a finding outside that part matches nothing here, and a run of the whole target shows which"
                " entries match nothing at all."
            )
        lines.append("")
        for entry in report.unmatched_risks:
            lines.append(f"- {entry.fingerprint[:16]}, review date {entry.review_date.isoformat()}")
        lines.append("")
    return lines


def _finding_location(finding) -> str:
    """Returns the file and line of a normalized finding."""
    locations = finding.result.get("locations") or [{}]
    line = locations[0].get("physicalLocation", {}).get("region", {}).get("startLine")
    return f"{finding.uri}:{line}" if isinstance(line, int) else finding.uri


def _completeness(result: base.RunnerResult) -> str:
    """Says whether a runner's check completed, so a runner that ran on part of the target is not read as clean."""
    if base.incomplete(result):
        return "no"
    if base.awaits_setting(result):
        return "waits for a setting"
    if result.optional:
        return "off by your settings"
    return "nothing to check" if result.no_input else "yes"


def _item(label: str, message: str) -> list[str]:
    """Builds a list item for a runner's message, with each paragraph past the first indented under it (#294)."""
    first, *rest = escape.paragraphs(message)
    lines = [f"- {label}: {_cell(first)}"]
    for paragraph in rest:
        lines += ["", f"  {_cell(paragraph)}"]
    return lines


def _cell(text: str) -> str:
    """Makes untrusted text safe for Markdown prose or one table cell (#524)."""
    return escape.text(text)


def _findings_lines(merged: Sequence) -> list[str]:
    """Builds the findings table for the summary, or a clean-run note."""
    lines = ["## Findings", ""]
    if not merged:
        lines += ["This run reported no findings.", ""]
        return lines
    lines += ["| State | Level | Rule | Location | Tools |", "|---|---|---|---|---|"]
    for finding in merged:
        # A tool's name is the ID of its ForePass runner.
        tools = ", ".join(finding.tools)
        lines.append(
            f"| {finding.state.value} | {_cell(finding.level)} | {escape.code(finding.rule_id)}"
            f" | {escape.code(_location(finding))}"
            f" | {tools} |"
        )
    lines.append("")
    return lines


def _location(finding) -> str:
    """Returns a merged finding location as a file and an optional line."""
    return f"{finding.uri}:{finding.start_line}" if finding.start_line is not None else finding.uri


# The most unchecked files or units that not-tested.md lists for one runner. run.json lists each one.
_MAX_UNCHECKED = 50


def _not_tested_markdown(
    results: Sequence[base.RunnerResult], examined: coverage.Coverage | None = None, *, narrowed: bool = False
) -> str:
    """Lists what the run did not check: each incomplete check with its files and units, and each skip (#503).

    It also names each category that no check of the run can report, the files that no check read, the assets
    beyond the source tree, and the race-detection limit (#517).
    """
    lines = ["# What this run did not test", ""]
    incomplete = [result for result in results if base.incomplete(result)]
    waiting = [result for result in results if base.awaits_setting(result)]
    chosen = [result for result in results if result.optional and result.declined and not base.incomplete(result)]
    no_input = [result for result in results if result.no_input and not base.incomplete(result)]
    if not incomplete:
        lines += ["Each check that the run needed completed.", ""]
    else:
        lines += [
            "## Checks that did not complete",
            "",
            f"{len(incomplete)} check(s) did not complete, so the run exits with status 3 unless a new high finding"
            " gives 1. An earlier finding of such a check is not fixed, since the check did not look.",
            "",
        ]
        for result in incomplete:
            lines += _item(f"{result.tool_id} ({result.status.name})", result.message)
            for label, items in (("file or folder", result.unchecked_paths), ("unit", result.unchecked_units)):
                if items:
                    shown = sorted(items)[:_MAX_UNCHECKED]
                    more = len(items) - len(shown)
                    names = ", ".join(escape.code(item) for item in shown) + (f", and {more} more" if more else "")
                    lines.append(f"  - Not checked, {len(items)} {label}(s): {names}.")
        lines.append("")
    if waiting:
        lines += [
            "## Checks that wait for a setting",
            "",
            f"{len(waiting)} check(s) did not run, since each needs a setting that forepass.toml does not have. The"
            " run exits with status 4, unless a new high finding gives 1 or an incomplete check gives 3. The"
            ' setting unconfigured_checks = "exit-0" makes it exit 0. An earlier finding of such a check stays not'
            " checked.",
            "",
        ]
        lines += [line for result in waiting for line in _item(result.tool_id, result.message)]
        lines.append("")
    if chosen:
        lines += ["## Checks that your settings disable", ""]
        lines += [line for result in chosen for line in _item(result.tool_id, result.message)]
        lines.append("")
    if no_input:
        lines += ["## Checks with nothing to check", ""]
        lines += [line for result in no_input for line in _item(result.tool_id, result.message)]
        lines.append("")
    if examined is not None:
        lines += coverage_lines(examined, narrowed=narrowed)
    return "\n".join(lines)


def coverage_lines(examined: coverage.Coverage, *, narrowed: bool = False) -> list[str]:
    """Builds the not-tested lines of the categories, the unread files, the assets, and the race limit (#517).

    Args:
        examined: What the run examined.
        narrowed: Whether a slice, an exclusion, or an ignore file left paths out of the run's scope.
    """
    missing = examined.unexamined()
    lines = ["## Categories that no check examined", ""]
    if missing:
        lines.append(f"No check of this run can report a finding in {len(missing)} of the 19 categories:")
        lines += ["", *[f"- {row.number}, {row.name}" for row in missing], ""]
    else:
        lines += ["A check of this run can report each of the 19 categories.", ""]
    lines += [
        "## Checks by category",
        "",
        "Each row names the checks that ran and can report the category, and the files that they read. A check ran,"
        " but that does not mean it covers each defect of the category. A language of the target that a row does"
        " not name had no check of that category.",
        "",
        "| Category | Checks that ran | Files read |",
        "|---|---|---|",
    ]
    for row in examined.categories:
        checks = ", ".join(row.checks) or "None"
        read = ", ".join(row.read) or "None"
        lines.append(f"| {row.number}, {row.name} | {checks} | {read} |")
    lines.append("")
    if examined.unread is not None:
        lines += ["## Files that no check read", ""]
        if not examined.unread_total:
            lines += ["A check of this run read each file in the scope by its language.", ""]
        else:
            lines.append(
                f"No check of this run read {examined.unread_total} file(s) of the scope by its language. A secret"
                " scanner reads every file, so it is not counted here."
            )
            lines += ["", "| Language | Files |", "|---|---|"]
            lines += [f"| {language} | {count} |" for language, count in examined.unread]
            if examined.unread_suffixes:
                shown = examined.unread_suffixes[:_MAX_SUFFIXES]
                names = ", ".join(f"{suffix} ({count})" for suffix, count in shown)
                more = len(examined.unread_suffixes) - len(shown)
                lines.append(f"| No language, by suffix: {names}{f', and {more} more' if more else ''} |"
                             f" {sum(count for _s, count in examined.unread_suffixes)} |")
            lines += ["", "| Kind | Files |", "|---|---|"]
            lines += [f"| {kind} | {count} |" for kind, count in examined.unread_kinds]
            lines.append("")
        if narrowed:
            lines += [
                "The run's scope excludes some paths, which the summary lists under the scan scope. This report"
                " counts none of them.",
                "",
            ]
    lines += ["## Assets that the run did not examine", ""]
    lines.append("This run read only the source tree. These commands are planned, and none ran:")
    lines += ["", *[f"- {asset}: `{command}`" for asset, command in coverage.ASSETS], ""]
    lines += ["## The race-detection limit", "", coverage.race_limit(examined), ""]
    return lines


def _entry_lines(compared: run_comparison.RunComparison) -> list[str]:
    """Names each new suppression entry once, with its source file and what it covers, even when it matches nothing."""
    entries = compared.new_entries if compared.new_entries is not None else compared.current_entries
    if not entries:
        return []
    title = "New suppression entries" if compared.new_entries is not None else "Suppression entries of this run"
    lines = [f"### {title}", ""]
    if compared.new_entries is None:
        lines += ["The baseline did not record its entries, so this run cannot tell which are new.", ""]
    lines += [
        f"- {_source(entry)}: {run_comparison.entry_scope(entry, escape.code)}. It removed {count} finding(s)."
        for entry, count in entries
    ]
    return [*lines, ""]


def _source(entry: dict) -> str:
    """Returns the file of a suppression entry as a code span, or "settings" for settings that no file gave."""
    source = entry.get("source", "settings")
    return "settings" if source == "settings" else escape.code(source)


def category_table(merged: Sequence) -> list[str]:
    """Builds the Markdown table of finding counts by category and level."""
    lines = ["## Findings by category and level", ""]
    rows = category_counts(merged, _LEVELS)
    if not rows:
        return lines + ["This run reported no findings.", ""]
    lines += ["| Category | error | warning | note | Total |", "|---|---|---|---|---|"]
    for label, counts in rows:
        cells = " | ".join(str(counts[level]) for level in _LEVELS)
        lines.append(f"| {label} | {cells} | {sum(counts.values())} |")
    lines.append("")
    return lines


def _level_counts(merged: Sequence) -> dict[str, int]:
    """Counts the merged findings by level."""
    counts = {level: 0 for level in _LEVELS}
    for finding in merged:
        if finding.level in counts:
            counts[finding.level] += 1
    return counts
