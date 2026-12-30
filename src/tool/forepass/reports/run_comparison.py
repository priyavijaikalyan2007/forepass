# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d8c35e13-47bd-4a3f-af5b-00dba567243c
# Created: 2026

# COMPONENT: ForePassRunComparison
# PURPOSE: Compares two runs as the scan and `forepass diff` both do, from what each run recorded.
# RELATES: [[ForePassComparison]] [[ForePassDiffReport]] [[ForePassDiffCommand]] [[ForePassRunWriter]]
# FLOW: run folder or scan -> RunView -> compare_runs(previous, current) -> RunComparison -> diff.md
# SECURITY: A view holds fingerprints, rules, tools, and paths of its records, and no message text.

"""The comparison of two runs.

The scan writes `diff.md` against its baseline, and `forepass diff` compares two
finished runs. Both call `compare_runs`, so they agree (#505). An earlier
finding is fixed only when the current run looked for it and did not find it.
So the comparison sets apart each earlier finding that the current run:

- did not check, since its runner or unit did not run,
- suppressed, by a suppression entry or a ForePass comment,
- left out, since its path is out of the current run's scope,
- or did not cover, since it lies outside a slice.

A run before #505 recorded neither its suppressed findings nor its scope. A bare
findings file records neither too. The comparison then names what it cannot
prove.
"""

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import sarif
from forepass.normalizer import comparison
from forepass.normalizer import core as normalizer
from forepass.normalizer.comparison import ComparedFinding, DiffState, Entry
from forepass.runners import sarif_input, scan_scope
from forepass.runners.base import UnreadableOutput

FINDINGS_FILE = "findings.sarif"
UNCHECKED_FILE = "unchecked.sarif"
RECORD_FILE = "run.json"
# The property of an accepted-risk suppression that names its register entry, so a comparison counts entries.
REGISTER_KEY = "forepass/register_key"


@dataclass(frozen=True)
class RunView:
    """What a comparison reads of one run.

    Attributes:
        entries: The findings of the run.
        carried: The earlier findings that the run did not check, which it carried forward.
        suppressed: The fingerprints that a suppression removed, or None when the run did not record them.
        excluded: The path prefixes out of the run's scope, or None when the run did not record them.
        slice_paths: The paths of a code run's slice, or none for the whole target.
        suppression_entries: The suppression entries of the run, each with its source file, or None when the run
            did not record them.
        suppressed_by_entry: How many findings each suppression entry removed, by its index in the entries.
    """

    entries: list[Entry]
    carried: list[Entry] = field(default_factory=list)
    suppressed: frozenset[str] | None = None
    excluded: tuple[str, ...] | None = None
    slice_paths: tuple[str, ...] = ()
    suppression_entries: tuple[Mapping[str, object], ...] | None = None
    suppressed_by_entry: Mapping[int, int] = field(default_factory=dict)


@dataclass(frozen=True)
class RunComparison:
    """The change from one run to the next.

    Attributes:
        compared: Each finding that both runs covered, with its state.
        not_checked: The earlier findings that the current run did not check.
        suppressed: The earlier findings that the current run suppressed.
        out_of_scope: The earlier findings in a path that the current run left out.
        outside_slice: The findings in a path that only one of the runs covered.
        new_entries: Each suppression entry of the current run that the earlier run did not have, with how many
            findings it removed. None when the earlier run did not record its entries.
        current_entries: Each suppression entry of the current run, with how many findings it removed.
        limits: What the comparison cannot prove, since a run did not record it.
    """

    compared: list[ComparedFinding]
    not_checked: list[Entry] = field(default_factory=list)
    suppressed: list[Entry] = field(default_factory=list)
    out_of_scope: list[Entry] = field(default_factory=list)
    outside_slice: int = 0
    new_entries: list[tuple[Mapping[str, object], int]] | None = None
    current_entries: list[tuple[Mapping[str, object], int]] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)

    def fixed_issues(self) -> int:
        """Returns the fixed findings as issues, so two tools that report one issue count once (#505)."""
        return normalizer.merged_units(
            (item.tool_name, item.result) for item in self.compared if item.state is DiffState.ABSENT
        )

    def newly_accepted(self) -> list[ComparedFinding]:
        """Returns one finding for each register entry that the current run accepts and the earlier did not."""
        seen: set[str] = set()
        chosen: list[ComparedFinding] = []
        for item in sorted(self.compared, key=lambda item: (item.uri, item.start_line or 0, item.rule_id)):
            key = register_key(item.result) if item.newly_accepted else None
            if key is not None and key not in seen:
                seen.add(key)
                chosen.append(item)
        return chosen


def compare_runs(previous: RunView, current: RunView) -> RunComparison:
    """Compares the current run with an earlier run, from what each one recorded.

    Args:
        previous: The earlier run, or an empty view when there is no baseline.
        current: The current run.

    Returns:
        The comparison.
    """
    unchecked = {comparison.fingerprint_of(result) for _tool, result in current.carried} - {None}
    suppressed = current.suppressed or frozenset()
    excluded = current.excluded or ()
    kept: list[Entry] = []
    not_checked: list[Entry] = []
    removed: list[Entry] = []
    left_out: list[Entry] = []
    for entry in _unique([*previous.entries, *previous.carried]):
        fingerprint = comparison.fingerprint_of(entry[1])
        uri = scan_scope.uri_of(entry[1])
        if fingerprint in unchecked:
            not_checked.append(entry)
        elif fingerprint in suppressed:
            removed.append(entry)
        elif any(uri == prefix or uri.startswith(prefix.rstrip("/") + "/") for prefix in excluded):
            left_out.append(entry)
        else:
            kept.append(entry)
    # A code run on a slice looked only at its slice. So the comparison covers only the paths that both runs
    # covered, and a finding outside one run's slice is neither fixed nor new (#469).
    previous_slice = scan_scope.ScanScope(slice_paths=previous.slice_paths)
    current_slice = scan_scope.ScanScope(slice_paths=current.slice_paths)
    in_both = [entry for entry in kept if not current_slice.outside_slice(scan_scope.uri_of(entry[1]))]
    current_kept = [
        entry for entry in current.entries if not previous_slice.outside_slice(scan_scope.uri_of(entry[1]))
    ]
    outside = len(kept) - len(in_both) + len(current.entries) - len(current_kept)
    current_entries = [
        (entry, current.suppressed_by_entry.get(index, 0))
        for index, entry in enumerate(current.suppression_entries or ())
    ]
    new_entries = None
    if previous.suppression_entries is not None:
        earlier = {_entry_key(entry) for entry in previous.suppression_entries}
        new_entries = [(entry, count) for entry, count in current_entries if _entry_key(entry) not in earlier]
    return RunComparison(
        compared=comparison.compare(in_both, current_kept),
        not_checked=not_checked,
        suppressed=removed,
        out_of_scope=left_out,
        outside_slice=outside,
        new_entries=new_entries,
        current_entries=current_entries,
        limits=_limits(previous, current),
    )


def register_key(result: dict) -> str | None:
    """Returns the register entry that accepts a result, or its own fingerprint for a run before #505."""
    for item in result.get("suppressions") or ():
        properties = item.get("properties") if isinstance(item, dict) else None
        key = properties.get(REGISTER_KEY) if isinstance(properties, dict) else None
        if isinstance(key, str):
            return key
    return comparison.fingerprint_of(result) if sarif.accepted_risk(result) else None


def view_of_folder(findings: Path, log: dict) -> RunView:
    """Builds the view of a finished run from its findings file and the records beside it.

    Args:
        findings: The findings file. Only a file named findings.sarif in a run folder has records beside it.
        log: The findings file, as sarif_input.read_log_file read it.

    Raises:
        UnreadableOutput: If the unchecked.sarif file beside the findings file is unreadable (#525).
    """
    if findings.name != FINDINGS_FILE:
        return RunView(entries=comparison.entries_from_sarif(log))
    return view_of_run(log, _record_of(findings.with_name(RECORD_FILE)), _carried(findings))


def view_of_run(log: dict, record: Mapping[str, object], carried: list[Entry]) -> RunView:
    """Builds the view of a finished run from its findings, its run.json, and the findings that it carried forward.

    A run in a Git ref gives the same three files as a run folder, so both build their view here (#527).

    Args:
        log: The findings file, as sarif_input read it.
        record: The run.json of the run, or an empty mapping when ForePass could not read it.
        carried: The findings of the run's unchecked.sarif file, as sarif_input read it.
    """
    entries = comparison.entries_from_sarif(log)
    scope = record.get("scope") if isinstance(record.get("scope"), dict) else {}
    found_slice = record.get("slice") if isinstance(record.get("slice"), dict) else {}
    paths = found_slice.get("paths") if isinstance(found_slice.get("paths"), list) else []
    suppressed = record.get("suppressed")
    excluded = scope.get("excluded")
    entries_record = record.get("suppression_entries")
    by_entry: dict[int, int] = {}
    for item in suppressed if isinstance(suppressed, list) else ():
        index = item.get("entry") if isinstance(item, dict) else None
        if isinstance(index, int):
            by_entry[index] = by_entry.get(index, 0) + 1
    return RunView(
        entries=entries,
        carried=carried,
        suppressed=frozenset(
            str(item["fingerprint"]) for item in suppressed if isinstance(item, dict) and "fingerprint" in item
        ) if isinstance(suppressed, list) else None,
        excluded=tuple(str(item) for item in excluded) if isinstance(excluded, list) else None,
        slice_paths=tuple(str(item).strip("/") for item in paths if str(item).strip("/")),
        suppression_entries=tuple(item for item in entries_record if isinstance(item, dict))
        if isinstance(entries_record, list) else None,
        suppressed_by_entry=by_entry,
    )


def suppressed_records(
    report: normalizer.NormalizationReport, suppressions: Sequence[normalizer.Suppression]
) -> list[dict[str, object]]:
    """Records each finding that a suppression removed, with the index of its entry, and no message text."""
    records: list[dict[str, object]] = []
    for item in report.suppressed:
        record: dict[str, object] = {
            "fingerprint": item.fingerprint, "rule": item.rule_id, "tool": item.tool_name, "path": item.uri,
            "origin": item.origin,
        }
        index = next((number for number, entry in enumerate(suppressions) if entry is item.suppression), None)
        if item.origin == "configuration" and index is not None:
            record["entry"] = index
        records.append(record)
    return records


def entry_records(entries: Sequence[Mapping[str, object]], sources: Sequence[str]) -> list[dict[str, object]]:
    """Records each suppression entry with its source file. An entry from no file has the source "settings"."""
    return [
        {**dict(entry), "source": sources[index] if index < len(sources) else "settings"}
        for index, entry in enumerate(entries)
    ]


def current_view(
    report: normalizer.NormalizationReport,
    *,
    excluded: Sequence[str],
    slice_paths: Sequence[str],
    suppressed: Sequence[Mapping[str, object]],
    suppression_entries: Sequence[Mapping[str, object]],
) -> RunView:
    """Builds the view of the run that the scan just made, as view_of_folder would read it from its files."""
    by_entry: dict[int, int] = {}
    for item in suppressed:
        index = item.get("entry")
        if isinstance(index, int):
            by_entry[index] = by_entry.get(index, 0) + 1
    return RunView(
        entries=[(finding.tool_name, finding.result) for finding in report.findings],
        carried=list(report.unchecked_entries),
        suppressed=frozenset(str(item["fingerprint"]) for item in suppressed),
        excluded=tuple(excluded),
        slice_paths=tuple(str(item).strip("/") for item in slice_paths if str(item).strip("/")),
        suppression_entries=tuple(suppression_entries),
        suppressed_by_entry=by_entry,
    )


def entry_scope(entry: Mapping[str, object], quote: Callable[[str], str] = str) -> str:
    """Describes what a suppression entry covers, by its fields, with no message text of a finding.

    Args:
        entry: The suppression entry.
        quote: Formats each value of the entry, such as a Markdown code span (#524).
    """
    parts = [f"rule {quote(str(entry.get('rule', '*')))}"]
    for key in ("tool", "version"):
        if key in entry:
            parts.append(f"{key} {quote(str(entry[key]))}")
    if "message" in entry:
        parts.append("a message text")
    paths = entry.get("paths")
    parts.append(f"paths {', '.join(quote(str(item)) for item in paths)}" if isinstance(paths, list) else "every path")
    return ", ".join(parts)


def _limits(previous: RunView, current: RunView) -> list[str]:
    """Names what a comparison cannot prove, since a run did not record it."""
    limits: list[str] = []
    if current.suppressed is None or current.excluded is None:
        limits.append(
            "The current run did not record its suppressed findings or its scope, so a finding that it suppressed or"
            " omitted shows as fixed."
        )
    if previous.entries and previous.suppression_entries is None and current.suppression_entries:
        limits.append(
            "The earlier run did not record its suppression entries, so the comparison cannot tell which entries"
            " are new. It lists each entry of the current run."
        )
    return limits


def _entry_key(entry: Mapping[str, object]) -> str:
    """Returns the key of a suppression entry: each field and its source file."""
    return json.dumps(dict(entry), sort_keys=True, default=str)


def _unique(entries: Sequence[Entry]) -> list[Entry]:
    """Returns the entries with each fingerprint once, the first time it appears."""
    seen: set[str] = set()
    unique: list[Entry] = []
    for entry in entries:
        fingerprint = comparison.fingerprint_of(entry[1])
        if fingerprint is not None:
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
        unique.append(entry)
    return unique


def _record_of(path: Path) -> dict:
    """Reads a run.json beside a findings file, or an empty mapping, which the comparison names as a limit."""
    if not (path.is_file() or path.is_symlink()):
        return {}
    try:
        data = sarif_input.read_json(path, "A run record")
    except UnreadableOutput:
        return {}
    return data if isinstance(data, dict) else {}


def _carried(findings: Path) -> list[Entry]:
    """Returns the earlier findings that a run carried forward, from unchecked.sarif beside its findings file.

    Raises:
        UnreadableOutput: If the file is a link, or sarif_input.read_log_file refuses it (#525).
    """
    carried = findings.with_name(UNCHECKED_FILE)
    if not (carried.is_file() or carried.is_symlink()):
        return []
    return comparison.entries_from_sarif(sarif_input.read_log_file(carried, f"The file {carried}"))
