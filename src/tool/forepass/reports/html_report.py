# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 234d7585-1f99-4157-8333-d8742c78c733
# Created: 2026

# COMPONENT: ForePassHtmlReport
# PURPOSE: Renders a self-contained HTML report for one run, to open in a browser.
# RELATES: [[ForePassReports]] [[ForePassNormalizerCore]]
# FLOW: run_writer -> html_report.render(report, results, run_id) -> HTML string
# SECURITY: Escapes every piece of tool text, because tool output is untrusted.

"""The self-contained HTML report.

This writer renders one run as a single HTML file with no external stylesheet or
script, so a reader opens it in a browser without a server. Every piece of tool
text is escaped, because tool output is untrusted. The page supports a light and
a dark color scheme.
"""

import html
from collections.abc import Sequence

from forepass.normalizer.categories import category_counts
from forepass.normalizer.core import MergedFinding, NormalizationReport
from forepass.reports import coverage
from forepass.reports import escape as untrusted
from forepass.runners import base

_LEVELS = ("error", "warning", "note")

_STYLE = """
:root {
  color-scheme: light dark;
  --fg: #1a1a1a;
  --bg: #ffffff;
  --muted: #666;
  --line: #ddd;
  --error: #b00020;
  --warning: #8a6d00;
}
@media (prefers-color-scheme: dark) {
  :root {
    --fg: #e6e6e6;
    --bg: #1a1a1a;
    --muted: #999;
    --line: #333;
    --error: #ff6b6b;
    --warning: #e0b000;
  }
}
body {
  font-family: ui-sans-serif, system-ui, sans-serif;
  color: var(--fg);
  background: var(--bg);
  margin: 0;
  padding: 24px;
  line-height: 1.5;
}
main { max-width: 960px; margin: 0 auto; }
h1 { font-size: 1.5rem; }
h2 { font-size: 1.15rem; border-bottom: 1px solid var(--line); padding-bottom: 4px; margin-top: 2rem; }
.counts { display: flex; flex-wrap: wrap; gap: 12px; padding: 0; list-style: none; }
.counts li { border: 1px solid var(--line); border-radius: 8px; padding: 8px 14px; }
.counts strong { font-size: 1.25rem; display: block; }
table { border-collapse: collapse; width: 100%; font-size: 0.95rem; }
th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
.level-error { color: var(--error); font-weight: 600; } .level-warning { color: var(--warning); }
.muted { color: var(--muted); } code { font-family: ui-monospace, monospace; }
"""


def escape(value: object) -> str:
    """Escapes text for HTML, with each control and hidden character shown as a question mark (#524)."""
    return html.escape(untrusted.visible(value))


def render(
    report: NormalizationReport,
    results: Sequence[base.RunnerResult],
    *,
    run_id: str,
    examined: coverage.Coverage | None = None,
) -> str:
    """Renders the run as a self-contained HTML document.

    Args:
        report: The normalized findings for the run.
        results: The raw runner results, used for the not-tested section.
        run_id: The run identifier, shown in the title and heading.
        examined: What the run examined, for the categories that no check examined and the unread files (#517).

    Returns:
        The complete HTML document as a string.
    """
    counts = report.counts_by_state()
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>ForePass run {escape(run_id)}</title>",
        f"<style>{_STYLE}</style></head><body><main>",
        f"<h1>ForePass run <code>{escape(run_id)}</code></h1>",
        _counts_section(counts, report),
        _category_section(report.merged()),
        _findings_section(report.merged()),
        _suppressions_section(report),
        _not_tested_section(results),
        _coverage_section(examined) if examined is not None else "",
        "</main></body></html>",
    ]
    return "\n".join(parts)


def _counts_section(counts: dict[str, int], report: NormalizationReport) -> str:
    """Renders the count cards for the run."""
    cards = [
        ("new", counts["new"]),
        ("updated", counts["updated"]),
        ("existing", counts["existing"]),
        ("fixed", counts["fixed"]),
        ("suppressed", report.suppressed_count()),
    ]
    if report.unchecked:
        cards.insert(4, ("not checked", len(report.unchecked)))
    items = "".join(f"<li><strong>{value}</strong>{escape(label)}</li>" for label, value in cards)
    return f'<ul class="counts">{items}</ul>'


def _category_section(findings: Sequence[MergedFinding]) -> str:
    """Renders the table of finding counts by category and level."""
    rows = category_counts(findings, _LEVELS)
    if not rows:
        return ""
    header = "<tr><th>Category</th>" + "".join(f"<th>{level}</th>" for level in _LEVELS) + "<th>Total</th></tr>"
    body = "".join(
        f"<tr><td>{escape(label)}</td>"
        + "".join(f"<td>{counts[level]}</td>" for level in _LEVELS)
        + f"<td>{sum(counts.values())}</td></tr>"
        for label, counts in rows
    )
    return f"<h2>Findings by category and level</h2><table>{header}{body}</table>"


def _findings_section(findings: Sequence[MergedFinding]) -> str:
    """Renders the findings table, or a clean-run note."""
    if not findings:
        return '<h2>Findings</h2><p class="muted">This run reported no findings.</p>'
    rows = "".join(_finding_row(finding) for finding in findings)
    header = "<tr><th>State</th><th>Level</th><th>Rule</th><th>Location</th><th>Tools</th></tr>"
    return f"<h2>Findings</h2><table>{header}{rows}</table>"


def _finding_row(finding: MergedFinding) -> str:
    """Renders one findings-table row with every field escaped."""
    level = str(finding.level)
    location = escape(finding.uri)
    if finding.start_line is not None:
        location += f":{finding.start_line}"
    return (
        f"<tr><td>{escape(finding.state.value)}</td>"
        f'<td class="level-{escape(level)}">{escape(level)}</td>'
        f"<td><code>{escape(finding.rule_id)}</code></td>"
        f"<td><code>{location}</code></td>"
        f"<td>{escape(', '.join(finding.tools))}</td></tr>"
    )


def _suppressions_section(report: NormalizationReport) -> str:
    """Renders the suppressions that removed findings, for transparency."""
    if not report.suppressed:
        return ""
    items = "".join(
        f"<li><code>{escape(item.rule_id)}</code> {escape(item.uri)}</li>" for item in report.suppressed
    )
    return f"<h2>Suppressed ({report.suppressed_count()})</h2><ul>{items}</ul>"


def _message(message: str) -> str:
    """Returns a runner's message for a list item, with each paragraph past the first in a <p> of its own (#294)."""
    first, *rest = untrusted.paragraphs(message)
    return escape(first) + "".join(f"<p>{escape(paragraph)}</p>" for paragraph in rest)


def _not_tested_section(results: Sequence[base.RunnerResult]) -> str:
    """Renders what the run did not check: the checks that did not complete, and the checks that were off (#503)."""
    incomplete = [result for result in results if base.incomplete(result)]
    waiting = [result for result in results if base.awaits_setting(result)]
    chosen = [result for result in results if result.optional and result.declined and not base.incomplete(result)]
    parts: list[str] = []
    if incomplete:
        items = "".join(
            f"<li><code>{escape(result.tool_id)}</code> ({escape(result.status.name)}): {_message(result.message)}"
            + _unchecked_note(result) + "</li>"
            for result in incomplete
        )
        parts.append(
            "<h2>Checks that did not complete</h2><p>The run exits with status 3 unless a new high finding gives 1."
            f" not-tested.md lists each file that a check did not read.</p><ul>{items}</ul>"
        )
    if waiting:
        items = "".join(
            f"<li><code>{escape(result.tool_id)}</code>: {_message(result.message)}</li>" for result in waiting
        )
        parts.append(
            "<h2>Checks that wait for a setting</h2><p>The run exits with status 4. A new high finding gives 1"
            " instead, and an incomplete check gives 3. The setting unconfigured_checks = \"exit-0\" makes it"
            " exit 0.</p>"
            f"<ul>{items}</ul>"
        )
    if chosen:
        items = "".join(
            f"<li><code>{escape(result.tool_id)}</code>: {_message(result.message)}</li>" for result in chosen
        )
        parts.append(f"<h2>Checks that your settings disable</h2><ul>{items}</ul>")
    return "".join(parts)


def _coverage_section(examined: coverage.Coverage) -> str:
    """Renders the categories that no check examined, the count of unread files, and the race limit (#517)."""
    missing = examined.unexamined()
    items = "".join(f"<li>{escape(row.number)}, {escape(row.name)}</li>" for row in missing)
    parts = [
        "<h2>Categories that no check examined</h2>",
        f"<ul>{items}</ul>" if missing else "<p>A check of this run can report each of the 19 categories.</p>",
    ]
    if examined.unread is not None and examined.unread_total:
        # A table, since the list of languages grows with the target (#294).
        rows = "".join(f"<tr><td>{escape(name)}</td><td>{count}</td></tr>" for name, count in examined.unread)
        parts.append(
            f"<h2>Files that no check read</h2><p>No check read {examined.unread_total} file(s)."
            " not-tested.md lists the rest by suffix, and the checks of each category.</p>"
            + (f"<table><tr><th>Language</th><th>Files</th></tr>{rows}</table>" if rows else "")
        )
    parts.append(f"<h2>The race-detection limit</h2><p>{escape(coverage.race_limit(examined))}</p>")
    return "".join(parts)


def _unchecked_note(result: base.RunnerResult) -> str:
    """Counts the files and units that a check did not read, in a paragraph of its own.

    A paragraph of its own, since the message's last paragraph can already hold 6 sentences (#294).
    """
    counts = [f"{len(items)} {label}(s)" for label, items in (("file or folder", result.unchecked_paths),
                                                                ("unit", result.unchecked_units)) if items]
    return f"<p>Not checked: {', '.join(counts)}.</p>" if counts else ""
