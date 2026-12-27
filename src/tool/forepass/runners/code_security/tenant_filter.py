# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ad3216c8-9e39-4cc0-a417-a2f20a766e17
# Created: 2026

# COMPONENT: ForePassTenantFilterCheck
# PURPOSE: Row T03-07: a vector search without the tenant filter that the target's other searches have (#473).
# RELATES: [[ForePassOpengrepRunner]] [[ForePassOpengrepAiJavaRules]] [[ForePassConfiguration]]
# FLOW: Opengrep's collector rules -> each search and run-time filter -> compare with the tenant column -> findings
# SECURITY: Reads the target's own source files, read-only, within the target folder. Writes nothing.

"""The T03-07 check: a vector search without the tenant filter that the target's other searches have.

A tenant filter is right or wrong only beside the other searches of the target. So Opengrep's collector rules
find each vector search, and each filter that a call sets at run time. This module reads the source text of each
search and sorts it:

- "column": the search filters on the tenant column, which the setting `[tenancy]` names.
- "other": its filter is in view, as a literal expression or a variable that the file defines once, and does not
  name the column. A filter that joins parts, such as with `.and(...)`, `&&`, or `+`, can hold the column in a
  part out of view, so it is "unknown".
- "none": the search sets no filter.
- "unknown": its filter is out of view, such as a helper call, a lambda, a parameter, or a field.

The group is the whole target, since `[tenancy]` describes the whole target. When the searches that filter on the
column are more than the share `outlier_share` of the searches in view, each search in view without the column
is an outlier and a finding. A search whose filter is out of view is never a finding.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path

from forepass.core import sarif
from forepass.core.configuration import Tenancy

# The rule identifiers of the collectors. Their results stay out of the report.
COLLECTOR_PREFIX = "forepass.collect."
_SEARCH = "forepass.collect.ai.java.vector-search"
_RUNTIME_FILTER = "forepass.collect.ai.java.vector-search-runtime-filter"
# The rule of each finding, which row T03-07 gives category 3.
RULE_ID = "forepass.ai.java.vector-search-without-tenant-filter"
ROW = "T03-07"
# A filter call of LangChain4j or Spring AI. Its argument follows the open parenthesis.
_FILTER_CALL = re.compile(r"\.(?:filter|filterExpression|dynamicFilter)\(")
# The constructor of a LangChain4j search request, whose last argument is the filter.
_REQUEST_CONSTRUCTOR = re.compile(r"new\s+EmbeddingSearchRequest\s*\(")
# A filter expression whose whole text is in view: a LangChain4j metadata key, a Spring AI expression builder, or a
# Spring AI text expression. A lambda of dynamicFilter may lead with its parameter, such as `query -> ...`.
_IN_VIEW = re.compile(
    r"^(?:\(?\s*\w*\s*\)?\s*->\s*)?(?:(?:MetadataFilterBuilder\.)?metadataKey\(|new\s+FilterExpressionBuilder\(|\")"
)
_NAME = re.compile(r"^[A-Za-z_]\w*$")
# A filter that joins parts: LangChain4j's and(), or(), and not(), Spring AI's builder and text operators, or a
# string joined with +.
_COMPOSED = re.compile(r"\.(?:and|or|not)\(|\bnew\s+(?:And|Or|Not)\(|&&|\|\||\b(?:AND|OR|NOT)\b|\+")
# A file of a vector search names the package of its library. Another library can have a class of the same name,
# such as the SearchRequest of Keycloak's SCIM client.
_AI_PACKAGES = ("dev.langchain4j.", "org.springframework.ai.")
# The kinds of search that can take a filter at run time, through Spring AI's FILTER_EXPRESSION parameter.
_RUNTIME_KINDS = re.compile(r"QuestionAnswerAdvisor|VectorStoreDocumentRetriever")
# An Opengrep comment that hides a finding of the check, on the line of the search or the line before it.
_NOSEM = re.compile(r"\bnosem(?:grep)?\s*:\s*([\w.,\s-]+)")


@dataclass(frozen=True)
class Site:
    """One result of a collector rule.

    Attributes:
        rule_id: The collector's rule identifier.
        uri: The file, relative to the target root.
        start_line: The first line of the call, from 1.
        end_line: The last line of the call.
        suppressed: Whether a `nosem` comment hides the result, as Opengrep marks it.
        start_column: The first column of the call, from 1, or 0 when it is not known.
        end_column: The column after the call, or 0 when it is not known.
    """

    rule_id: str
    uri: str
    start_line: int
    end_line: int
    suppressed: bool = False
    start_column: int = 0
    end_column: int = 0


@dataclass(frozen=True)
class Outcome:
    """What the check found.

    Attributes:
        findings: One finding for each search without the tenant filter that most searches have.
        note: A sentence for the runner's note, or "".
    """

    findings: tuple[sarif.Finding, ...] = ()
    note: str = ""


def collected(stdout: str, *, mount_prefix: str) -> list[Site]:
    """Returns each result of a collector rule in Opengrep's SARIF output."""
    try:
        log = json.loads(stdout)
    except ValueError:
        return []
    sites: list[Site] = []
    for run in log.get("runs", []) if isinstance(log, dict) else []:
        for result in run.get("results", []) if isinstance(run, dict) else []:
            rule_id = result.get("ruleId", "") if isinstance(result, dict) else ""
            if not isinstance(rule_id, str) or not rule_id.startswith(COLLECTOR_PREFIX):
                continue
            locations = result.get("locations") or [{}]
            physical = locations[0].get("physicalLocation", {}) if isinstance(locations[0], dict) else {}
            uri = physical.get("artifactLocation", {}).get("uri", "")
            region = physical.get("region", {})
            start = region.get("startLine")
            end = region.get("endLine", start)
            if not isinstance(uri, str) or not isinstance(start, int) or not isinstance(end, int):
                continue
            columns = (region.get("startColumn", 0), region.get("endColumn", 0))
            first, last = (value if isinstance(value, int) else 0 for value in columns)
            uri = uri.removeprefix(mount_prefix + "/")
            sites.append(Site(rule_id, uri, start, max(start, end), sarif.suppressed_in_source(result), first, last))
    return sites


def check(sites: list[Site], *, source_root: Path, tenancy: Tenancy | None, honor_in_source: bool = True) -> Outcome:
    """Compares the target's vector searches with its tenant column.

    Args:
        sites: The results of the collector rules.
        source_root: The target folder, whose files the check reads.
        tenancy: The target's tenancy model, or None when the setting `[tenancy]` is absent.
        honor_in_source: Whether a `nosem` comment hides a finding, as the inline mode says.

    Returns:
        A finding for each outlier search, and a note.
    """
    files: dict[str, str] = {}
    sites = [site for site in sites if any(name in _file_text(source_root, site.uri, files) for name in _AI_PACKAGES)]
    every_search = [site for site in sites if site.rule_id == _SEARCH]
    searches = _innermost(every_search)
    if not searches:
        return Outcome()
    if tenancy is None:
        return Outcome(note=(
            f" ForePass found {len(searches)} vector search(es). The tenant check, row T03-07, runs only with"
            ' [tenancy] model = "column" and the tenant column in forepass.toml, so it did not run.'
        ))
    if tenancy.model != "column" or not tenancy.column:
        return Outcome()
    column = re.compile(rf"\b{re.escape(tenancy.column)}\b")
    # A filter that a call passes at run time is out of view, whatever its text, so it covers each advisor.
    runtime = any(site.rule_id == _RUNTIME_FILTER for site in sites)
    status: dict[Site, str] = {}
    for site in searches:
        text = _text(source_root, site, files)
        status[site] = _status(text, files.get(site.uri, ""), column)
        # An advisor that holds the search, such as QuestionAnswerAdvisor.builder(...).searchRequest(...), can take
        # its filter at run time too.
        around = [_text(source_root, other, files) for other in every_search if _holds(other, site)]
        advisor = any(_RUNTIME_KINDS.search(item) for item in [text, *around])
        if status[site] in ("other", "none") and runtime and advisor:
            status[site] = "unknown"
    filtered = sum(1 for value in status.values() if value == "column")
    outliers = [site for site in searches if status[site] in ("other", "none")]
    unknown = sum(1 for value in status.values() if value == "unknown")
    in_view = filtered + len(outliers)
    counts = (
        f"{filtered} of the {in_view} vector search(es) in view filter on the tenant column {tenancy.column}"
        + (f", and ForePass cannot see the filter of {unknown} more" if unknown else "")
    )
    if not outliers:
        return Outcome(note=f" The tenant check, row T03-07: {counts}. It found no search without the filter.")
    if filtered <= tenancy.outlier_share * in_view:
        return Outcome(note=(
            f" The tenant check, row T03-07: {counts}. That is not more than the share {tenancy.outlier_share:g} that"
            " [tenancy] outlier_share sets, so the check names no outlier."
        ))
    findings = []
    for site in outliers:
        if honor_in_source and _hidden(source_root, site, files):
            continue
        findings.append(sarif.Finding(
            rule_id=RULE_ID,
            message=(
                f"This vector search has no filter on the tenant column {tenancy.column}, and {filtered} of the"
                f" {in_view} vector searches of the target filter on it. A user of one tenant can then retrieve the"
                f" documents of another tenant, and the model can repeat them. Add the filter on {tenancy.column},"
                " as the other searches do."
            ),
            uri=site.uri,
            start_line=site.start_line,
            level="warning",
            properties={"forepass/row": ROW},
        ))
    return Outcome(findings=tuple(findings), note=f" The tenant check, row T03-07: {counts}.")


def _status(text: str, file_text: str, column: re.Pattern[str]) -> str:
    """Returns how a search filters: "column", "other", "none", or "unknown"."""
    if column.search(text):
        return "column"
    arguments = [_argument(text, match.end()) for match in _FILTER_CALL.finditer(text)]
    constructor = _REQUEST_CONSTRUCTOR.search(text)
    if constructor:
        last = _split(_argument(text, constructor.end()))[-1:]
        arguments += [] if last == ["null"] else last
    if not arguments:
        return "none"
    for argument in arguments:
        if _IN_VIEW.match(argument):
            if _COMPOSED.search(argument):
                return "unknown"
            continue
        definitions = []
        if _NAME.match(argument):
            definitions = re.findall(rf"\b{re.escape(argument)}\s*=(?!=)([^;]*);", file_text)
        # A name with one definition in view. Two definitions, as in two methods, can each be the one in use.
        if len(definitions) != 1:
            return "unknown"
        if column.search(definitions[0]):
            return "column"
        if not _IN_VIEW.match(definitions[0].strip()) or _COMPOSED.search(definitions[0]):
            return "unknown"
    return "other"


def _argument(text: str, start: int) -> str:
    """Returns the text of a call's arguments, from just after its open parenthesis to the matching close."""
    depth = 0
    quoted = False
    for index in range(start, len(text)):
        char = text[index]
        if char == '"' and text[index - 1] != "\\":
            quoted = not quoted
        elif not quoted and char == "(":
            depth += 1
        elif not quoted and char == ")":
            if depth == 0:
                return text[start:index].strip()
            depth -= 1
    return text[start:].strip()


def _split(arguments: str) -> list[str]:
    """Splits the arguments of a call at its top-level commas."""
    parts, depth, current = [], 0, ""
    for char in arguments:
        if char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
            continue
        depth += char in "([{"
        depth -= char in ")]}"
        current += char
    return [*parts, current.strip()]


def _hidden(source_root: Path, site: Site, files: dict[str, str]) -> bool:
    """Returns whether a `nosem` comment hides the finding: a bare one, as Opengrep marks it, or one naming it."""
    if site.suppressed:
        return True
    lines = _file_text(source_root, site.uri, files).splitlines()
    for number in (site.start_line - 1, site.start_line):
        if 1 <= number <= len(lines):
            match = _NOSEM.search(lines[number - 1])
            if match and RULE_ID in {name.strip() for name in match.group(1).split(",")}:
                return True
    return False


def _innermost(sites: list[Site]) -> list[Site]:
    """Drops a search that holds another, such as an advisor around its own search request, on one line or many."""
    return [site for site in sites if not any(_holds(site, other) for other in sites)]


def _holds(outer: Site, inner: Site) -> bool:
    """Returns whether one site's call holds another's, in the same file."""

    def span(site: Site) -> tuple[tuple[int, int], tuple[int, int]]:
        return (site.start_line, site.start_column), (site.end_line, site.end_column or 10**9)

    return (
        outer.uri == inner.uri
        and span(outer)[0] <= span(inner)[0]
        and span(inner)[1] <= span(outer)[1]
        and span(inner) != span(outer)
    )


def _file_text(source_root: Path, uri: str, files: dict[str, str]) -> str:
    """Returns the text of a file of the target, or "" when it is out of the target or cannot be read."""
    if uri not in files:
        path = (source_root / uri).resolve()
        text = ""
        if source_root.resolve() in path.parents and path.is_file():
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
        files[uri] = text
    return files[uri]


def _text(source_root: Path, site: Site, files: dict[str, str]) -> str:
    """Returns the source lines of a site, or "" when the file is out of the target or cannot be read."""
    lines = _file_text(source_root, site.uri, files).splitlines()
    return "\n".join(lines[site.start_line - 1 : site.end_line])
