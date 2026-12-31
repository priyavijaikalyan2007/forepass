# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 296c4a4d-74fa-4a48-919a-0184278223c6
# Created: 2026

# COMPONENT: ForePassPlpgsqlCheckConverter
# PURPOSE: Parses the output of the plpgsql_check container and maps each issue to a file and a line.
# RELATES: [[ForePassPlpgsqlCheckRunner]] [[ForePassSarif]] [[ForePassCategories]]
# FLOW: container stdout -> parse -> Output -> to_findings -> findings
# SECURITY: The target's SQL runs in the container, so the output is untrusted text. The parser
#           reads only its own marked lines and JSON, and caps each message.

"""The converter for the plpgsql_check runner.

The container script writes one line per event, each starting with a marker:

- `@@apply <n> <exit code> <first error>` for each schema file of the order file.
- `@@command <exit code> <last error output>` for the setting `sql_schema_command`.
- `@@fail <stage> <log tail>` when the database or the extension did not start.
- `@@check <JSON>` with each PL/pgSQL function and the issues plpgsql_check found.

plpgsql_check numbers the lines of a function body from 1, where line 1 is the
rest of the line that opens the body with a dollar quote, such as `AS $$`. The
converter finds that line in the target's SQL files by the body text, which
PostgreSQL keeps exactly, so a finding points at the line in the file.
"""

import dataclasses
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.core.masking import mask_secrets
from forepass.normalizer.categories import NOTE_CATEGORIES, PLPGSQL_CHECK_RULE_PREFIX, PLPGSQL_CHECK_SECURITY_PREFIX

# The rule of a function that plpgsql_check could not check.
NOT_CHECKED_RULE = f"{PLPGSQL_CHECK_RULE_PREFIX}function-not-checked"
# The rule of a schema file that did not apply.
SCHEMA_FILE_FAILED_RULE = f"{PLPGSQL_CHECK_RULE_PREFIX}schema-file-failed"

_MAX_TEXT = 600
_MAX_SLUG = 64
_QUOTED = re.compile(r'"[^"]*"')
_NOT_SLUG = re.compile(r"[^a-z]+")
_DOLLAR_QUOTE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$$")
_CREATE = r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+(?:(?:\"?{schema}\"?)\s*\.\s*)?\"?{name}\"?\s*\("

# A missing relation, and a temporary table that a function body creates.
_MISSING_RELATION = re.compile(r'relation "([^"]+)" does not exist')
_CREATE_TEMP = (r"\bCREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?TEMP(?:ORARY)?\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
                r"\"?{name}\"?(?![\w$])")

# The codes of plpgsql_check's own warnings, which are not errors.
_NO_ERROR_CODES = frozenset({"00000", "01000"})

# The PostgreSQL error codes that plpgsql_check reports, with their condition
# names from the PostgreSQL documentation, appendix A, written with "-".
_CONDITION_NAMES = {
    "0A000": "feature-not-supported",
    "21000": "cardinality-violation",
    "22003": "numeric-value-out-of-range",
    "22004": "null-value-not-allowed",
    "22007": "invalid-datetime-format",
    "22008": "datetime-field-overflow",
    "22012": "division-by-zero",
    "22023": "invalid-parameter-value",
    "22P02": "invalid-text-representation",
    "2F005": "function-executed-no-return-statement",
    "42601": "syntax-error",
    "42602": "invalid-name",
    "42611": "invalid-column-definition",
    "42622": "name-too-long",
    "42701": "duplicate-column",
    "42702": "ambiguous-column",
    "42703": "undefined-column",
    "42704": "undefined-object",
    "42710": "duplicate-object",
    "42712": "duplicate-alias",
    "42725": "ambiguous-function",
    "42803": "grouping-error",
    "42804": "datatype-mismatch",
    "42809": "wrong-object-type",
    "42830": "invalid-foreign-key",
    "42846": "cannot-coerce",
    "42883": "undefined-function",
    "42939": "reserved-name",
    "428C9": "generated-always",
    "42P01": "undefined-table",
    "42P02": "undefined-parameter",
    "42P08": "ambiguous-parameter",
    "42P09": "ambiguous-alias",
    "42P10": "invalid-column-reference",
    "42P13": "invalid-function-definition",
    "42P18": "indeterminate-datatype",
    "42P19": "invalid-recursion",
    "42P20": "windowing-error",
    "P0001": "raise-exception",
    "P0002": "no-data-found",
    "P0003": "too-many-rows",
    "P0004": "assert-failure",
}

# The plpgsql_check levels, and the SARIF level of each.
_LEVELS = {
    "error": "error",
    "warning": "warning",
    "warning extra": "warning",
    "security": "warning",
    "performance": "note",
}


@dataclass(frozen=True)
class Applied:
    """The result of one schema file of the order file."""

    index: int
    exit_code: int
    error: str


@dataclass(frozen=True)
class Output:
    """The parsed output of the plpgsql_check container.

    Attributes:
        applied: The result of each schema file, in the order of the order file.
        command: The exit code and the error output of the schema command, or None.
        failure: The stage that failed and its log, or None when the check ran.
        functions: Each PL/pgSQL function, with its body and its issues.
        checked: Whether the check wrote its JSON.
    """

    applied: tuple[Applied, ...] = ()
    command: tuple[int, str] | None = None
    failure: tuple[str, str] | None = None
    functions: tuple[dict, ...] = ()
    checked: bool = False


@dataclass(frozen=True)
class SourceFile:
    """A target SQL file that may define a function, with its text."""

    uri: str
    text: str



# psql's words for why a schema file stopped, each with the fixed text that a note gives.
_SCHEMA_ERRORS = (
    ("syntax error", "a syntax error"),
    ("does not exist", "a name of an object that does not exist"),
    ("already exists", "an object that already exists"),
    ("permission denied", "a statement that the database role may not run"),
    ("violates", "a row that breaks a constraint"),
    ("invalid input syntax", "a value that does not fit its type"),
)
# plpgsql_check's words for why it could not check a function, each with the fixed text that a note gives.
_CHECK_ERRORS = (
    ("no trigger uses this trigger function", "No trigger uses this trigger function, so it has no table to check."),
    ("does not exist", "It names an object that the schema does not create."),
)


def _known(text: str, known: tuple[tuple[str, str], ...], fallback: str) -> str:
    """Returns the fixed text for the first known words in a tool's error, or the fallback."""
    return next((fixed for words, fixed in known if words in text), fallback)

def parse(stdout: str) -> Output:
    """Parses the container output. Lines without a marker are ignored."""
    applied: list[Applied] = []
    command: tuple[int, str] | None = None
    failure: tuple[str, str] | None = None
    functions: tuple[dict, ...] = ()
    checked = False
    for line in stdout.splitlines():
        marker, _, rest = line.partition("\t")
        if marker == "@@apply":
            index, exit_code, error = (rest.split("\t", 2) + ["", "", ""])[:3]
            if index.isdigit() and exit_code.isdigit():
                applied.append(Applied(int(index), int(exit_code), error.strip()[:_MAX_TEXT]))
        elif marker == "@@command":
            exit_code, _, error = rest.partition("\t")
            if exit_code.isdigit():
                command = (int(exit_code), error.strip()[-_MAX_TEXT:])
        elif marker == "@@fail":
            stage, _, log = rest.partition("\t")
            failure = (stage.strip()[:40], log.strip()[-_MAX_TEXT:])
        elif marker == "@@check":
            try:
                value = json.loads(rest)
            except json.JSONDecodeError:
                continue
            if isinstance(value, list):
                functions = tuple(item for item in value if isinstance(item, dict))
                checked = True
    return Output(tuple(applied), command, failure, functions, checked)


def rule_slug(message: str, level: str, sqlstate: str = "") -> str:
    """Returns the rule identifier of an issue.

    An issue with a PostgreSQL error code is keyed on the code's condition
    name, such as "undefined-column" for 42703, because PostgreSQL's message
    holds the target's names, such as 'column u.emial does not exist'. A code
    without a known name gives "sqlstate-" and the code. plpgsql_check's own
    warnings have the code 00000 and a fixed message with each name in
    quotes, so they are keyed on the message without the quoted names, such as
    "unused-variable". A security issue gets the prefix "security-".
    """
    if sqlstate and sqlstate not in _NO_ERROR_CODES:
        slug = _CONDITION_NAMES.get(sqlstate, f"sqlstate-{_NOT_SLUG.sub('', sqlstate.lower())[:5]}")
    else:
        slug = _NOT_SLUG.sub("-", _QUOTED.sub(" ", message).lower()).strip("-")[:_MAX_SLUG].strip("-") or "issue"
    if level == "security":
        slug = f"{PLPGSQL_CHECK_SECURITY_PREFIX}{slug}"
    return f"{PLPGSQL_CHECK_RULE_PREFIX}{slug}"


def locate(function: dict, files: Sequence[SourceFile]) -> tuple[str, int | None, bool]:
    """Finds the file and the line where a function's body starts.

    Args:
        function: A function record, with "schema", "name", and "prosrc".
        files: The SQL files that may define it, the one applied last first.

    Returns:
        The target-relative path, the line of the opening dollar quote, and
        whether the body text matched. When no body matches, the line is that
        of the first CREATE of the function by name. When no file names the
        function, the path is empty and the line is None.
    """
    body = function.get("prosrc")
    if isinstance(body, str) and body:
        for source in files:
            line = _body_line(source.text, body)
            if line is not None:
                return source.uri, line, True
    name, schema = function.get("name"), function.get("schema")
    if isinstance(name, str) and isinstance(schema, str):
        pattern = re.compile(_CREATE.format(schema=re.escape(schema), name=re.escape(name)), re.IGNORECASE)
        for source in files:
            match = pattern.search(source.text)
            if match:
                return source.uri, source.text.count("\n", 0, match.start()) + 1, False
    return "", None, False


def to_findings(
    output: Output,
    *,
    files: Sequence[SourceFile],
    applied_files: Sequence[str] = (),
    source_root: Path | None = None,
    category_of: Callable[[str], str | None] | None = None,
    note_categories: frozenset[str] = NOTE_CATEGORIES,
) -> list[sarif.Finding]:
    """Converts the parsed output into findings.

    Args:
        output: The parsed container output.
        files: The SQL files that may define a function, the one applied last first.
        applied_files: The files of the order file, in order, to name a failed one.
        source_root: The target root, read to key each finding on its source line.
        category_of: Returns the category of a rule. A rule in a note category is a note.
        note_categories: The categories reported as notes.

    Returns:
        A finding for each issue, each function not checked, and each schema file that failed.
    """
    findings: list[sarif.Finding] = []
    for result in output.applied:
        if result.exit_code != 0 and 0 < result.index <= len(applied_files):
            uri = applied_files[result.index - 1]
            reason = result.error or ""
            located = re.match(rf"psql:/scan/{re.escape(uri)}:(\d+):\s*(.*)", reason)
            # psql's error can quote the schema, so the note names only the kind of error (#513).
            kind = _known(located.group(2) if located else reason, _SCHEMA_ERRORS, "an error")
            findings.append(
                sarif.Finding(
                    rule_id=SCHEMA_FILE_FAILED_RULE,
                    message=(
                        "The schema file did not apply in the throwaway database, so nothing after its first"
                        f" error was created or checked. psql reports {kind}. Apply the file with psql to see it."
                    ),
                    uri=uri,
                    start_line=int(located.group(1)) if located else None,
                    level="note",
                )
            )
    for function in output.functions:
        uri, body_line, matched = locate(function, files)
        label = _label(function)
        error = function.get("error")
        if isinstance(error, str) and error:
            findings.append(
                sarif.Finding(
                    rule_id=NOT_CHECKED_RULE,
                    # PostgreSQL's error can quote the function, so the note names only a known cause (#513).
                    message=f"plpgsql_check could not check {label}. "
                    + _known(error, _CHECK_ERRORS, "Run plpgsql_check_function on it to see why."),
                    uri=uri,
                    start_line=body_line,
                    level="note",
                )
            )
            continue
        issues = function.get("issues")
        tables = function.get("tables") if isinstance(function.get("tables"), int) else 0
        body = function.get("prosrc") if isinstance(function.get("prosrc"), str) else ""
        for issue, seen_in in _merged(issues if isinstance(issues, list) else []):
            finding = _issue_finding(issue, label, uri, body_line if matched else None, body_line)
            if finding is None:
                continue
            if category_of is not None and category_of(finding.rule_id) in note_categories:
                finding = dataclasses.replace(finding, level="note")
            findings.append(_with_known_limits(finding, issue, body, seen_in, tables))
    return line_keys.with_line_keys(findings, source_root)


def _merged(issues: list) -> list[tuple[dict, list[str]]]:
    """Merges the same issue of a trigger function checked against several tables.

    Returns each issue once, in order, with the tables whose check reported it.
    """
    merged: dict[tuple, tuple[dict, list[str]]] = {}
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        key = tuple(str(issue.get(name)) for name in ("lineno", "message", "level", "sqlstate", "position"))
        entry = merged.setdefault(key, (issue, []))
        table = issue.get("table")
        if isinstance(table, str) and table:
            entry[1].append(table[:200])
    return list(merged.values())


def _with_known_limits(finding: sarif.Finding, issue: dict, body: str, seen_in: list[str],
                       tables: int) -> sarif.Finding:
    """Turns an issue that a known limit of plpgsql_check explains into a note that says so.

    - A trigger function on several tables can choose its branch by
      TG_TABLE_NAME. An issue that only some tables show is a note.
    - plpgsql_check cannot see a temporary table that the function creates
      itself. A missing relation that the body creates as one is a note.
    """
    if tables > 1 and 0 < len(seen_in) < tables:
        return dataclasses.replace(
            finding,
            level="note",
            message=(
                f"{finding.message} plpgsql_check reports this only for {', '.join(seen_in)}, one of the"
                f" {tables} tables whose triggers use the function. The function may choose its branch by"
                " TG_TABLE_NAME, so check that branch."
            ),
        )
    message = issue.get("message")
    missing = _MISSING_RELATION.fullmatch(message) if isinstance(message, str) else None
    if missing is not None:
        name = missing.group(1).rsplit(".", 1)[-1]
        creates = re.compile(_CREATE_TEMP.format(name=re.escape(name)), re.IGNORECASE)
        if creates.search(body):
            return dataclasses.replace(
                finding,
                level="note",
                message=(
                    f"{finding.message} The function creates {name} as a temporary table itself, and"
                    " plpgsql_check cannot see such a table. Declare it with the pragma 'table:' so the check reads it."
                ),
            )
    return finding


def _issue_finding(
    issue: object, label: str, uri: str, body_line: int | None, fallback_line: int | None
) -> sarif.Finding | None:
    """Builds the finding of one plpgsql_check issue."""
    if not isinstance(issue, dict):
        return None
    message = issue.get("message")
    level = issue.get("level")
    if not isinstance(message, str) or not message or not isinstance(level, str):
        return None
    lineno = issue.get("lineno")
    line = fallback_line
    if body_line is not None and isinstance(lineno, int) and lineno > 0:
        line = body_line + lineno - 1
    text = f"In {label}: {message[:_MAX_TEXT]}"
    for key in ("detail", "hint"):
        value = issue.get(key)
        if isinstance(value, str) and value:
            text += f" {value[:_MAX_TEXT]}"
    sqlstate = str(issue.get("sqlstate") or "")[:5]
    return sarif.Finding(
        rule_id=rule_slug(message, level, sqlstate),
        message=mask_secrets(text),
        uri=uri,
        start_line=line,
        level=_LEVELS.get(level, "warning"),
        properties={"function": label, "sqlstate": sqlstate},
    )


def _label(function: dict) -> str:
    """Returns a function's name for a message, such as "function public.f(integer)"."""
    kind = "procedure" if function.get("kind") == "p" else "function"
    schema, name, args = (str(function.get(key) or "")[:200] for key in ("schema", "name", "args"))
    return f"{kind} {schema}.{name}({args})"


def _body_line(text: str, body: str) -> int | None:
    """Returns the line of the dollar quote that opens a body equal to the given text, or None."""
    start = text.find(body)
    while start != -1:
        opener = _DOLLAR_QUOTE.search(text, max(0, start - 70), start)
        if opener is not None and opener.end() == start and text.startswith(opener.group(0), start + len(body)):
            return text.count("\n", 0, opener.start()) + 1
        start = text.find(body, start + 1)
    return None
