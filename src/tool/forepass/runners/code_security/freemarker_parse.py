# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7420503e-d4e0-4a85-a72c-8f10c1e471a6
# Created: 2026

# COMPONENT: ForePassFreeMarkerParse
# PURPOSE: Parses each FreeMarker template with FreeMarker 2.3.35, in the output format that its application sets.
# RELATES: [[ForePassFreeMarkerTemplateCheck]] [[ForePassFreeMarkerParser]] [[ForePassContainer]]
# FLOW: code track -> FreeMarkerParseRunner.run -> templates + formats -> request file -> container -> JSON lines
#       -> SARIF
# SECURITY: Sends the text of each template in a request file, and mounts no part of the target. The parser runs
#           offline in a hardened container, as a user that is not root, and renders no template. The runner
#           deletes the request after the run, so no template text stays in the output folder.

"""The FreeMarker parse.

FreeMarker parses a template in an output format, and the format changes what
parses. `?no_esc` and `<#noautoesc>` parse only in a markup format, such as
HTML. So the parse uses the format that the application sets, after Q16 of
research step 11:

- A template of a Keycloak theme, or of a provider's `theme-resources`, is
  HTML. Keycloak 26.8.3 sets the HTML format for each template.
- A `.ftlh` file is HTML and a `.ftlx` file is XML. FreeMarker reads these
  from the file name.
- Another `.ftl` file takes the setting `freemarker_output_format`. Its
  default, "auto", parses with FreeMarker's own default format, "undefined",
  and then as HTML.

It reports `freemarker.syntax-error`, an error, for a template that does not
parse. FreeMarker then fails when the application loads the template.
"""

import json
import os
from dataclasses import dataclass
from pathlib import Path

from forepass.core import container, line_keys, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, scan_inputs
from forepass.runners.code_security import freemarker_template, templates

TOOL_ID = "freemarker"
RULE_SYNTAX = "freemarker.syntax-error"
FREEMARKER_VERSION = "2.3.35"
_INFO_URI = "https://freemarker.apache.org/docs/dgui_misc_autoescaping.html"
_INPUT_NAME = "freemarker-parse.txt"
_TIMEOUT_SECONDS = 600.0
_AUTO = ("undefined", "HTML")


@dataclass(frozen=True)
class Request:
    """One template to parse: its path, the output formats to try in turn, and its text."""

    path: str
    formats: tuple[str, ...]
    text: str


def formats_for(relative: str, keycloak: bool, setting: str) -> tuple[str, ...]:
    """Returns the output formats to try for a template, in turn."""
    lowered = relative.lower()
    if keycloak or lowered.endswith(".ftlh"):
        return ("HTML",)
    if lowered.endswith(".ftlx"):
        return ("XML",)
    return _AUTO if setting == "auto" else (setting,)


def encode(requests: list[Request]) -> str:
    """Returns the request file: per template, a header of formats, byte length, and path, then the text."""
    parts = []
    for request in requests:
        length = len(request.text.encode("utf-8"))
        parts.append(f"{','.join(request.formats)}\t{length}\t{request.path}\n{request.text}")
    return "".join(parts)


class FreeMarkerParseRunner:
    """Parses the target's FreeMarker templates with FreeMarker itself, in a container."""

    def __init__(self, lock: tool_lock.ToolLock, config: Configuration, command_runner: process.CommandRunner) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Parses each FreeMarker template of the target and returns the findings."""
        try:
            locked = self._lock.get(TOOL_ID)
            setting = self._config.freemarker_output_format()
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The FreeMarker parse did not run: {error}")
        root = context.target_path.resolve()
        files = freemarker_template.walk(root, context.scope)
        paths = [relative for relative in files if relative.lower().endswith(freemarker_template.SUFFIXES)]
        if not paths:
            return base.no_input(_result(
                base.RunnerStatus.SKIPPED, "The target has no FreeMarker template, so the FreeMarker parse did not run."
            ))
        known = freemarker_template.build_context(root, context.scope, files, self._config.keycloak_themes())
        requests, unread = [], []
        for relative in paths:
            # A path with a line break or a tab would break the request's header line.
            text = None if "\n" in relative or "\r" in relative or "\t" in relative else _read(root / relative)
            if text is None:
                unread.append(relative)
                continue
            keycloak = freemarker_template.is_keycloak_template(relative, known)
            requests.append(Request(relative, formats_for(relative, keycloak, setting), text))
        if not requests:
            return _result(base.RunnerStatus.SKIPPED, "The FreeMarker parse could not read any template.")

        inputs = scan_inputs.write(context.layout, _INPUT_NAME, encode(requests))
        try:
            argv = container.build_run_command(
                runtime=self._config.container_runtime(),
                image=locked.source or locked.digest,
                command=[scan_inputs.container_path(_INPUT_NAME)],
                mounts=[inputs],
                network=container.NETWORK_NONE,
                workdir=container.CONTAINER_TMP,
                env=dict(container.TMP_HOME_ENV),
            )
            result = self._command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return _result(base.RunnerStatus.FAILED, str(error))
        finally:
            # The request holds the text of each template, so a leftover is a leak of target source.
            (inputs.source / _INPUT_NAME).unlink(missing_ok=True)

        if result.exit_code != 0:
            if base.image_missing(result.stderr):
                return _result(
                    base.RunnerStatus.SKIPPED,
                    f"The FreeMarker parse image is not present. Build it with: containers/{TOOL_ID}/build.sh",
                )
            detail = base.exit_detail(result.exit_code)
            return _result(base.RunnerStatus.FAILED, f"The FreeMarker parse did not run: {detail}")

        output = templates.parse(result.stdout)
        sent = set(paths) - set(unread)
        if sent and not output.checked and not output.skipped and not output.findings:
            # The parser writes a record for each template that it reads, so none means it checked nothing (#503). A
            # template with a finding and no record of its end stays not checked, and its findings stay.
            return base.unreadable(TOOL_ID, "The FreeMarker parse",
                                   base.UnreadableOutput("It wrote no record of a template that it parsed."))
        findings = line_keys.with_line_keys([_finding(record) for record in output.findings], root)
        parsed = _parsed_formats(result.stdout)
        auto_html = sorted(
            request.path for request in requests if request.formats == _AUTO and parsed.get(request.path) == "HTML"
        )
        message = (
            f"The FreeMarker parse read {len(paths)} template(s). FreeMarker {FREEMARKER_VERSION} parsed"
            f" {len(output.checked)} and reported {len(findings)} syntax error(s)."
        )
        if auto_html:
            message += (
                f" {len(auto_html)} template(s) outside a Keycloak theme parse only in a markup format, such as with"
                f" ?no_esc, so the parse read them as HTML: {', '.join(auto_html[:3])}. The setting"
                " freemarker_output_format names your application's format."
            )
        skipped = sorted(set(output.skipped) | (sent - set(output.checked))) + unread
        if skipped:
            message += (
                f" It could not parse {len(skipped)} template(s), which are over 2 MB, not UTF-8, a link, nested"
                f" too deeply, or named with a line break: {', '.join(repr(item) for item in skipped[:3])}."
            )
        log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(skipped))


def _finding(record: dict) -> sarif.Finding:
    """Converts a syntax error line of the parser to a finding."""
    path = str(record["file"])
    format_name = str(record.get("format") or "")
    return sarif.Finding(
        rule_id=RULE_SYNTAX,
        message=(
            f"FreeMarker {FREEMARKER_VERSION} could not parse the template in the {format_name} output format,"
            f" at column {_column(record)}:"
            f" {templates.clean(record.get('message'))} The application then fails when it loads the template."
        ),
        uri=path,
        start_line=templates.line_of(record),
        level="error",
        fingerprint_key=f"{RULE_SYNTAX}:{path}",
    )


def _column(record: dict) -> int:
    """Returns the one-based column of a syntax error line, or 1."""
    return templates.line_of({"line": record.get("column")})


def _parsed_formats(stdout: str) -> dict[str, str]:
    """Returns the output format that parsed each checked template."""
    parsed = {}
    for line in stdout.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict) and record.get("checked") is True and isinstance(record.get("file"), str):
            parsed[record["file"]] = str(record.get("format", ""))
    return parsed


def _read(path: Path) -> str | None:
    """Returns the text of a template that is small enough and UTF-8, or None."""
    try:
        if path.is_symlink() or os.path.getsize(path) > templates.MAX_FILE_BYTES:
            return None
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _result(status: base.RunnerStatus, message: str) -> base.RunnerResult:
    """Returns a result with no SARIF."""
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=None, message=message)
