# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4eb8c62c-5140-4c66-8938-9afccb5af45d
# Created: 2026

# COMPONENT: ForePassVelocityParse
# PURPOSE: Parses each Velocity template with Velocity 2.5, and reports each template that does not parse.
# RELATES: [[ForePassVelocityTemplateCheck]] [[ForePassVelocityParser]] [[ForePassContainer]]
# FLOW: code track -> VelocityParseRunner.run -> templates -> request file -> container -> JSON lines -> SARIF
# SECURITY: Sends the text of each template in a request file, and mounts no part of the target. The parser runs
#           offline in a hardened container, as a user that is not root, and renders no template. The runner
#           deletes the request after the run, so no template text stays in the output folder.

"""The Velocity parse.

Velocity 2.5 parses each `.vm` and `.vtl` template in a container. A template
that does not parse is `velocity.syntax-error`, an error. Velocity then fails
when the application loads the template.

The other Velocity rules stay in the in-process scanner, `velocity_template`.
Decision Q23 of research step 11 kept a walk of Velocity's parse tree only if
it found what the scanner misses. A walk that ran the scanner's rules on
Velocity's tree found nothing more on 423 templates that Velocity parsed: 395
public and 28 planted. The scanner found two more issues, each a reference
inside an interpolated string. Velocity parses such a string only when it
initializes the template, after the parse.

An application can add its own directives in Java. A block directive has an
`#end`, so Velocity cannot parse a template that uses one unless it knows it.
The runner reads each custom directive of the target's Java code, with its
type, and the parser registers a stub for it.
"""

import os
import re
from pathlib import Path

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, scan_inputs
from forepass.runners.code_security import templates
from forepass.runners.code_security import velocity_template as vt

TOOL_ID = "velocity"
RULE_PREFIX = "velocity."
RULE_SYNTAX = RULE_PREFIX + "syntax-error"
VELOCITY_VERSION = "2.5"
_INFO_URI = "https://velocity.apache.org/engine/2.5/user-guide.html"
_INPUT_NAME = "velocity-parse.txt"
_TIMEOUT_SECONDS = 900.0
# A directive name that the parser takes as an argument. The check refuses any other name.
_DIRECTIVE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
# A placeholder that a deployment tool can replace, such as ${UsersTable}, straight after a dot. Velocity's lexer
# rejects it there, while ${name} elsewhere is Velocity's own formal notation.
_PLACEHOLDER = re.compile(r"\.\$\{[A-Za-z_][A-Za-z0-9_]*\}")


def encode(texts: dict[str, str]) -> str:
    """Returns the request file: per template, a header of flags, byte length, and path, then the text."""
    return "".join(f"-\t{len(text.encode('utf-8'))}\t{path}\n{text}" for path, text in texts.items())


class VelocityParseRunner:
    """Parses the target's Velocity templates with Velocity itself, in a container, and walks each parse tree."""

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
        """Parses each Velocity template of the target and returns the findings."""
        try:
            locked = self._lock.get(TOOL_ID)
            block = self._config.velocity_block_directives()
            substituted = [templates.glob_pattern(glob) for glob in self._config.velocity_substituted_templates()]
        except ForePassError as error:
            return _result(base.RunnerStatus.SKIPPED, f"The Velocity parse did not run: {error}")
        root = context.target_path.resolve()
        files = vt.walk(root, context.scope)
        paths = [relative for relative in files if relative.lower().endswith(vt.SUFFIXES)]
        if not paths:
            return base.no_input(_result(
                base.RunnerStatus.SKIPPED, "The target has no Velocity template, so the Velocity parse did not run."
            ))
        texts, unread = {}, []
        for relative in paths:
            # A path with a line break or a tab would break the request's header line.
            text = None if any(char in relative for char in "\n\r\t") else _read(root / relative)
            if text is None:
                unread.append(relative)
            else:
                texts[relative] = text
        if not texts:
            return _result(base.RunnerStatus.SKIPPED, "The Velocity parse could not read any template.")
        custom = vt.java_directive_types(root, [relative for relative in files if relative.endswith(".java")])
        custom.update(dict.fromkeys(block, "BLOCK"))
        # A built-in directive keeps Velocity's own class. Velocity's own source defines them as Java classes too,
        # and a stub of #foreach would lose its #else.
        kept = {
            name: kind for name, kind in custom.items() if _DIRECTIVE_NAME.match(name) and name not in vt.DIRECTIVES
        }
        # A directive whose type the check cannot read counts as LINE, a directive without a body.
        guessed = sorted(name for name, kind in kept.items() if not kind)
        stubs = [f"{name}:{kind or 'LINE'}" for name, kind in sorted(kept.items())]

        inputs = scan_inputs.write(context.layout, _INPUT_NAME, encode(texts))
        try:
            argv = container.build_run_command(
                runtime=self._config.container_runtime(),
                image=locked.source or locked.digest,
                command=[scan_inputs.container_path(_INPUT_NAME), *stubs],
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
                    f"The Velocity parse image is not present. Build it with: containers/{TOOL_ID}/build.sh",
                )
            detail = base.exit_detail(result.exit_code)
            return _result(base.RunnerStatus.FAILED, f"The Velocity parse did not run: {detail}")

        output = templates.parse(result.stdout)
        sent = set(paths) - set(unread)
        if sent and not output.checked and not output.skipped and not output.findings:
            # The parser writes a record for each template that it reads, so none means it checked nothing (#503). A
            # template with a finding and no record of its end stays not checked, and its findings stay.
            return base.unreadable(TOOL_ID, "The Velocity parse",
                                   base.UnreadableOutput("It wrote no record of a template that it parsed."))
        findings = [
            _syntax_finding(
                record,
                texts.get(str(record["file"]), ""),
                any(pattern.fullmatch(str(record["file"])) for pattern in substituted),
            )
            for record in output.findings
        ]
        message = (
            f"The Velocity parse read {len(paths)} template(s). Velocity {VELOCITY_VERSION} parsed"
            f" {len(output.checked)} and reported {len(findings)} syntax error(s)."
        )
        if stubs:
            message += f" It registered {len(stubs)} custom directive(s)."
        if guessed:
            message += (
                f" It could not read the type of {len(guessed)} directive(s), so it took each as a directive without"
                f" a body: {', '.join(guessed[:5])}. Name a directive with a body and an #end in the setting"
                " velocity_block_directives."
            )
        left = sorted(set(output.skipped) | (sent - set(output.checked))) + unread
        if left:
            message += (
                f" It could not parse {len(left)} template(s), which are over 2 MB, not UTF-8, a link, nested too"
                f" deeply, named with a line break, or a failure of the parser itself:"
                f" {', '.join(repr(item) for item in left[:3])}."
            )
        log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(left))


def _syntax_finding(record: dict, text: str, substituted: bool) -> sarif.Finding:
    """Converts a syntax error line of the parser to a finding.

    A syntax error in a template that a deployment tool fills in is a note, because Velocity reads the filled-in
    template, not the file. The message adds a hint when the error is at an `#end`, which an unknown block
    directive gives, or when it is a lexical error on a line with a `.${Name}` placeholder.
    """
    path = str(record["file"])
    line = templates.line_of(record)
    detail = templates.clean(record.get("message"))
    message = (
        f"Velocity {VELOCITY_VERSION} could not parse the template, at column"
        f" {templates.line_of({'line': record.get('column')})}: {detail}"
    )
    if substituted:
        message += (
            " The setting velocity_substituted_templates names this template, as one that a deployment tool fills"
            " in. Check the template that the tool gives Velocity."
        )
    else:
        message += " Velocity then fails to load the template, with its default parser settings."
        lines = text.splitlines()
        if '"#end"' in detail:
            message += (
                " If the #end closes a directive that the application adds, name it in the setting"
                " velocity_block_directives."
            )
        elif "Lexical error" in detail and 0 < line <= len(lines) and _PLACEHOLDER.search(lines[line - 1]):
            message += (
                " If a deployment tool replaces the ${...} placeholders before Velocity reads the template, name the"
                " template in the setting velocity_substituted_templates."
            )
    return sarif.Finding(
        rule_id=RULE_SYNTAX,
        message=message,
        uri=path,
        start_line=line,
        level="note" if substituted else "error",
        fingerprint_key=f"{RULE_SYNTAX}:{path}",
    )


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
