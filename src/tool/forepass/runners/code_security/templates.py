# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d363fa74-761d-4d32-a9d1-967a72599d31
# Created: 2026

# COMPONENT: ForePassTemplateRunner
# PURPOSE: Finds the target's template files and runs one template checker image on a scratch copy of them.
# RELATES: [[ForePassJinjaRunner]] [[ForePassTemplateJsRunner]] [[ForePassDjlintRunner]] [[ForePassContainer]]
# FLOW: code track -> TemplateRunner.run -> template files -> scratch copy -> container -> JSON lines -> SARIF
# SECURITY: Copies only the template files, and the settings files a checker reads, to a scratch folder. The
#           checker runs offline in a hardened container, as a user that is not root, and compiles templates
#           without rendering them.

"""The shared part of the template checkers, for row T19-01.

A template is a file of a template engine: Jinja, Nunjucks, Handlebars, or
EJS. ForePass knows a template by its extension, and the setting
`template_files` names others, such as a Flask template in `templates/*.html`.

Each checker image reads a JSON request and prints one JSON line per finding,
one `checked` line per file, and one `skipped` line for a file it could not
read. A subclass names its engines, builds its request, and converts its lines.

A checker that needs no settings files of the target gets the text of each
template in its request, at one fixed path, and no mount of the target at all.
The runner deletes that request after the run, so no target text stays in the
output folder.
"""

import json
import os
import re
import shutil
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from forepass.core import container, line_keys, masking, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions, scan_inputs
from forepass.runners.scan_scope import ScanScope

# The extensions that name a template engine.
EXTENSION_ENGINES = {
    ".j2": "jinja",
    ".jinja": "jinja",
    ".jinja2": "jinja",
    ".njk": "nunjucks",
    ".hbs": "handlebars",
    ".handlebars": "handlebars",
    ".ejs": "ejs",
}
MOUNT_TARGET = "/scan"
SOURCE_DIR = "src"
MAX_FILE_BYTES = 2 * 1024 * 1024
# A tag, filter, or test name, which a finding shows as it is, so the user can add it to a setting.
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")


@dataclass(frozen=True)
class Template:
    """One template file: its path relative to the target root, and its engine."""

    path: str
    engine: str


@dataclass(frozen=True)
class Output:
    """The parsed lines of one checker run: its findings, the files it checked, and the files it skipped."""

    findings: tuple[dict, ...]
    checked: tuple[str, ...]
    skipped: tuple[str, ...]

    def read(self) -> set[str]:
        """Returns each template that the checker read: each that it confirms, and each that has a finding.

        A parser reports a syntax error in place of its record of a checked template, so a finding proves a read.
        """
        return set(self.checked) | {str(record["file"]) for record in self.findings if "file" in record}
    other: tuple[dict, ...]


def glob_pattern(glob: str) -> re.Pattern[str]:
    """Returns the regular expression of a glob relative to the target root.

    `**/` matches any number of folders, `*` any text within one folder, and
    `?` one character other than `/`.
    """
    parts: list[str] = []
    index = 0
    while index < len(glob):
        if glob.startswith("**/", index):
            parts.append("(?:[^/]+/)*")
            index += 3
        elif glob.startswith("**", index):
            parts.append(".*")
            index += 2
        elif glob[index] == "*":
            parts.append("[^/]*")
            index += 1
        elif glob[index] == "?":
            parts.append("[^/]")
            index += 1
        else:
            parts.append(re.escape(glob[index]))
            index += 1
    return re.compile("".join(parts) + r"\Z")


def template_files(root: Path, scope: ScanScope, extra: Sequence[tuple[str, str]] = ()) -> list[Template]:
    """Finds the templates in the scan scope, by extension and by the setting `template_files`.

    An entry of `template_files` wins over the extension, so a user can set
    the engine of any file. The default excluded folders, such as
    `node_modules`, are left out.
    """
    patterns = [(glob_pattern(glob), engine) for glob, engine in extra]
    found: list[Template] = []
    for path in _walk(root, scope):
        relative = path.relative_to(root).as_posix()
        engine = next((engine for pattern, engine in patterns if pattern.match(relative)), None)
        engine = engine or EXTENSION_ENGINES.get(path.suffix.lower())
        if engine is not None:
            found.append(Template(relative, engine))
    return sorted(found, key=lambda template: template.path)


def _walk(root: Path, scope: ScanScope) -> Iterable[Path]:
    """Yields each regular file in the scope, in a stable order, without entering an excluded folder."""
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_file() and not path.is_symlink() and not scope.excludes((relative_dir / name).as_posix()):
                yield path


def parse(stdout: str) -> Output:
    """Parses the JSON lines of a checker. A line that is not a JSON object is left out."""
    findings, checked, skipped, other = [], [], [], []
    for line in stdout.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        if isinstance(record.get("rule"), str) and isinstance(record.get("file"), str):
            findings.append(record)
        elif record.get("checked") is True and isinstance(record.get("file"), str):
            checked.append(record["file"])
        elif isinstance(record.get("skipped"), str) and isinstance(record.get("file"), str):
            skipped.append(record["file"])
        else:
            other.append(record)
    return Output(tuple(findings), tuple(checked), tuple(skipped), tuple(other))


def line_of(record: dict) -> int:
    """Returns the one-based line of a finding record, or 1."""
    line = record.get("line")
    return line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else 1


def clean(message: object) -> str:
    """Returns a finding message, short and with any secret-like token masked."""
    return masking.mask_secrets(" ".join(str(message or "").split()))[:400]


def name_of(value: object) -> str:
    """Returns a tag, filter, or test name as it is, or masked when it is not a plain name.

    The user copies the name into a setting, so a long plain name, such as
    `getPreviousCollectionItem`, stays whole.
    """
    text = str(value or "")
    return text if _NAME.match(text) else clean(text)


class TemplateRunner:
    """Runs one template checker image on a scratch copy of the templates of its engines."""

    _TOOL_ID = ""
    _LABEL = ""
    # True when the request carries the text of each template, in place of a scratch copy.
    _INLINE = False
    _ENGINES: frozenset[str] = frozenset()
    _INFO_URI = ""
    _TIMEOUT_SECONDS = 600.0

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return self._TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return self._TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Runs the checker on a scratch copy of the target's templates and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"{self._LABEL} did not run: {error}")
        target = context.target_path.resolve()
        try:
            templates = [
                template
                for template in template_files(target, context.scope, self._config.template_files())
                if template.engine in self._ENGINES
            ]
        except OSError as error:
            return self._skipped(f"{self._LABEL} could not list the target's files: {error}")
        if not templates:
            message = f"{self._LABEL} did not run, because the target has no {self._engine_names()} template."
            return base.no_input(self._skipped(message))

        workdir = context.layout.ensure_inside(context.layout.run_dir / "scratch" / self._TOOL_ID)
        input_name = f"{self._TOOL_ID}.json"
        inputs: container.Mount | None = None
        try:
            if self._INLINE:
                copied, texts = self._read(target, templates)
                mounts: list[container.Mount] = []
                command = [scan_inputs.container_path(input_name)]
            else:
                copied, texts = self._copy(target, templates, workdir), {}
                mounts = [container.Mount(source=workdir, target=MOUNT_TARGET)]
                command = [scan_inputs.container_path(input_name), f"{MOUNT_TARGET}/{SOURCE_DIR}"]
            if not copied:
                return self._skipped(f"{self._LABEL} did not run, because each template was too large or unreadable.")
            request = self._request(copied, context)
            for entry in request["files"]:
                if entry["file"] in texts:
                    entry["text"] = texts[entry["file"]]
            inputs = scan_inputs.write(context.layout, input_name, json.dumps(request, sort_keys=True))
            argv = container.build_run_command(
                runtime=self._config.container_runtime(),
                image=locked.source or locked.digest,
                command=command,
                mounts=[*mounts, inputs],
                network=container.NETWORK_NONE,
                workdir=container.CONTAINER_TMP,
                env=dict(container.TMP_HOME_ENV),
            )
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))
        except OSError:
            return self._skipped(f"{self._LABEL} could not copy the templates to a scratch folder, so it did not run.")
        finally:
            # The copy, and a request with template text, hold target source, so a leftover is a leak.
            shutil.rmtree(workdir, ignore_errors=True)
            if self._INLINE and inputs is not None:
                (inputs.source / input_name).unlink(missing_ok=True)

        if result.exit_code != 0:
            if base.image_missing(result.stderr):
                return self._skipped(
                    f"The {self._LABEL} image is not present. Build it with: containers/{self._TOOL_ID}/build.sh"
                )
            detail = base.exit_detail(result.exit_code)
            return self._failed(f"{self._LABEL} did not run: {detail}")

        output = parse(result.stdout)
        if copied and not output.checked and not output.skipped and not output.findings:
            # The checker writes a record for each template that it reads, so none means it checked nothing (#503). A
            # template with a finding and no record of its end stays not checked, and its findings stay.
            return base.unreadable(self._TOOL_ID, self._LABEL,
                                   base.UnreadableOutput("It wrote no record of a template that it checked."))
        pairs = self._findings(output, {template.path: template.engine for template in copied})
        # A key from the text of the flagged line keeps a finding's fingerprint when lines move above it.
        keyed = line_keys.with_line_keys([finding for _, finding in pairs], target)
        findings = [(tool, finding) for (tool, _), finding in zip(pairs, keyed, strict=True)]
        log = self._log(findings)
        message = (
            f"{self._LABEL} checked {len(output.checked)} template(s) and reported {len(findings)} finding(s)."
        )
        unconfirmed = {t.path for t in copied} - output.read() - set(output.skipped)
        unread = sorted(set(output.skipped) | {t.path for t in templates} - {t.path for t in copied} | unconfirmed)
        if unread:
            message += (
                f" It could not read {len(unread)} file(s), because the file is too large or is not UTF-8:"
                f" {', '.join(unread[:5])}."
            )
        note = self._note(output)
        if note:
            message += f" {note}"
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(unread))

    def _engine_names(self) -> str:
        """Returns the names of the engines, joined for a message."""
        names = sorted(self._ENGINES)
        return names[0] if len(names) == 1 else ", ".join(names[:-1]) + f", or {names[-1]}"

    def _copy(self, target: Path, templates: list[Template], workdir: Path) -> list[Template]:
        """Copies each template to the scratch folder, and returns the templates it copied."""
        copied = []
        for template in templates:
            origin = target / template.path
            if origin.stat().st_size > MAX_FILE_BYTES:
                continue
            destination = workdir / SOURCE_DIR / template.path
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(origin, destination)
            copied.append(template)
        return copied

    def _read(self, target: Path, templates: list[Template]) -> tuple[list[Template], dict[str, str]]:
        """Reads each template that is small enough and UTF-8, and returns them with their text."""
        read, texts = [], {}
        for template in templates:
            origin = target / template.path
            if origin.stat().st_size > MAX_FILE_BYTES:
                continue
            try:
                texts[template.path] = origin.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                continue
            read.append(template)
        return read, texts

    def _request(self, templates: list[Template], context: base.RunnerContext) -> dict:
        """Returns the JSON request of the checker."""
        return {"files": [{"file": template.path, "engine": template.engine} for template in templates]}

    def _findings(self, output: Output, engines: dict[str, str]) -> list[tuple[str, sarif.Finding]]:
        """Converts the finding lines to (tool name, finding) pairs."""
        raise NotImplementedError

    def _note(self, output: Output) -> str:
        """Returns more text for the run message, or an empty string."""
        return ""

    def _log(self, findings: list[tuple[str, sarif.Finding]]) -> dict:
        """Builds one SARIF log, with one run for each tool that reported, or for this runner."""
        tools = sorted({tool for tool, _ in findings}) or [self._TOOL_ID]
        runs: list[dict] = []
        for tool in tools:
            chosen = [finding for name, finding in findings if name == tool]
            runs.extend(sarif.build_log(tool, chosen, information_uri=self._INFO_URI)["runs"])
        log = sarif.build_log(self._TOOL_ID, [], information_uri=self._INFO_URI)
        log["runs"] = runs
        return log

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)
