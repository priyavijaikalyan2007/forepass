# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 19cccb6e-f67f-4262-b142-bcdafa7f2bd3
# Created: 2026

# COMPONENT: ForePassDclintRunner
# PURPOSE: Runs the pinned dclint image on the target's Compose files, with the two rules no other runner covers.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassComposeRunner]]
# FLOW: code track -> DclintRunner.run -> scratch copy -> container -> JSON -> findings -> SARIF
# SECURITY: Scans a scratch copy offline in a hardened container, as a user that is not root. dclint reads
#           only the ForePass config, so a target's dclint config, which can be JavaScript, never runs.

"""The dclint runner for Docker Compose files.

dclint is a linter for Compose files. ForePass runs each of its rules that
finds a defect, at dclint's own level:

- `service-image-require-explicit-tag`: an image with no tag, or a moving tag
  such as `latest`. Category 2, the same as hadolint's DL3007.
- `no-duplicate-exported-ports` and `no-duplicate-container-names`: category
  19. The Docker Compose runner checks both too.
- `no-unbound-port-interfaces`: a port bound to every host address, row
  T02-17. The KICS runner checks it too.
- `no-version-field`: the top-level `version` key, which Compose ignores.
  Category 6, so it is a note.

When two tools report one issue at one line, the merged view of a run counts it
once and names both tools, per `categories.SAME_ISSUE_RULES`. If one tool stops
reporting it, the other still does.

`no-build-and-image` is off, because Compose allows both keys, and
`require-quotes-in-ports` is off, because Compose reads `22:22` as a port. The
other rules are style, such as the order of keys, and are off.

A target's dclint settings file at the root, in JSON or YAML, can turn on more
rules and give their options, per decision D36. ForePass drops the settings
that hide a finding, and never runs a settings file in JavaScript.

dclint honors `# dclint disable` comments, and it has no option to ignore them.
In the modes `forepass` and `never`, the runner scans a copy without them.
"""

import json
import re
import shutil
from pathlib import Path

import yaml

from forepass.core import container, line_keys, process, safe_yaml, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_inputs, tool_settings
from forepass.runners.code_security import compose_report
from forepass.runners.code_security.compose import compose_files

RULE_PREFIX = "dclint."
_CONFIG_INPUT = "dclint.json"
_MOUNT_TARGET = "/scan"
_SOURCE_DIR = "src"
_MAX_FILE_BYTES = 2 * 1024 * 1024

# Each dclint rule and the level that ForePass runs it at, unless a target's settings add checks.
DCLINT_RULES = tool_settings.DCLINT_RULES
# The rules that dclint reports when it could not check a file at all.
_NOT_CHECKED_RULES = frozenset({"invalid-yaml", "invalid-schema", "unknown-error"})
# The rules that another runner checks too, and the key where each tool reports them.
_ANCHOR_KEYS = {
    "no-duplicate-exported-ports": "ports",
    "no-unbound-port-interfaces": "ports",
    "no-duplicate-container-names": "container_name",
}
_SERVICE_IN_MESSAGE = re.compile(r'^Service "(?P<service>[^"]+)"')
_DUPLICATE_PORT_MESSAGE = re.compile(
    r'^Service "(?P<second>[^"]+)" is exporting port "(?P<port>[^"]+)"'
    r' which is already used by service "(?P<first>[^"]+)"'
)

# A dclint comment that turns rules off, such as `# dclint disable-line`.
_DISABLE_COMMENT = re.compile(r"#\s*dclint\s+disable(?:-line|-next-line|-file)?\b.*$")


def strip_comments(text: str) -> str:
    """Removes each dclint disable comment, and keeps each line in place."""
    return "".join(_DISABLE_COMMENT.sub("#", line) for line in text.splitlines(keepends=True))


def _records(stdout: str) -> list[dict]:
    """Returns the per-file records of dclint JSON output, or an empty list."""
    try:
        records = json.loads(stdout.strip() or "[]")
    except json.JSONDecodeError:
        return []
    if not isinstance(records, list):
        return []
    return [record for record in records if isinstance(record, dict) and isinstance(record.get("filePath"), str)]


def _uri(record: dict) -> str:
    """Returns the target-relative path of a dclint record."""
    return str(record["filePath"]).removeprefix("./").removeprefix(f"{_SOURCE_DIR}/")


def unchecked_files(stdout: str) -> list[str]:
    """Returns the files that dclint could not check, because their YAML or its schema rejected them."""
    return sorted(
        {
            _uri(record)
            for record in _records(stdout)
            for item in record.get("messages") or []
            if isinstance(item, dict) and item.get("rule") in _NOT_CHECKED_RULES
        }
    )


def to_findings(
    stdout: str,
    *,
    source_root: Path | None,
    note_categories: frozenset[str],
    enabled: frozenset[str] = frozenset(name for name, level in DCLINT_RULES.items() if level),
) -> list[sarif.Finding]:
    """Converts dclint JSON output into findings, for the enabled rules. Malformed output yields no findings."""
    category_map = categories.CategoryMap()
    findings = []
    texts: dict[str, str] = {}
    for record in _records(stdout):
        uri = _uri(record)
        for item in record.get("messages") or []:
            if not isinstance(item, dict) or str(item.get("rule")) not in enabled:
                continue
            rule_id = f"{RULE_PREFIX}{item['rule']}"
            level = "error" if item.get("type") == "error" else "warning"
            if category_map.category_of("dclint", rule_id) in note_categories:
                level = "note"
            line = item.get("line")
            service = _SERVICE_IN_MESSAGE.match(str(item.get("message") or ""))
            if item.get("rule") in _ANCHOR_KEYS and service is not None:
                key = _ANCHOR_KEYS[str(item["rule"])]
                line = compose_report.anchored_line(source_root, uri, service.group("service"), key, texts) or line
            message = str(item.get("message") or rule_id)[:500]
            if item.get("rule") == "no-duplicate-exported-ports":
                level, message = _judge_duplicate_port(source_root, uri, message, level, texts)
            findings.append(
                sarif.Finding(
                    rule_id=rule_id,
                    message=message,
                    uri=uri,
                    start_line=line if isinstance(line, int) and line > 0 else None,
                    level=level,
                )
            )
    return line_keys.with_line_keys(findings, source_root)


def _judge_duplicate_port(
    root: Path | None, uri: str, message: str, level: str, cache: dict[str, str]
) -> tuple[str, str]:
    """Checks a dclint duplicate port against the file, with the rule of the Docker Compose port check.

    dclint compares the port numbers alone. Two services on different host
    addresses do not conflict, so the finding becomes a note that says so. Two
    services in profiles that share none conflict only when both profiles are
    on, so the finding becomes a warning that says so.
    """
    match = _DUPLICATE_PORT_MESSAGE.match(message)
    if root is None or match is None or level == "note":
        return level, message
    try:
        document = safe_yaml.load(compose_report.read_text(root, uri, cache))
    except yaml.YAMLError:
        return level, message
    services = document.get("services") if isinstance(document, dict) else None
    if not isinstance(services, dict):
        return level, message
    port = match.group("port")

    def side(name: str) -> tuple[frozenset[str], list[tuple[str, str]]]:
        service = services.get(name)
        profiles = service.get("profiles") if isinstance(service, dict) else None
        names = frozenset(str(item) for item in profiles or [] if isinstance(item, str))
        return names, [(protocol, host) for published, protocol, host in compose_report.service_bindings(service)
                       if published == port]

    profiles_a, first = side(match.group("first"))
    profiles_b, second = side(match.group("second"))
    conflicts = [
        compose_report.port_conflict(profiles_a, host_a, profiles_b, host_b)
        for protocol_a, host_a in first
        for protocol_b, host_b in second
        if protocol_a == protocol_b
    ]
    if not first or not second or any(conflict and conflict[0] == "error" for conflict in conflicts):
        return level, message
    warning = next((conflict for conflict in conflicts if conflict), None)
    if warning is not None:
        return "warning", f"{message} They conflict only{warning[1]}."
    return "note", f"{message} ForePass found that their host addresses differ, so they do not conflict."


def forepass_config(target: Path) -> tuple[dict, str]:
    """Returns the dclint config that ForePass passes, and a note for the message.

    dclint reads the first settings place that exists at the root, as
    cosmiconfig searches them. A `package.json` counts only with a `dclint` key.
    """
    default = {"rules": dict(DCLINT_RULES)}
    for place in tool_settings.DCLINT_PLACES:
        path = target / place
        if not path.is_file():
            continue
        text = tool_settings.read_text(path)
        if text is None:
            return default, f"ForePass could not read {place}, so none of its settings were used."
        if place == "package.json" and not tool_settings.is_dclint_settings(place, text):
            continue
        config, review = tool_settings.dclint_config(place, text)
        if review.unreadable:
            return default, f"ForePass did not use {place}, so none of its settings were used."
        if not review.kept:
            return default, ""
        return config, f"ForePass used these settings of {place}: {', '.join(review.kept)}."
    return default, ""


def is_json_list(stdout: str) -> bool:
    """Returns whether the output is a JSON list, which dclint writes with the json formatter."""
    try:
        return isinstance(json.loads(stdout.strip()), list)
    except json.JSONDecodeError:
        return False


class DclintRunner:
    """Runs dclint on the target's Compose files, from the pinned official image."""

    _TOOL_ID = "dclint"
    _INFO_URI = "https://github.com/zavoloklom/docker-compose-linter"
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
        """Runs dclint on a scratch copy of the target's Compose files and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"dclint did not run: {error}")
        target = context.target_path.resolve()
        files = compose_files(target, context.scope)
        if not files:
            return base.no_input(self._skipped("The target has no Docker Compose file, so dclint did not run."))

        workdir = context.layout.ensure_inside(context.layout.run_dir / "scratch" / self._TOOL_ID)
        strip = not base.honors_tool_comments(context)
        try:
            copied = self._copy(target, files, workdir, strip=strip)
            if not copied:
                return self._skipped("Each Compose file was too large or unreadable, so dclint did not run.")
            config, settings_note = forepass_config(target)
            inputs = scan_inputs.write(context.layout, _CONFIG_INPUT, json.dumps(config, sort_keys=True))
            argv = container.build_run_command(
                runtime=self._config.container_runtime(),
                image=locked.source or locked.digest,
                command=[
                    *(f"{_SOURCE_DIR}/{relative}" for relative in copied),
                    "-c",
                    scan_inputs.container_path(_CONFIG_INPUT),
                    "-f",
                    "json",
                    "--color",
                    "false",
                ],
                mounts=[container.Mount(source=workdir, target=_MOUNT_TARGET), inputs],
                network=container.NETWORK_NONE,
                workdir=_MOUNT_TARGET,
                env=dict(container.TMP_HOME_ENV),
            )
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))
        except OSError:
            return self._skipped("dclint could not copy the Compose files to a scratch folder, so it did not run.")
        finally:
            # The copy holds target source, so a leftover is both clutter and a leak.
            shutil.rmtree(workdir, ignore_errors=True)

        # dclint exits with 1 when it reports an error, and still writes its JSON.
        if result.exit_code not in (0, 1) or not is_json_list(result.stdout):
            if "no such image" in result.stderr.lower() or "unable to find image" in result.stderr.lower():
                return self._skipped(
                    f"The dclint image is not present. Pull it with: docker pull {locked.source or locked.digest}"
                )
            detail = result.stderr.strip()[-200:] or f"exit code {result.exit_code}"
            return self._failed(f"dclint did not run: {detail}")

        enabled = frozenset(name for name, value in config["rules"].items() if value)
        findings = to_findings(
            result.stdout, source_root=target, note_categories=self._config.note_categories(), enabled=enabled
        )
        skipped = unchecked_files(result.stdout)
        message = (
            f"dclint checked {len(copied) - len(skipped)} Compose file(s) and reported {len(findings)} finding(s)."
        )
        if skipped:
            message += (
                f" It could not check {len(skipped)} file(s), because the file is not valid YAML or its schema"
                f" rejects it: {', '.join(skipped[:5])}."
            )
        if settings_note:
            message += f" {settings_note}"
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        # A file over the size limit was not copied, so dclint did not check it either.
        unchecked = frozenset(skipped) | frozenset(set(files) - set(copied))
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=unchecked)

    def _copy(self, target: Path, files: list[str], workdir: Path, *, strip: bool) -> list[str]:
        """Copies each Compose file to the scratch folder, without dclint comments in a strict mode."""
        copied = []
        for relative in files:
            origin = target / relative
            if origin.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = origin.read_bytes().decode("utf-8", errors="surrogateescape")
            destination = workdir / _SOURCE_DIR / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((strip_comments(text) if strip else text).encode("utf-8", errors="surrogateescape"))
            copied.append(relative)
        return copied

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)
