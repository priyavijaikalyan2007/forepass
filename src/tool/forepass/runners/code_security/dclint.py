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

dclint is a linter for Compose files. Most of its rules are style, such as the
order of keys, and ForePass does not run them. Three of its rules check what
another runner checks better, so ForePass turns them off:

- `no-duplicate-exported-ports`: the Docker Compose runner checks the
  resolved project, with override files, profiles, and port ranges.
- `no-duplicate-container-names`: `docker compose config` rejects it.
- `no-unbound-port-interfaces`: the KICS Compose queries check it.

`no-build-and-image` is off, because Compose allows both keys, and
`require-quotes-in-ports` is off, because Compose reads `22:22` as a port. So
dclint runs two rules:

- `service-image-require-explicit-tag`: an image with no tag, or a moving tag
  such as `latest`. Category 2, the same as hadolint's DL3007.
- `no-version-field`: the top-level `version` key, which Compose ignores.
  Category 6, so it is a note.

dclint honors `# dclint disable` comments, and it has no option to ignore them.
In the modes `forepass` and `never`, the runner scans a copy without them.
"""

import json
import re
import shutil
from pathlib import Path

from forepass.core import container, line_keys, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_inputs
from forepass.runners.code_security.compose import compose_files

RULE_PREFIX = "dclint."
_CONFIG_INPUT = "dclint.json"
_MOUNT_TARGET = "/scan"
_SOURCE_DIR = "src"
_MAX_FILE_BYTES = 2 * 1024 * 1024

# Each dclint 3.1.0 rule, and the level ForePass runs it at: 0 off, 1 warning, 2 error.
DCLINT_RULES = {
    "no-build-and-image": 0,
    "no-duplicate-container-names": 0,
    "no-duplicate-exported-ports": 0,
    "no-quotes-in-volumes": 0,
    "no-unbound-port-interfaces": 0,
    "no-version-field": 1,
    "require-project-name-field": 0,
    "require-quotes-in-ports": 0,
    "service-container-name-regex": 0,
    "service-dependencies-alphabetical-order": 0,
    "service-image-require-explicit-tag": 2,
    "service-keys-order": 0,
    "service-ports-alphabetical-order": 0,
    "services-alphabetical-order": 0,
    "top-level-properties-order": 0,
}

# A dclint comment that turns rules off, such as `# dclint disable-line`.
_DISABLE_COMMENT = re.compile(r"#\s*dclint\s+disable(?:-line|-next-line|-file)?\b.*$")


def strip_comments(text: str) -> str:
    """Removes each dclint disable comment, and keeps each line in place."""
    return "".join(_DISABLE_COMMENT.sub("#", line) for line in text.splitlines(keepends=True))


def to_findings(stdout: str, *, source_root: Path | None, note_categories: frozenset[str]) -> list[sarif.Finding]:
    """Converts dclint JSON output into findings. Malformed output yields no findings."""
    try:
        records = json.loads(stdout.strip() or "[]")
    except json.JSONDecodeError:
        return []
    if not isinstance(records, list):
        return []
    category_map = categories.CategoryMap()
    findings = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("filePath"), str):
            continue
        uri = record["filePath"].removeprefix("./").removeprefix(f"{_SOURCE_DIR}/")
        for item in record.get("messages") or []:
            if not isinstance(item, dict) or DCLINT_RULES.get(str(item.get("rule"))) in (None, 0):
                continue
            rule_id = f"{RULE_PREFIX}{item['rule']}"
            level = "error" if item.get("type") == "error" else "warning"
            if category_map.category_of("dclint", rule_id) in note_categories:
                level = "note"
            line = item.get("line")
            findings.append(
                sarif.Finding(
                    rule_id=rule_id,
                    message=str(item.get("message") or rule_id)[:500],
                    uri=uri,
                    start_line=line if isinstance(line, int) and line > 0 else None,
                    level=level,
                )
            )
    return line_keys.with_line_keys(findings, source_root)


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
            return self._skipped("The target has no Docker Compose file, so dclint did not run.")

        workdir = context.layout.ensure_inside(context.layout.run_dir / "scratch" / self._TOOL_ID)
        strip = not base.honors_tool_comments(context)
        try:
            copied = self._copy(target, files, workdir, strip=strip)
            if not copied:
                return self._skipped("Each Compose file was too large or unreadable, so dclint did not run.")
            inputs = scan_inputs.write(context.layout, _CONFIG_INPUT, json.dumps({"rules": DCLINT_RULES}))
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
                env={"HOME": "/tmp"},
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

        findings = to_findings(result.stdout, source_root=target, note_categories=self._config.note_categories())
        message = f"dclint checked {len(copied)} Compose file(s) and reported {len(findings)} finding(s)."
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)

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
