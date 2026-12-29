# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a8860a57-5f0a-4bb4-8048-114fd66bcfca
# Created: 2026

# COMPONENT: ForePassKicsRunner
# PURPOSE: Runs the pinned KICS image on the target's Compose files, for the runtime posture of each service.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassComposeRunner]] [[ForePassMasking]]
# FLOW: code track -> KicsRunner.run -> scratch copy -> container -> JSON report -> findings -> SARIF
# SECURITY: Scans a scratch copy offline in a hardened container, as the host user, not root. The copy holds
#           only Compose files, so KICS never reads a target's kics.config. Secret scanning is off, because
#           the secret runners cover it, and no value from a file reaches a message.

"""The KICS runner for the runtime posture of Docker Compose services.

KICS runs its 21 Docker Compose queries, which follow the CIS Docker
Benchmark. ForePass maps each query by its ID:

- Row T02-17, category 2: a setting that weakens isolation or exposes a
  service, such as a privileged container, a host namespace, the Docker
  socket, a sensitive host folder, or a port bound to every address.
- Row T08-13, category 8: no memory, CPU, or process limit. These three
  queries read only a file with a `version` key, so the Docker Compose runner
  also checks limits on the resolved project. The merged view counts a limit
  finding of both at one line once.
- Row T16-11, category 16: no health check, or an `on-failure` restart policy
  whose retry count is not 5, the CIS value.

A query that finds a setting that is present and unsafe, which KICS calls
`IncorrectValue`, keeps the KICS severity: HIGH is an error, MEDIUM a warning,
and LOW or INFO a note. A query that finds a setting that is absent, which
KICS calls `MissingAttribute`, is a note, because it is advice for every
service, not a defect of one. The privileged port query is a note too, because
it also reports a container port below 1024, which is ordinary. The setting
`compose_hardening = "required"` keeps the KICS severity for both, per D39.

KICS honors `# kics-scan` comments at the start of a file and before a line or
a block, and it has no option to ignore them. In the modes `forepass` and
`never`, the runner scans a copy without them.
"""

import json
import posixpath
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from forepass.core import container, line_keys, masking, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import compose_report
from forepass.runners.code_security.compose import compose_files

RULE_PREFIX = "kics."
_MOUNT_TARGET = "/scan"
_SOURCE_DIR = "src"
_MAX_FILE_BYTES = 2 * 1024 * 1024
# KICS writes paths relative to its working folder, where its queries are.
_KICS_WORKDIR = "/app/bin"

# A KICS comment that hides results, such as `# kics-scan ignore-line`.
_KICS_COMMENT = re.compile(r"#\s*kics-scan\b.*$")

# The script that runs in the container. KICS writes its report to a file, so
# the script prints the exit code, the name of each file that KICS parsed as
# Compose, from its payload, and the report. Only the names leave the payload,
# never its content. `--ignore-on-exit results` makes KICS exit with 0 when it
# finds results, so only an error is not 0.
_SCRIPT = r"""
kics scan -p /scan/src -o /tmp/forepass --output-name results --report-formats json \
  -t DockerCompose --disable-secrets --exclude-gitignore --no-progress --silent \
  -d /tmp/forepass/payload.json \
  --ignore-on-exit results --log-level ERROR >/tmp/kics.log 2>&1
rc=$?
printf '@@exit\t%s\n' "$rc"
if [ "$rc" -ne 0 ]; then tail -c 600 /tmp/kics.log; exit 0; fi
grep -o '"file": *"/scan/src/[^"]*"' /tmp/forepass/payload.json | sed 's/.*"\(\/scan\/src\/[^"]*\)"/@@parsed\t\1/'
cat /tmp/forepass/results.json
"""
# A `# kics-scan ignore` command, which makes KICS skip the whole file.
_IGNORE_FILE = re.compile(r"^\s*#\s*kics-scan\s+ignore\s*$")


@dataclass(frozen=True)
class Query:
    """A KICS Compose query: its rule slug, and its taxonomy row, if it has one.

    The category of each rule is in `categories.KICS_RULE_CATEGORIES`.
    """

    slug: str
    row: str

# The 21 Docker Compose queries of KICS v2.2.3, by query ID, from
# assets/queries/dockerCompose/*/metadata.json in the image.
QUERIES: dict[str, Query] = {
    "4d9f44c6-2f4a-4317-9bb5-267adbea0232": Query("cgroup-not-default", "T02-17"),
    "ce76b7d0-9e77-464d-b86f-c5c48e03e22d": Query("container-capabilities-unrestricted", "T02-17"),
    "451d79dc-0588-476a-ad03-3c7f0320abb3": Query("container-traffic-not-bound-to-host-interface", "T02-17"),
    "6b610c50-99fb-4ef0-a5f3-e312fd945bc3": Query("cpus-not-limited", "T08-13"),
    "404fde2c-bc4b-4371-9747-7054132ac953": Query("default-seccomp-profile-disabled", "T02-17"),
    "d6355c88-1e8d-49e9-b2f2-f8a1ca12c75b": Query("docker-socket-mounted-in-container", "T02-17"),
    "698ed579-b239-4f8f-a388-baa4bcb13ef8": Query("healthcheck-not-set", "T16-11"),
    "4f31dd9f-2cc3-4751-9b53-67e4af83dac0": Query("host-namespace-is-shared", "T02-17"),
    "bb9ac4f7-e13b-423d-a010-c74a1bfbe492": Query("memory-not-limited", "T08-13"),
    "27fcc7d6-c49b-46e0-98f1-6c082a6a2750": Query("no-new-privileges-not-set", "T02-17"),
    "221e0658-cb2a-44e3-b08a-db96a341d6fa": Query("pids-limit-not-set", "T08-13"),
    "ae5b6871-7f45-42e0-bb4c-ab300c4d2026": Query("privileged-containers-enabled", "T02-17"),
    "bc2908f3-f73c-40a9-8793-c1b7d5544f79": Query("privileged-ports-mapped-in-container", "T02-17"),
    "2fc99041-ddad-49d5-853f-e35e70a48391": Query("restart-policy-on-failure-not-set-to-5", "T16-11"),
    "610e266e-6c12-4bca-9925-1ed0cd29742b": Query("security-opt-not-set", "T02-17"),
    "baa3890f-bed7-46f5-ab8f-1da8fc91c729": Query("shared-host-ipc-namespace", "T02-17"),
    "071a71ff-f868-47a4-ac0b-3c59e4ab5443": Query("shared-host-network-namespace", "T02-17"),
    "8af7162d-6c98-482f-868e-0d33fb675ca8": Query("shared-host-user-namespace", "T02-17"),
    "8c978947-0ff6-485c-b0c2-0bfca6026466": Query("shared-volumes-between-containers", "T02-17"),
    "1c1325ff-831d-43a1-973e-839ae57dfcc0": Query("volume-has-sensitive-host-directory", "T02-17"),
    "baa452f0-1f21-4a25-ace5-844e7a5f410d": Query("volume-mounted-in-multiple-containers", "T02-17"),
}
# The queries that ForePass reports as notes even when the setting is present.
# KICS reports a container port below 1024, not only a host port, unless the
# service drops NET_BIND_SERVICE. A container that listens on port 80 inside, as
# the nginx image does, is ordinary, and the result does not say which side.
ADVICE_QUERIES = frozenset({"bc2908f3-f73c-40a9-8793-c1b7d5544f79"})
# The queries that another runner checks too, and the key where each tool reports
# them: a port issue at `ports:`, and a missing limit at the service.
_ANCHOR_KEYS: dict[str, str | None] = {
    "451d79dc-0588-476a-ad03-3c7f0320abb3": "ports",
    "6b610c50-99fb-4ef0-a5f3-e312fd945bc3": None,
    "bb9ac4f7-e13b-423d-a010-c74a1bfbe492": None,
    "221e0658-cb2a-44e3-b08a-db96a341d6fa": None,
}
_LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note", "TRACE": "note"}


def strip_comments(text: str) -> str:
    """Removes each `# kics-scan` comment, and keeps each line in place."""
    return "".join(_KICS_COMMENT.sub("#", line) for line in text.splitlines(keepends=True))


@dataclass(frozen=True)
class Output:
    """The container output: the exit code, the report, the parsed files, and the error text."""

    code: int | None
    report: dict | None
    parsed: frozenset[str]
    error: str = ""


def parse(stdout: str) -> Output:
    """Parses the container output."""
    marker, _, rest = stdout.partition("\n")
    if not marker.startswith("@@exit\t") or not marker.split("\t")[1].strip().lstrip("-").isdigit():
        return Output(None, None, frozenset(), stdout[-300:])
    code = int(marker.split("\t")[1])
    if code != 0:
        return Output(code, None, frozenset(), rest[-300:])
    parsed = set()
    lines = rest.splitlines(keepends=True)
    while lines and lines[0].startswith("@@parsed\t"):
        uri = _uri(lines.pop(0).split("\t", 1)[1].strip())
        if uri:
            parsed.add(uri)
    try:
        report = json.loads("".join(lines))
    except json.JSONDecodeError:
        return Output(code, None, frozenset(parsed), "the report was not JSON")
    return Output(code, report if isinstance(report, dict) else None, frozenset(parsed))


def ignored_by_comment(text: str) -> bool:
    """Returns whether a file starts with a `# kics-scan ignore` command, among its first comment lines."""
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.lstrip().startswith("#"):
            return False
        if _IGNORE_FILE.match(line):
            return True
    return False


def to_findings(
    report: dict,
    *,
    source_root: Path | None,
    note_categories: frozenset[str],
    hardening: str = "advice",
) -> list[sarif.Finding]:
    """Converts a KICS JSON report into findings.

    Args:
        report: The KICS JSON report.
        source_root: The target root, to key each finding by its line.
        note_categories: The categories whose findings are notes, per D33.
        hardening: "advice" makes an absent setting and the privileged port
            query notes, per D39. "required" keeps the KICS severity for each.
    """
    category_map = categories.CategoryMap()
    findings = []
    texts: dict[str, str] = {}
    for query in report.get("queries") or []:
        if not isinstance(query, dict):
            continue
        known = QUERIES.get(str(query.get("query_id")))
        slug = known.slug if known else _slug(str(query.get("query_name") or "unknown"))
        rule_id = f"{RULE_PREFIX}{slug}"
        name = str(query.get("query_name") or slug)
        description = str(query.get("description") or "").strip()
        severity = str(query.get("severity") or "").upper()
        for item in query.get("files") or []:
            if not isinstance(item, dict):
                continue
            uri = _uri(str(item.get("file_name") or ""))
            if not uri:
                continue
            absent = item.get("issue_type") == "MissingAttribute"
            advice = hardening == "advice" and (absent or str(query.get("query_id")) in ADVICE_QUERIES)
            level = "note" if advice else _LEVELS.get(severity, "warning")
            category = category_map.category_of("kics", rule_id)
            if category in note_categories:
                level = "note"
            key = str(item.get("search_key") or "")
            where = f" At `{key}`." if re.fullmatch(r"[\w.\-\[\]=: ]{1,200}", key) else ""
            line = item.get("line")
            query_id = str(query.get("query_id"))
            parts = key.split(".")
            if query_id in _ANCHOR_KEYS and len(parts) > 1 and parts[0] == "services":
                anchored = compose_report.anchored_line(source_root, uri, parts[1], _ANCHOR_KEYS[query_id], texts)
                line = anchored or line
            findings.append(
                sarif.Finding(
                    rule_id=rule_id,
                    message=masking.mask_secrets(f"{name}.{where} {description}"[:600]),
                    uri=uri,
                    start_line=line if isinstance(line, int) and line > 0 else None,
                    level=level,
                    # KICS names the documentation of the setting that its query checks in query_url (#514). Each
                    # query for Compose links a page of Docker's documentation.
                    properties=sarif.help_properties(query.get("query_url"), "docs.docker.com"),
                )
            )
    unique: dict[tuple, sarif.Finding] = {}
    for finding in findings:
        unique.setdefault((finding.rule_id, finding.uri, finding.start_line, finding.message), finding)
    return line_keys.with_line_keys(list(unique.values()), source_root)


def _skipped_note(skipped: list[str], ignored: set[str]) -> str:
    """Returns the part of the message that names the files that KICS did not check."""
    by_comment = [relative for relative in skipped if relative in ignored]
    other = [relative for relative in skipped if relative not in ignored]
    note = ""
    if by_comment:
        names = ", ".join(by_comment[:5])
        note += f" A `# kics-scan ignore` comment made KICS skip {len(by_comment)} file(s): {names}."
    if other:
        note += (
            f" KICS did not check {len(other)} file(s), because it did not read them as Compose files, such as an"
            f" override file with no image or build, or a file that is not valid YAML: {', '.join(other[:5])}."
        )
    return note


def _uri(name: str) -> str:
    """Returns the target-relative path of a file that KICS reports, or an empty string."""
    path = posixpath.normpath(posixpath.join(_KICS_WORKDIR, name))
    prefix = f"{_MOUNT_TARGET}/{_SOURCE_DIR}/"
    return path.removeprefix(prefix) if path.startswith(prefix) else ""


def _slug(name: str) -> str:
    """Returns a rule slug from a query name, such as `privileged-containers-enabled`."""
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:80] or "unknown"


class KicsRunner:
    """Runs the KICS Docker Compose queries on the target's Compose files, from the pinned official image."""

    _TOOL_ID = "kics"
    _INFO_URI = "https://github.com/Checkmarx/kics"
    _TIMEOUT_SECONDS = 900.0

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
        """Runs KICS on a scratch copy of the target's Compose files and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"KICS did not run: {error}")
        target = context.target_path.resolve()
        files = compose_files(target, context.scope)
        if not files:
            return base.no_input(self._skipped("The target has no Docker Compose file, so KICS did not run."))

        workdir = context.layout.ensure_inside(context.layout.run_dir / "scratch" / self._TOOL_ID)
        strip = not base.honors_tool_comments(context)
        try:
            copied = self._copy(target, files, workdir, strip=strip)
            ignored = {
                relative
                for relative in copied
                if ignored_by_comment((workdir / _SOURCE_DIR / relative).read_text(encoding="utf-8", errors="replace"))
            }
            if not copied:
                return self._skipped("Each Compose file was too large or unreadable, so KICS did not run.")
            argv = container.build_run_command(
                runtime=self._config.container_runtime(),
                image=locked.source or locked.digest,
                command=["-c", _SCRIPT],
                mounts=[container.Mount(source=workdir, target=_MOUNT_TARGET)],
                network=container.NETWORK_NONE,
                env=dict(container.TMP_HOME_ENV),
                entrypoint="sh",
            )
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))
        except OSError:
            return self._skipped("KICS could not copy the Compose files to a scratch folder, so it did not run.")
        finally:
            # The copy holds target source, so a leftover is both clutter and a leak.
            shutil.rmtree(workdir, ignore_errors=True)

        output = parse(result.stdout)
        report = output.report
        if report is None:
            if base.image_missing(result.stderr):
                return self._skipped(
                    f"The KICS image is not present. Pull it with: docker pull {locked.source or locked.digest}"
                )
            return self._failed(f"KICS did not run: {base.exit_detail(result.exit_code)}, and it wrote no report.")

        findings = to_findings(
            report,
            source_root=target,
            note_categories=self._config.note_categories(),
            hardening=self._config.compose_hardening(),
        )
        message = f"KICS checked {len(output.parsed)} Compose file(s) and reported {len(findings)} finding(s)."
        message += _skipped_note([relative for relative in copied if relative not in output.parsed], ignored)
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)

    def _copy(self, target: Path, files: list[str], workdir: Path, *, strip: bool) -> list[str]:
        """Copies each Compose file to the scratch folder, without KICS comments in a strict mode."""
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
