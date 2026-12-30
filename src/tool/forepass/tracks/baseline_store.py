# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: dc7d07f3-d65f-4018-8382-88b5f83ac576
# Created: 2026

# COMPONENT: ForePassBaselineStore
# PURPOSE: Reads a baseline from a ref of the target's repository or from an HTTPS address (#286, #527).
# RELATES: [[ForePassBaselineLocation]] [[ForePassSarifInput]] [[ForePassCodeTrack]] [[ForePassRunComparison]]
# FLOW: baseline_location.Location -> read() -> the findings, run.json, and unchecked.sarif -> a RunView
# SECURITY: git runs in the pinned git image, offline, with the target mounted read-only, as the scope's git does. An
#           HTTPS read needs the grant baseline = "https", reaches only the address's host, and never shows its query.

"""Reads a baseline that lives in a Git ref or at an HTTPS address.

A local baseline stays with the code track, which reads it from the output
folder or a path. This module reads the two other kinds:

- A Git ref of the target's own repository. ForePass reads each file with
  `git cat-file`, which runs no filter of the repository. It fetches no ref.
- An HTTPS address of a findings file, public or pre-signed. ForePass reads it
  with its own fetcher, under the grant `baseline = "https"`.

Each file passes the reader of #525, so a broken baseline stops the run with
an error that names it.
"""

from __future__ import annotations

import base64
import binascii
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from forepass.core import baseline_location, container, http_fetch, process, tool_lock
from forepass.core.baseline_location import Location
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import comparison
from forepass.reports import run_comparison
from forepass.runners import sarif_input, scan_scope
from forepass.runners.base import UnreadableOutput

# The grant that lets a run read an HTTPS baseline, and its mode.
GRANT = "baseline"
HTTPS_MODE = "https"

# The files of a run, as a run folder holds them.
FINDINGS_FILE = "findings.sarif"
UNCHECKED_FILE = "unchecked.sarif"
RECORD_FILE = "run.json"

_MOUNT = "/scan"
_TIMEOUT_SECONDS = 600.0
# Reads one file of a ref. The object, "<ref>:<path>", is the script's only argument, so no value from the location
# reaches the shell's text. The script prints the size on its first line, then the bytes in base64, so ForePass sees
# a read that git stopped part of the way. It exits 3 for no such file, 4 for a file past the limit, and 5 for a
# folder.
_READ_SCRIPT = (
    'G="git -c safe.directory=* -c core.fsmonitor=false -C /scan"; '
    '$G cat-file -e "$1" 2>/dev/null || exit 3; '
    '[ "$($G cat-file -t "$1")" = blob ] || exit 5; '
    'S=$($G cat-file -s "$1"); '
    f'[ "$S" -le {sarif_input.MAX_LOG_BYTES} ] || exit 4; '
    'echo "$S"; '
    '$G cat-file blob "$1" | base64'
)
_MISSING, _TOO_LARGE, _FOLDER = 3, 4, 5


@dataclass(frozen=True)
class ReadBaseline:
    """A baseline that ForePass read whole.

    Attributes:
        log: The findings file, as sarif_input checked it.
        view: The baseline as `forepass diff` reads it.
        record: What run.json records of the baseline: how the run chose it and where it lives.
    """

    log: dict
    view: run_comparison.RunView
    record: dict[str, str]


@dataclass(frozen=True)
class Context:
    """What a read of a Git ref or an HTTPS address needs.

    Attributes:
        target: The target, whose repository holds a Git ref.
        config: The configuration, for the container runtime and the network grant.
        lock: The pinned tools, for the git image.
        command_runner: Runs the git container.
        fetcher: Reads an HTTPS address, or None for ForePass's own fetcher of the address's host.
    """

    target: Path
    config: Configuration
    lock: tool_lock.ToolLock
    command_runner: process.CommandRunner
    fetcher: http_fetch.Fetch | None = None


def read(location: Location, how: str, context: Context) -> ReadBaseline:
    """Reads a baseline from a Git ref or an HTTPS address.

    Args:
        location: A GIT or HTTPS location.
        how: How the run chose the baseline: "explicit" for --baseline, or "store" for the setting baseline_store.
        context: What the read needs.

    Raises:
        ForePassError: If the location needs a grant that the configuration lacks, or a file is missing, too large,
            or not a SARIF log that ForePass can use.
    """
    record = {"how": how, "location": location.shown}
    if location.kind == baseline_location.HTTPS:
        log = _from_https(location, context)
        return ReadBaseline(log, run_comparison.RunView(entries=comparison.entries_from_sarif(log)), record)
    if location.kind != baseline_location.GIT:
        raise ValueError(f"baseline_store reads no {location.kind} location.")
    if location.path.endswith(".sarif"):
        log = _git_log(location, location.path, context)
        return ReadBaseline(log, run_comparison.RunView(entries=comparison.entries_from_sarif(log)), record)
    log = _git_log(location, _join(location.path, FINDINGS_FILE), context)
    carried_bytes = _git_file(location, _join(location.path, UNCHECKED_FILE), context, required=False)
    carried = (
        comparison.entries_from_sarif(_checked(carried_bytes, f"The file {UNCHECKED_FILE} of the baseline", location))
        if carried_bytes is not None else []
    )
    record_bytes = _git_file(location, _join(location.path, RECORD_FILE), context, required=False)
    return ReadBaseline(log, run_comparison.view_of_run(log, _record(record_bytes), carried), record)


def _join(folder: str, name: str) -> str:
    return f"{folder}/{name}" if folder else name


def _from_https(location: Location, context: Context) -> dict:
    """Reads a findings file at an HTTPS address, under the grant."""
    if context.config.network_mode(GRANT) != HTTPS_MODE:
        raise ForePassError(
            f"The baseline {location.shown} is an HTTPS address, so it needs the network. Grant it with"
            f' baseline = "{HTTPS_MODE}" under [network] in the target\'s forepass.toml.'
        )
    client = context.fetcher or http_fetch.Fetcher(hosts=frozenset({location.host}))
    try:
        data = client.get(location.value, max_bytes=sarif_input.MAX_LOG_BYTES, accept="application/json, */*")
    except http_fetch.FetchError as error:
        # The query can hold a signature, so no part of it may reach the message, whatever the error quotes.
        reason = _unsigned(error, location)
        raise ForePassError(f"ForePass could not read the baseline {location.shown}. {reason}") from error
    return _checked(data, "The baseline", location)


def _unsigned(error: Exception, location: Location) -> str:
    """Returns an error's text with the address's query and fragment taken out."""
    text = str(error)
    parts = urllib.parse.urlsplit(location.value)
    for secret in (parts.query, parts.fragment):
        if secret:
            text = text.replace(secret, "(hidden)")
    return text


def _git_log(location: Location, path: str, context: Context) -> dict:
    data = _git_file(location, path, context, required=True)
    return _checked(data, "The baseline", location)


def _checked(data: bytes | None, label: str, location: Location) -> dict:
    """Returns a checked SARIF log, or stops the run with an error that names the baseline."""
    try:
        return sarif_input.read_log_bytes(data or b"", f"{label} '{location.shown}'")
    except UnreadableOutput as error:
        raise ForePassError(f"{error} So ForePass cannot compare with it. Name another baseline.") from error


def _record(data: bytes | None) -> dict:
    """Returns a run.json, or an empty mapping, which the comparison names as a limit, as for a local run."""
    if data is None:
        return {}
    try:
        record = sarif_input.read_json_bytes(data, "A run record")
    except UnreadableOutput:
        return {}
    return record if isinstance(record, dict) else {}


def _git_file(location: Location, path: str, context: Context, *, required: bool) -> bytes | None:
    """Reads one file of the ref with git, offline, or returns None for an optional file that is not there."""
    try:
        locked = context.lock.get(scan_scope.GIT_TOOL_ID)
    except ForePassError as error:
        raise ForePassError(
            f"ForePass reads a baseline in a Git ref with the git of the {scan_scope.GIT_TOOL_ID} image, which"
            " tools.lock does not pin."
        ) from error
    argv = container.build_run_command(
        runtime=context.config.container_runtime(),
        image=locked.source or locked.digest,
        command=["-c", _READ_SCRIPT, "sh", f"{location.ref}:{path}"],
        mounts=[
            container.Mount(source=context.target.resolve(), target=_MOUNT),
            *scan_scope.linked_git_mounts(context.target),
        ],
        network=container.NETWORK_NONE,
        env=scan_scope.GIT_ENV,
        entrypoint="sh",
    )
    shown = f"{path} in the ref {location.ref}"
    try:
        result = context.command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
    except (process.CommandNotFoundError, process.CommandTimeoutError, container.ImageMissingError) as error:
        raise ForePassError(f"git could not read {shown} for the baseline: {error}") from error
    if result.exit_code == _MISSING and not required:
        return None
    reasons = {
        _MISSING: "The ref holds no such file, or the repository has no such ref. ForePass fetches no ref, so fetch"
                  " it first.",
        _TOO_LARGE: f"The file is larger than {sarif_input.MAX_LOG_BYTES // (1024 * 1024)} MiB.",
        _FOLDER: "It is a folder. Name a run folder, or a findings file that ends with .sarif.",
    }
    if result.exit_code != 0:
        reason = reasons.get(result.exit_code, f"git exited with status {result.exit_code}.")
        raise ForePassError(f"ForePass could not read {shown} for the baseline. {reason}")
    size, _, encoded = result.stdout.partition("\n")
    try:
        data = base64.b64decode(encoded)
    except (binascii.Error, ValueError) as error:
        raise ForePassError(f"git gave {shown} in a form that ForePass cannot read.") from error
    if not size.strip().isdigit() or int(size) != len(data):
        raise ForePassError(f"git stopped part of the way through {shown}, so ForePass cannot use it.")
    return data
