# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7234033b-55de-47f5-bf7d-1d0285d87868
# Created: 2026

# COMPONENT: ForePassSarifInput
# PURPOSE: Reads a SARIF log that a tool wrote, as untrusted input, with a check of each field that ForePass reads.
# RELATES: [[ForePassOpengrepSarif]] [[ForePassDotnetSarif]] [[ForePassTenantFilter]]
# FLOW: a tool's SARIF text -> size and shape checks -> runs and results -> typed fields -> a target path
# SECURITY: A tool's output is untrusted (#293, #522). A field of the wrong type, a value past a limit, or a path that
#           leaves the target makes the whole log unreadable, so the check fails and the run exits with status 3.
#           No error message holds the tool's text, which can quote the target's source.

"""Reads a SARIF log that a tool wrote, as untrusted input.

Opengrep and the .NET compiler write SARIF logs that ForePass converts into its
own findings. Each field that ForePass reads is checked here for its type and
its size, so a log of the wrong shape fails the check, never the run, and never
counts as clean. A malformed result does not vanish: it makes the whole log
unreadable, since a dropped result could hide a finding.

A field that SARIF lets a tool leave out, such as a result's location, reads
as None. A field that is present with the wrong type is malformed.
"""

from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path

from forepass.runners.base import UnreadableOutput

# The limits of a log. Each is far above what a tool writes for a large target, so only a broken or hostile log meets
# one. A log past a limit is unreadable.
MAX_LOG_BYTES = 512 * 1024 * 1024
MAX_RESULTS = 250_000
MAX_RULE_ID = 512
MAX_TEXT = 64 * 1024
MAX_URI = 4096
MAX_LINE = 10_000_000
# The deepest nesting of a JSON file. Python 3.11's reader stops near 1000 levels and a later one reads far more, so
# this limit makes each version refuse the same files (#525). A SARIF log nests about 12 levels.
MAX_DEPTH = 200

_FILE_SCHEME = "file://"
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# A control character, which no file path or rule identifier holds.
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def read_runs(text: str, label: str) -> list[dict]:
    """Returns the runs of a SARIF log.

    Args:
        text: The log as text.
        label: The kind of log, such as "The Opengrep log", for the error message.

    Raises:
        UnreadableOutput: If the log is empty, too large, too deep, not JSON, or has no list of runs that are tables.
    """
    # A character takes at least one byte, so this bounds the bytes too.
    if len(text) > MAX_LOG_BYTES:
        raise UnreadableOutput(f"{label} is larger than {MAX_LOG_BYTES // (1024 * 1024)} MiB.")
    stripped = text.strip()
    if not stripped:
        raise UnreadableOutput(f"{label} is empty.")
    try:
        log = json.loads(stripped)
    except json.JSONDecodeError as error:
        raise UnreadableOutput(f"{label} is not JSON.") from error
    except RecursionError as error:
        # Python's JSON reader stops at its recursion limit, so a deeply nested log fails here, not the run.
        raise UnreadableOutput(f"{label} nests too deeply.") from error
    _check_depth(log, label)
    runs = log.get("runs") if isinstance(log, dict) else None
    if not isinstance(runs, list) or not all(isinstance(run, dict) for run in runs):
        raise UnreadableOutput(f"{label} has no list of runs.")
    if sum(len(results_of(run, label)) for run in runs) > MAX_RESULTS:
        raise UnreadableOutput(f"{label} has more than {MAX_RESULTS} results.")
    return runs


def results_of(run: dict, label: str) -> list[dict]:
    """Returns the results of a run, or an empty list when it has none.

    Raises:
        UnreadableOutput: If the results are not a list of tables.
    """
    results = run.get("results")
    if results is None:
        return []
    if not isinstance(results, list) or not all(isinstance(result, dict) for result in results):
        raise UnreadableOutput(f"{label} has a run whose results are not a list of tables.")
    return results


def rule_id(result: dict, label: str) -> str | None:
    """Returns a result's rule identifier, or None when it has none.

    Raises:
        UnreadableOutput: If the identifier is not text, is too long, or holds a control character.
    """
    value = result.get("ruleId")
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > MAX_RULE_ID or _CONTROL.search(value):
        raise UnreadableOutput(f"{label} has a result whose rule identifier is not valid.")
    return value


def message_text(result: dict, label: str) -> str | None:
    """Returns the text of a result's message, or None when it has none.

    Raises:
        UnreadableOutput: If the message is not a table, or its text is not text or is too long.
    """
    message = result.get("message")
    if message is None:
        return None
    text = message.get("text") if isinstance(message, dict) else None
    if not isinstance(message, dict) or (text is not None and (not isinstance(text, str) or len(text) > MAX_TEXT)):
        raise UnreadableOutput(f"{label} has a result whose message is not valid.")
    return text


def physical_location(result: dict, label: str) -> dict | None:
    """Returns the physical location of a result's first location, or None when it has none.

    Raises:
        UnreadableOutput: If the locations are not a list of tables, or the physical location is not a table.
    """
    locations = result.get("locations")
    if locations is None or locations == []:
        return None
    if not isinstance(locations, list) or not all(isinstance(item, dict) for item in locations):
        raise UnreadableOutput(f"{label} has a result whose locations are not a list of tables.")
    physical = locations[0].get("physicalLocation")
    if physical is None:
        return None
    if not isinstance(physical, dict):
        raise UnreadableOutput(f"{label} has a result whose physical location is not a table.")
    return physical


def artifact_uri(location: dict, label: str) -> str | None:
    """Returns the URI of a physical location's artifact, or None when it has none.

    Raises:
        UnreadableOutput: If the artifact location is not a table, or its URI is not text.
    """
    artifact = location.get("artifactLocation")
    if artifact is None:
        return None
    uri = artifact.get("uri") if isinstance(artifact, dict) else None
    if not isinstance(artifact, dict) or (uri is not None and not isinstance(uri, str)):
        raise UnreadableOutput(f"{label} has a result whose artifact location is not valid.")
    return uri or None


def region_line(location: dict, key: str, label: str) -> int | None:
    """Returns a line or a column of a physical location's region, such as "startLine", or None when it has none.

    Raises:
        UnreadableOutput: If the region is not a table, or the value is not a whole number from 1 to MAX_LINE.
    """
    region = location.get("region")
    if region is None:
        return None
    value = region.get(key) if isinstance(region, dict) else None
    if not isinstance(region, dict) or (
        value is not None and (isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_LINE)
    ):
        raise UnreadableOutput(f"{label} has a result whose region is not valid.")
    return value or None


def target_path(uri: str, mount_prefix: str, label: str) -> str:
    """Returns a result's path relative to the target, from its URI in the container.

    The URI may carry the file scheme, and it may start with the folder where the target was mounted. What remains
    must be a path inside the target.

    Args:
        uri: The URI of the result's artifact.
        mount_prefix: The folder in the container where the target was mounted, such as "/scan".
        label: The kind of log, for the error message.

    Raises:
        UnreadableOutput: If the URI is too long, holds a control character, names another scheme, or leaves the
            target, such as with ".." or an absolute path outside the mount.
    """
    problem = f"{label} has a result whose path is not inside the target."
    if len(uri) > MAX_URI or _CONTROL.search(uri):
        raise UnreadableOutput(problem)
    path = uri[len(_FILE_SCHEME):] if uri.startswith(_FILE_SCHEME) else uri
    if _SCHEME.match(path):
        raise UnreadableOutput(problem)
    prefix = mount_prefix.rstrip("/") + "/"
    if path.startswith(prefix):
        path = path[len(prefix):]
    if not path or ".." in path.split("/") or "\\" in path:
        raise UnreadableOutput(problem)
    normalized = posixpath.normpath(path)
    # An absolute path that is not under the mount, such as /etc/passwd, is outside the target.
    if normalized in (".", "") or normalized.startswith("/"):
        raise UnreadableOutput(problem)
    return normalized



# The levels of a SARIF result.
_LEVELS = frozenset({"error", "warning", "note", "none"})


def check_log(log: object, label: str) -> None:
    """Checks a SARIF log that a runner built, before the normalizer and the reports read it (#523).

    Each runner builds its log with `sarif.build_log`, so a log of the wrong shape is a defect of ForePass. The gate
    checks each field that the normalizer and the reports read, so such a defect fails one check, not the run.

    Raises:
        UnreadableOutput: If a field has the wrong type or size, or a path is not a relative path inside the target.
    """
    if not isinstance(log, dict):
        raise UnreadableOutput(f"{label} is not a table.")
    runs = log.get("runs")
    if not isinstance(runs, list) or not all(isinstance(run, dict) for run in runs):
        raise UnreadableOutput(f"{label} has no list of runs.")
    for run in runs:
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        name = driver.get("name") if isinstance(driver, dict) else None
        if not isinstance(name, str) or not name or len(name) > MAX_RULE_ID or _CONTROL.search(name):
            raise UnreadableOutput(f"{label} has a run with no valid tool name.")
        for result in results_of(run, label):
            _check_result(result, label)


def read_json(path: Path, label: str) -> object:
    """Reads a JSON file that an earlier run wrote, as untrusted input (#525).

    Raises:
        UnreadableOutput: If the file is a link or not a file, is past the size limit, is not UTF-8 text, is not
            JSON, or nests too deeply.
    """
    if path.is_symlink() or not path.is_file():
        raise UnreadableOutput(f"{label} is not a regular file.")
    try:
        if path.stat().st_size > MAX_LOG_BYTES:
            raise UnreadableOutput(f"{label} is larger than {MAX_LOG_BYTES // (1024 * 1024)} MiB.")
        data = path.read_bytes()
    except OSError as error:
        raise UnreadableOutput(f"{label} could not be read.") from error
    return read_json_bytes(data, label)


def read_json_bytes(data: bytes, label: str) -> object:
    """Reads JSON that an earlier run wrote, from a file, a Git ref, or an HTTPS address, as untrusted input (#527).

    Raises:
        UnreadableOutput: If the data is past the size limit, is not UTF-8 text, is not JSON, or nests too deeply.
    """
    if len(data) > MAX_LOG_BYTES:
        raise UnreadableOutput(f"{label} is larger than {MAX_LOG_BYTES // (1024 * 1024)} MiB.")
    try:
        value = json.loads(data.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise UnreadableOutput(f"{label} is not UTF-8 text.") from error
    except json.JSONDecodeError as error:
        raise UnreadableOutput(f"{label} is not JSON.") from error
    except RecursionError as error:
        raise UnreadableOutput(f"{label} nests too deeply.") from error
    _check_depth(value, label)
    return value


def _check_depth(value: object, label: str) -> None:
    """Refuses JSON that nests deeper than MAX_DEPTH. It walks with a list, so a deep value cannot exhaust the stack."""
    pending = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        children = item.values() if isinstance(item, dict) else item if isinstance(item, list) else ()
        if children and depth >= MAX_DEPTH:
            raise UnreadableOutput(f"{label} nests too deeply.")
        pending.extend((child, depth + 1) for child in children)


def read_log_file(path: Path, label: str) -> dict:
    """Reads a SARIF file that an earlier run wrote, such as a baseline, and checks it as the gate checks a log (#525).

    A baseline can be any file, since `--baseline` and `forepass diff` take a path. So each field that the comparison
    and the reports read must have its type and size.

    Raises:
        UnreadableOutput: If read_json or check_log refuses the file.
    """
    return _checked_log(read_json(path, label), label)


def read_log_bytes(data: bytes, label: str) -> dict:
    """Reads a SARIF log of an earlier run from bytes, and checks it as read_log_file does (#527).

    Raises:
        UnreadableOutput: If read_json_bytes or check_log refuses the data.
    """
    return _checked_log(read_json_bytes(data, label), label)


def _checked_log(log: object, label: str) -> dict:
    """Returns a parsed log after check_log, which refuses each log that is not a table."""
    check_log(log, label)
    return log  # type: ignore[return-value]


def _check_result(result: dict, label: str) -> None:
    """Checks the fields of one result that the normalizer and the reports read."""
    if not rule_id(result, label):
        raise UnreadableOutput(f"{label} has a result with no rule identifier.")
    message_text(result, label)
    if result.get("level") is not None and result.get("level") not in _LEVELS:
        raise UnreadableOutput(f"{label} has a result whose level is not valid.")
    location = physical_location(result, label)
    uri = artifact_uri(location, label) if location is not None else None
    if location is not None:
        region_line(location, "startLine", label)
    # ForePass writes each path relative to the target root, so a log that it built holds no mount folder.
    if uri is not None and target_path(uri, "/", label) != uri:
        raise UnreadableOutput(f"{label} has a result whose path is not relative to the target.")
    for key in ("partialFingerprints", "properties"):
        value = result.get(key)
        if value is not None and not isinstance(value, dict):
            raise UnreadableOutput(f"{label} has a result whose {key} is not a table.")
    fingerprints = result.get("partialFingerprints") or {}
    if not all(isinstance(key, str) and isinstance(value, str) for key, value in fingerprints.items()):
        raise UnreadableOutput(f"{label} has a result whose fingerprints are not text.")
    suppressions = result.get("suppressions")
    if suppressions is not None and (
        not isinstance(suppressions, list) or not all(isinstance(item, dict) for item in suppressions)
    ):
        raise UnreadableOutput(f"{label} has a result whose suppressions are not a list of tables.")
