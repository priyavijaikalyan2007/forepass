# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: dc7d07f3-d65f-4018-8382-88b5f83ac576
# Created: 2026

# COMPONENT: ForePassBaselineStore
# PURPOSE: Reads a baseline from a ref of the target's repository, an HTTPS address, or a bucket (#286, #527, #528).
# RELATES: [[ForePassBaselineLocation]] [[ForePassSarifInput]] [[ForePassCodeTrack]] [[ForePassRunComparison]]
# FLOW: baseline_location.Location -> read() -> the findings, run.json, and unchecked.sarif -> a RunView
# SECURITY: git runs in the pinned git image, offline, with the target mounted read-only, as the scope's git does. An
#           HTTPS read needs the grant baseline = "https", reaches only the address's host, and never shows its query.
#           A bucket read runs the cloud's own pinned tool, with the user's credentials mounted read-only and copied
#           into the container's memory. No tool's error text leaves the container, since it can quote the store.

"""Reads a baseline that lives in a Git ref, at an HTTPS address, or in a bucket.

A local baseline stays with the code track, which reads it from the output
folder or a path. This module reads the other kinds:

- A Git ref of the target's own repository. ForePass reads each file with
  `git cat-file`, which runs no filter of the repository. It fetches no ref.
- An HTTPS address of a findings file, public or pre-signed. ForePass reads it
  with its own fetcher, under the grant `baseline = "https"`.
- An S3 or a GCS bucket, under the grant `baseline = "s3"` or `"gcs"`. ForePass
  runs the AWS or the Google Cloud command-line tool in its pinned image. The
  user decided on 30 December 2026 how the credentials reach it (#528).

Each file passes the reader of #525, so a broken baseline stops the run with
an error that names it.
"""

from __future__ import annotations

import base64
import binascii
import os
import urllib.parse
from collections.abc import Mapping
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

# The grant that lets a run read a remote baseline, and its mode for each kind of location.
GRANT = "baseline"
HTTPS_MODE = "https"
S3_MODE = "s3"
GCS_MODE = "gcs"
_MODES = {baseline_location.HTTPS: HTTPS_MODE, baseline_location.S3: S3_MODE, baseline_location.GCS: GCS_MODE}
# The tool of tools.lock that reads each kind of bucket.
AWS_TOOL_ID = "aws-cli"
GOOGLE_TOOL_ID = "google-cloud-cli"
# The variables that ForePass passes to the AWS tool by name, never by value, as the user decided (#528).
AWS_VARIABLES = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_REGION")
# The variable that names a Google key file, which ForePass mounts read-only.
GOOGLE_KEY_VARIABLE = "GOOGLE_APPLICATION_CREDENTIALS"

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
_MISSING, _TOO_LARGE, _FOLDER, _DENIED, _NO_CREDENTIALS = 3, 4, 5, 6, 7

# Where a bucket read finds the user's credentials in the container. Each folder is mounted read-only, and the script
# copies it into the container's memory, since each tool writes its caches there. So the user's files never change.
_CREDENTIALS = "/creds"
_AWS_FOLDER = f"{_CREDENTIALS}/aws"
_GOOGLE_FOLDER = f"{_CREDENTIALS}/gcloud"
_GOOGLE_KEY = f"{_CREDENTIALS}/key.json"
_HOME = "/tmp"
# Each script reads the object's size first, so a file past the limit is refused before a byte of it arrives, and
# then caps the bytes again as they arrive. It prints the size on its first line and the bytes in base64, as the git
# read does. Each tool's error text stays in the container: only the exit status leaves it. It exits 3 for no such
# object, 4 for an object past the limit, 6 for a read that the cloud refused, and 7 for credentials that the tool
# could not use.
_LIMIT = sarif_input.MAX_LOG_BYTES
_S3_SCRIPT = (
    f'[ -d {_AWS_FOLDER} ] && cp -R {_AWS_FOLDER} {_HOME}/.aws; '
    'E=/tmp/error; '
    'S=$(aws s3api head-object --bucket "$1" --key "$2" --query ContentLength --output text 2>$E) || { '
    'grep -q "(404)" $E && exit 3; '
    'grep -q -e "(403)" -e AccessDenied $E && exit 6; '
    'grep -q -e "(400)" -e NoCredentials -e "Unable to locate credentials" -e ExpiredToken -e SSO -e "aws login"'
    ' $E && exit 7; '
    'exit 2; }; '
    'case "$S" in ""|*[!0-9]*) exit 2;; esac; '
    f'[ "$S" -le {_LIMIT} ] || exit 4; '
    'echo "$S"; '
    f'aws s3 cp "s3://$1/$2" - 2>$E | head -c {_LIMIT + 1} | base64'
)
_GCS_SCRIPT = (
    f'export CLOUDSDK_CONFIG={_HOME}/gcloud; mkdir -p $CLOUDSDK_CONFIG; '
    f'[ -d {_GOOGLE_FOLDER} ] && (cd {_GOOGLE_FOLDER} && tar --exclude=./logs -cf - .) | (cd $CLOUDSDK_CONFIG'
    ' && tar -xf -); '
    'E=/tmp/error; '
    f'if [ -f {_GOOGLE_KEY} ]; then gcloud auth login --cred-file={_GOOGLE_KEY} --quiet >/dev/null 2>$E || exit 7;'
    ' fi; '
    'S=$(gcloud storage objects describe "$1" --format="value(size)" 2>$E) || { '
    'grep -q "not found: 404" $E && exit 3; '
    'grep -q -e "403" -e "does not have storage" $E && exit 6; '
    'grep -q -e "401" -e "credential" -e "active account" -e "auth login" $E && exit 7; '
    'exit 2; }; '
    'case "$S" in ""|*[!0-9]*) exit 2;; esac; '
    f'[ "$S" -le {_LIMIT} ] || exit 4; '
    'echo "$S"; '
    f'gcloud storage cat "$1" 2>$E | head -c {_LIMIT + 1} | base64'
)
# gcloud's own settings for a run with no prompt, no update check, no usage report, and no log file.
_GCLOUD_ENV = {
    "CLOUDSDK_CORE_DISABLE_PROMPTS": "1",
    "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK": "1",
    "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "1",
    "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "1",
}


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
        home: The user's home folder, which holds ~/.aws and ~/.config/gcloud, or None for the real one.
        environ: ForePass's own environment, for GOOGLE_APPLICATION_CREDENTIALS, or None for the real one.
    """

    target: Path
    config: Configuration
    lock: tool_lock.ToolLock
    command_runner: process.CommandRunner
    fetcher: http_fetch.Fetch | None = None
    home: Path | None = None
    environ: Mapping[str, str] | None = None


def read(location: Location, how: str, context: Context) -> ReadBaseline:
    """Reads a baseline from a Git ref, an HTTPS address, or a bucket.

    Args:
        location: A GIT, HTTPS, S3, or GCS location.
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
    if location.kind not in (baseline_location.GIT, baseline_location.S3, baseline_location.GCS):
        raise ValueError(f"baseline_store reads no {location.kind} location.")
    _check_grant(location, context)
    if location.path.endswith(".sarif"):
        log = _log(location, location.path, context)
        return ReadBaseline(log, run_comparison.RunView(entries=comparison.entries_from_sarif(log)), record)
    log = _log(location, _join(location.path, FINDINGS_FILE), context)
    carried_bytes = _file(location, _join(location.path, UNCHECKED_FILE), context, required=False)
    carried = (
        comparison.entries_from_sarif(_checked(carried_bytes, f"The file {UNCHECKED_FILE} of the baseline", location))
        if carried_bytes is not None else []
    )
    record_bytes = _file(location, _join(location.path, RECORD_FILE), context, required=False)
    return ReadBaseline(log, run_comparison.view_of_run(log, _record(record_bytes), carried), record)


def _join(folder: str, name: str) -> str:
    return f"{folder}/{name}" if folder else name


def _check_grant(location: Location, context: Context) -> None:
    """Stops the run when a remote location lacks its grant. A Git ref is read offline, so it needs none."""
    mode = _MODES.get(location.kind)
    if mode is None or context.config.network_mode(GRANT) == mode:
        return
    what = {HTTPS_MODE: "at an HTTPS address", S3_MODE: "in an S3 bucket", GCS_MODE: "in a GCS bucket"}[mode]
    raise ForePassError(
        f"The baseline {location.shown} is {what}, so it needs the network. Grant it with"
        f' baseline = "{mode}" under [network] in the target\'s forepass.toml.'
    )


def _from_https(location: Location, context: Context) -> dict:
    """Reads a findings file at an HTTPS address, under the grant."""
    _check_grant(location, context)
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


def _log(location: Location, path: str, context: Context) -> dict:
    data = _file(location, path, context, required=True)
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


def _file(location: Location, path: str, context: Context, *, required: bool) -> bytes | None:
    """Reads one file of a ref or a bucket, or returns None for an optional file that is not there."""
    if location.kind == baseline_location.GIT:
        tool_id, tool, shown = scan_scope.GIT_TOOL_ID, "git", f"{path} in the ref {location.ref}"
    elif location.kind == baseline_location.S3:
        tool_id, tool, shown = AWS_TOOL_ID, "The AWS command-line tool", f"s3://{location.bucket}/{path}"
    else:
        tool_id, tool, shown = GOOGLE_TOOL_ID, "The Google Cloud command-line tool", f"gs://{location.bucket}/{path}"
    try:
        locked = context.lock.get(tool_id)
    except ForePassError as error:
        raise ForePassError(
            f"ForePass reads this baseline with the {tool_id} image, which tools.lock does not pin."
        ) from error
    image = locked.source or locked.digest
    if location.kind == baseline_location.GIT:
        argv = container.build_run_command(
            runtime=context.config.container_runtime(),
            image=image,
            command=["-c", _READ_SCRIPT, "sh", f"{location.ref}:{path}"],
            mounts=[
                container.Mount(source=context.target.resolve(), target=_MOUNT),
                *scan_scope.linked_git_mounts(context.target),
            ],
            network=container.NETWORK_NONE,
            env=scan_scope.GIT_ENV,
            entrypoint="sh",
        )
    else:
        argv = _bucket_command(location, path, image, context)
    try:
        result = context.command_runner.run(argv, timeout=_TIMEOUT_SECONDS)
    except (process.CommandNotFoundError, process.CommandTimeoutError, container.ImageMissingError) as error:
        raise ForePassError(f"{tool} could not read {shown} for the baseline: {error}") from error
    if result.exit_code == _MISSING and not required:
        return None
    if result.exit_code != 0:
        reason = _reasons(location).get(result.exit_code, f"{tool} exited with status {result.exit_code}.")
        raise ForePassError(f"ForePass could not read {shown} for the baseline. {reason}")
    size, _, encoded = result.stdout.partition("\n")
    try:
        data = base64.b64decode(encoded)
    except (binascii.Error, ValueError) as error:
        raise ForePassError(f"{tool} gave {shown} in a form that ForePass cannot read.") from error
    if not size.strip().isdigit() or int(size) != len(data):
        raise ForePassError(f"{tool} stopped part of the way through {shown}, so ForePass cannot use it.")
    return data


def _reasons(location: Location) -> dict[int, str]:
    """Returns what each exit status of a read means, for the kind of location."""
    limit = f"The file is larger than {_LIMIT // (1024 * 1024)} MiB."
    if location.kind == baseline_location.GIT:
        return {
            _MISSING: "The ref holds no such file, or the repository has no such ref. ForePass fetches no ref, so"
                      " fetch it first.",
            _TOO_LARGE: limit,
            _FOLDER: "It is a folder. Name a run folder, or a findings file that ends with .sarif.",
        }
    if location.kind == baseline_location.S3:
        denied = ("S3 refused the read. The credentials need s3:GetObject on the files, and s3:ListBucket on the"
                  " bucket. With both, S3 tells a missing optional file from a refused one.")
        credentials = ("The AWS tool found no credentials that it could use, or they have expired. ForePass mounts"
                       " ~/.aws read-only, and passes " + ", ".join(AWS_VARIABLES) + " by name.")
    else:
        denied = ("GCS refused the read. The credentials need storage.objects.get on the files, and"
                  " storage.objects.list on the bucket. With both, GCS tells a missing optional file from a refused"
                  " one.")
        credentials = ("The Google Cloud tool found no credentials that it could use, or they have expired. ForePass"
                       f" mounts ~/.config/gcloud read-only, and the key file that {GOOGLE_KEY_VARIABLE} names.")
    return {
        _MISSING: "The bucket holds no such file, or there is no such bucket.",
        _TOO_LARGE: limit,
        _DENIED: denied,
        _NO_CREDENTIALS: credentials,
    }


def _bucket_command(location: Location, path: str, image: str, context: Context) -> list[str]:
    """Builds the command that reads one object of a bucket with the cloud's own tool."""
    home = context.home if context.home is not None else Path.home()
    environ = context.environ if context.environ is not None else os.environ
    mounts: list[container.Mount] = []
    if location.kind == baseline_location.S3:
        folder = home / ".aws"
        if folder.is_dir():
            mounts.append(container.Mount(source=folder.resolve(), target=_AWS_FOLDER))
        return container.build_run_command(
            runtime=context.config.container_runtime(), image=image,
            command=["-c", _S3_SCRIPT, "sh", location.bucket, path], mounts=mounts,
            # The tool reaches the cloud through the runtime's own network, under the grant.
            network=None, env={"HOME": _HOME}, entrypoint="sh", pass_env=AWS_VARIABLES,
        )
    folder = home / ".config" / "gcloud"
    if folder.is_dir():
        mounts.append(container.Mount(source=folder.resolve(), target=_GOOGLE_FOLDER))
    key = environ.get(GOOGLE_KEY_VARIABLE, "")
    if key:
        key_path = Path(key).expanduser()
        if not key_path.is_file():
            raise ForePassError(
                f"{GOOGLE_KEY_VARIABLE} names no file, so ForePass cannot pass the key to the Google Cloud tool."
            )
        mounts.append(container.Mount(source=key_path.resolve(), target=_GOOGLE_KEY))
    return container.build_run_command(
        runtime=context.config.container_runtime(), image=image,
        command=["-c", _GCS_SCRIPT, "sh", f"gs://{location.bucket}/{path}"], mounts=mounts,
        network=None, env={"HOME": _HOME, **_GCLOUD_ENV}, entrypoint="sh",
    )
