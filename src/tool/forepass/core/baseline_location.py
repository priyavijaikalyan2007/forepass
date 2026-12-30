# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d946b11a-3c82-423d-82cd-7bdcd7d5e3ba
# Created: 2026

# COMPONENT: ForePassBaselineLocation
# PURPOSE: Parses where a baseline lives: a local run or file, a ref of the target's repository, an HTTPS address, or
#          a bucket.
# RELATES: [[ForePassBaselineStore]] [[ForePassConfiguration]] [[ForePassCodeTrack]]
# FLOW: --baseline or the setting baseline_store -> parse(value) -> Location -> baseline_store.read
# SECURITY: A pre-signed address holds a signature in its query, so `shown` never includes the query. A ref or a path
#           that could act as an option of git, or that leaves the repository, is refused.

"""The location of a baseline (#286, #527).

A location is one of these:

- A local run identifier, run folder, or findings file, as `--baseline` took
  before.
- `git:<ref>:<path>`, a run folder or a findings file in a ref of the target's
  own repository. ForePass fetches no ref, so the user's job fetches it first.
- `https://<host>/<path>`, a findings file at a public or pre-signed address.
- `s3://<bucket>/<path>` or `gs://<bucket>/<path>`, a run folder or a findings
  file in a private bucket, which the cloud's own tool reads (#528).
"""

from __future__ import annotations

import posixpath
import re
import urllib.parse
from dataclasses import dataclass

from forepass.core.errors import ForePassError

LOCAL = "local"
GIT = "git"
HTTPS = "https"
S3 = "s3"
GCS = "gcs"

_GIT_PREFIX = "git:"
# A ref, a commit, or a revision such as HEAD~1. It starts with a letter or a digit, so git cannot read it as an
# option, and it holds no character that git gives a meaning beyond a revision.
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/~^-]{0,254}")
# A path in the ref: relative, with no control character, no backslash, and no colon.
_PATH_CHARACTER = re.compile(r"[^\x00-\x1f\x7f\\:]*")
# The scheme of each bucket store, by its kind (#528).
_BUCKET_SCHEMES = {S3: "s3://", GCS: "gs://"}
# A bucket's name, as AWS and Google allow it: lower case, digits, dots, and hyphens, and underscores for GCS.
_BUCKET = {
    S3: re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"),
    GCS: re.compile(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]"),
}
# The characters that an object's path may not hold, beyond those of a git path: gcloud storage reads *, ?, and [
# as wildcards, and # can start a fragment.
_OBJECT_WILDCARDS = re.compile(r"[*?\[\]#]")


@dataclass(frozen=True)
class Location:
    """Where a baseline lives.

    Attributes:
        kind: LOCAL, GIT, HTTPS, S3, or GCS.
        value: The value as the user wrote it. For an HTTPS address it holds the query, so only `shown` may reach a
            report or a message.
        ref: The ref of a GIT location.
        path: The path of a GIT, S3, or GCS location, with no leading or trailing slash, or "" for the root.
        bucket: The bucket of an S3 or GCS location.
    """

    kind: str
    value: str
    ref: str = ""
    path: str = ""
    bucket: str = ""

    @property
    def shown(self) -> str:
        """Returns the location as a report or a message may show it: an HTTPS address with no query."""
        if self.kind != HTTPS:
            return self.value
        parts = urllib.parse.urlsplit(self.value)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port is not None else ""
        return f"https://{host}{port}{parts.path}"

    @property
    def host(self) -> str:
        """Returns the host of an HTTPS location, or ""."""
        if self.kind != HTTPS:
            return ""
        return urllib.parse.urlsplit(self.value).hostname or ""


def parse(value: object, origin: str = "--baseline") -> Location:
    """Parses a baseline location.

    Args:
        value: The value of --baseline or of the setting baseline_store.
        origin: The option or setting that gave the value, for the error message.

    Raises:
        ForePassError: If the value is empty, or a GIT, HTTPS, S3, or GCS location that is not valid.
    """
    if not isinstance(value, str) or not value.strip():
        raise ForePassError(
            f"{origin} needs a location, such as a run identifier, git:<ref>:<path>, or an HTTPS address."
        )
    if value.startswith(_GIT_PREFIX):
        return _git(value, origin)
    lowered = value.lower()
    if lowered.startswith("https://"):
        return _https(value, origin)
    if lowered.startswith("http://"):
        raise ForePassError(f"{origin} names an address with http://. ForePass reads a baseline only over HTTPS.")
    for kind, scheme in _BUCKET_SCHEMES.items():
        if value.startswith(scheme):
            return _bucket(kind, value, origin)
    if lowered.startswith(tuple(_BUCKET_SCHEMES.values())):
        raise ForePassError(f"{origin} names a bucket with a scheme in upper case. Write s3:// or gs://.")
    return Location(LOCAL, value)


def _git(value: str, origin: str) -> Location:
    """Parses git:<ref>:<path>."""
    ref, separator, path = value[len(_GIT_PREFIX):].partition(":")
    if not separator or not _REF.fullmatch(ref) or ".." in ref or "//" in ref or ref.endswith((".", "/", ".lock")):
        raise ForePassError(
            f"{origin} names a git location that ForePass cannot use. Write git:<ref>:<path>, such as"
            " git:forepass-history:runs/latest. The ref starts with a letter or a digit."
        )
    path = path.strip("/")
    normal = posixpath.normpath(path) if path else ""
    if not _PATH_CHARACTER.fullmatch(path) or ".." in path.split("/") or normal != path:
        raise ForePassError(
            f"{origin} names a git path that ForePass cannot use. The path is relative to the root of the ref, such as"
            " runs/latest, with no '..' and no control character."
        )
    return Location(GIT, f"{_GIT_PREFIX}{ref}:{path}", ref=ref, path=path)


def _bucket(kind: str, value: str, origin: str) -> Location:
    """Parses s3://<bucket>/<path> or gs://<bucket>/<path>."""
    scheme = _BUCKET_SCHEMES[kind]
    bucket, _, path = value[len(scheme):].partition("/")
    if not _BUCKET[kind].fullmatch(bucket) or ".." in bucket:
        raise ForePassError(
            f"{origin} names a bucket that ForePass cannot use. Write {scheme}<bucket>/<path>, such as"
            f" {scheme}example-forepass/runs/latest, with the bucket's name in lower case."
        )
    path = path.strip("/")
    normal = posixpath.normpath(path) if path else ""
    if (not _PATH_CHARACTER.fullmatch(path) or _OBJECT_WILDCARDS.search(path) or ".." in path.split("/")
            or normal != path):
        raise ForePassError(
            f"{origin} names a path in a bucket that ForePass cannot use. The path is relative to the bucket, such"
            " as runs/latest, with no '..', no wildcard, and no control character."
        )
    return Location(kind, f"{scheme}{bucket}/{path}", path=path, bucket=bucket)


def _https(value: str, origin: str) -> Location:
    """Parses an HTTPS address of a findings file."""
    try:
        parts = urllib.parse.urlsplit(value)
        parts.port  # noqa: B018 - reading the port checks it.
    except ValueError as error:
        raise ForePassError(f"{origin} names an HTTPS address that is not valid.") from error
    if not parts.hostname or parts.username is not None or parts.password is not None or not parts.path.strip("/"):
        raise ForePassError(
            f"{origin} names an HTTPS address that ForePass cannot use. Name the findings file, such as"
            " https://example.com/runs/latest/findings.sarif, with no user name or password in it."
        )
    if any(ord(character) < 0x21 or ord(character) == 0x7F for character in value):
        raise ForePassError(f"{origin} names an HTTPS address with a space or a control character.")
    return Location(HTTPS, value)
