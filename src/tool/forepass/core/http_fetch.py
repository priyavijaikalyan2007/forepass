# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6181cd4f-5a04-4ce6-8f3b-12147f21df0b
# Created: 2026

# COMPONENT: ForePassHttpFetch
# PURPOSE: Fetches a document from a fixed set of HTTPS hosts for `forepass tools check` (#488), with a size limit,
#   a time limit, a generic User-Agent, and no redirect to another host.
# RELATES: [[ForePassToolsCheck]]
# FLOW: tools check source -> Fetcher.get -> urllib over HTTPS -> bytes, or FetchError
# SECURITY: Only the hosts that a source names are reachable, and only over HTTPS. A redirect must stay on the same
#   host. A token goes only to the host that it belongs to. A response past its size limit fails. The request names
#   no user, machine, or project.

"""A small HTTPS client with fixed hosts and limits, for the services that `forepass tools check` reads."""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol

from forepass.core.errors import ForePassError

# The User-Agent of each request. It names the client only, so a service learns nothing about the user.
USER_AGENT = "forepass-tools-check"
# The default limits: 8 MiB for a response, and 60 seconds for a request.
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_TIMEOUT = 60.0


class FetchError(ForePassError):
    """Raised when a fetch fails, is refused, or passes a limit.

    Attributes:
        status: The HTTP status of the answer, such as 404, or None when no answer came.
    """

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class Fetch(Protocol):
    """What a source of `forepass tools check` calls to read a document."""

    def get(self, url: str, *, max_bytes: int = DEFAULT_MAX_BYTES, accept: str = "application/json",
            headers: Mapping[str, str] | None = None) -> bytes:
        """Returns the body of a GET request."""
        ...

    def post(self, url: str, body: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES,
             content_type: str = "application/json", accept: str = "application/json",
             headers: Mapping[str, str] | None = None) -> bytes:
        """Returns the body of a POST request."""
        ...

    def head(self, url: str, *, accept: str = "application/json",
             headers: Mapping[str, str] | None = None) -> dict[str, str]:
        """Returns the headers of a HEAD request, with lower-case names."""
        ...


class _SameHost(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to the same host, over HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        if new.scheme != "https" or new.hostname != old.hostname:
            raise FetchError(f"{old.hostname} redirected to another host, {new.hostname}, so ForePass stopped.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class Fetcher:
    """Reads documents from a fixed set of HTTPS hosts.

    Attributes:
        hosts: The hosts that a request may reach, such as {"api.osv.dev"}.
        timeout: The time limit of each request, in seconds.
        tokens: A bearer token by host, such as GitHub's for "api.github.com". A token goes to its own host only.
    """

    hosts: frozenset[str]
    timeout: float = DEFAULT_TIMEOUT
    tokens: Mapping[str, str] = field(default_factory=dict)

    def get(self, url: str, *, max_bytes: int = DEFAULT_MAX_BYTES, accept: str = "application/json",
            headers: Mapping[str, str] | None = None) -> bytes:
        """Returns the body of a GET request. Each of headers goes to this request's host only.

        Raises:
            FetchError: If the host is not allowed, the request fails, or the body passes max_bytes.
        """
        return self._send(urllib.request.Request(url, method="GET"), max_bytes, accept, headers)[0]

    def post(self, url: str, body: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES,
             content_type: str = "application/json", accept: str = "application/json",
             headers: Mapping[str, str] | None = None) -> bytes:
        """Returns the body of a POST request. Each of headers goes to this request's host only.

        Raises:
            FetchError: If the host is not allowed, the request fails, or the body passes max_bytes.
        """
        request = urllib.request.Request(url, data=body, method="POST")
        request.add_header("Content-Type", content_type)
        return self._send(request, max_bytes, accept, headers)[0]

    def head(self, url: str, *, accept: str = "application/json",
             headers: Mapping[str, str] | None = None) -> dict[str, str]:
        """Returns the headers of a HEAD request, with lower-case names. A HEAD request reads no body.

        A registry counts a GET of an image's manifest as a pull, and not a HEAD, so ForePass reads a digest with
        HEAD.

        Raises:
            FetchError: If the host is not allowed or the request fails.
        """
        return self._send(urllib.request.Request(url, method="HEAD"), 0, accept, headers)[1]

    def _send(self, request: urllib.request.Request, max_bytes: int, accept: str,
              headers: Mapping[str, str] | None = None) -> tuple[bytes, dict[str, str]]:
        parts = urllib.parse.urlsplit(request.full_url)
        host = parts.hostname or ""
        if parts.scheme != "https" or host not in self.hosts:
            raise FetchError(f"ForePass may not fetch {parts.scheme}://{host}. It reads only these hosts, over"
                             f" HTTPS: {', '.join(sorted(self.hosts))}.")
        request.add_header("User-Agent", USER_AGENT)
        request.add_header("Accept", accept)
        token = self.tokens.get(host)
        if token:
            # An unredirected header stays off a request that a redirect makes.
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        for name, value in (headers or {}).items():
            request.add_unredirected_header(name, value)
        opener = urllib.request.build_opener(_SameHost())
        try:
            with opener.open(request, timeout=self.timeout) as response:
                data = response.read(max_bytes + 1) if request.get_method() != "HEAD" else b""
                answer = {name.lower(): value for name, value in response.headers.items()}
        except urllib.error.HTTPError as error:
            raise FetchError(f"{host} answered HTTP {error.code} for {parts.path}.", error.code) from error
        except (urllib.error.URLError, OSError, ValueError) as error:
            reason = getattr(error, "reason", error)
            raise FetchError(f"ForePass could not reach {host}: {reason}.") from error
        if len(data) > max_bytes and request.get_method() != "HEAD":
            raise FetchError(f"{host} sent more than {max_bytes} bytes for {parts.path}, so ForePass stopped.")
        return data, answer
