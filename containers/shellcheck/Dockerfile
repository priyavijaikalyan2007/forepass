# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 589e6354-2a95-4b0c-9c2e-9dc1ffa2c0ae
# Created: 2026

# A self-built image for ShellCheck, which ForePass runs for shell scripts.
# ForePass checks this Dockerfile in so a user can build the image. The base
# image is the one the Bandit image pins. The release archive is pinned by
# version and by the sha256 that GitHub records for each release asset, since
# the release has no checksum file. The actionlint image copies the same binary.

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS fetch

# TARGETARCH is set by the builder. Map it to the pinned asset and checksum.
# ShellCheck is GPL-3.0, class A. Version v0.12.0 was released on 3 December
# 2026, so it meets the seven-day rule. Python downloads, checks, and unpacks
# the archive, so no package installs.
ARG TARGETARCH
RUN set -eu; \
    version="v0.12.0"; \
    case "${TARGETARCH}" in \
      amd64) arch="x86_64"; sha="28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754"; ;; \
      arm64) arch="aarch64"; sha="ce1d8583a588c1065afc6808ee2d80746d463228323281e625300b3c5df35491"; ;; \
      *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1; ;; \
    esac; \
    python3 - "${version}" "${arch}" "${sha}" <<'PY'
import hashlib, io, sys, tarfile, urllib.request
version, arch, sha = sys.argv[1:4]
url = f"https://github.com/koalaman/shellcheck/releases/download/{version}/shellcheck-{version}.linux.{arch}.tar.xz"
data = urllib.request.urlopen(url, timeout=120).read()
actual = hashlib.sha256(data).hexdigest()
if actual != sha:
    sys.exit(f"Checksum mismatch for {url}: {actual}")
with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as archive:
    member = archive.getmember(f"shellcheck-{version}/shellcheck")
    with open("/opt/shellcheck", "wb") as out:
        out.write(archive.extractfile(member).read())
PY
RUN chmod 0755 /opt/shellcheck && /opt/shellcheck --version

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

COPY --from=fetch /opt/shellcheck /usr/local/bin/shellcheck

# Run as a non-root user. ForePass also sets the user at run time.
RUN useradd --create-home --uid 1000 forepass
USER forepass

ENTRYPOINT ["shellcheck"]
