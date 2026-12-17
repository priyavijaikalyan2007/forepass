# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 00e3f339-08aa-41ca-b461-fd49666e7bea
# Created: 2026

# A self-built image for Docker Compose, which ForePass runs to validate
# Compose files with `docker compose config`. It needs no Docker daemon. The
# base image is the one the Bandit image pins. The release binary is pinned by
# version and by the sha256 that the release publishes beside each binary.

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS fetch

# TARGETARCH is set by the builder. Map it to the pinned binary and checksum.
# Docker Compose is Apache-2.0, class A. Version v5.8.1 was released on
# 27 November 2026, so it meets the seven-day rule. Python downloads and
# checks the binary, so no package installs.
ARG TARGETARCH
RUN set -eu; \
    version="v5.8.1"; \
    case "${TARGETARCH}" in \
      amd64) arch="x86_64"; sha="cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359"; ;; \
      arm64) arch="aarch64"; sha="e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce"; ;; \
      *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1; ;; \
    esac; \
    python3 - "${version}" "${arch}" "${sha}" <<'PY'
import hashlib, sys, urllib.request
version, arch, sha = sys.argv[1:4]
url = f"https://github.com/docker/compose/releases/download/{version}/docker-compose-linux-{arch}"
data = urllib.request.urlopen(url, timeout=120).read()
actual = hashlib.sha256(data).hexdigest()
if actual != sha:
    sys.exit(f"Checksum mismatch for {url}: {actual}")
with open("/opt/docker-compose", "wb") as out:
    out.write(data)
PY
RUN chmod 0755 /opt/docker-compose && /opt/docker-compose version

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

COPY --from=fetch /opt/docker-compose /usr/local/bin/docker-compose

# Run as a non-root user. ForePass also sets the user at run time.
RUN useradd --create-home --uid 1000 forepass
USER forepass

ENTRYPOINT ["docker-compose"]
