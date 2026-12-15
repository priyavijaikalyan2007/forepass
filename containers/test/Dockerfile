# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d91d031e-e39f-4610-b35f-47a95a5755fe
# Created: 2026

# A self-built image that runs the BATS tests for the root operation scripts.
# The tests run here, not on the host, so no test tool is installed on the host.
# The base image is the same pinned Python image as the Bandit image. The root
# scripts need Python, and the published bats/bats image has none.

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# bats-core v1.14.0, released 21 July 2026, MIT. The release tag is signed.
# fetch_bats.py verifies the archive against this pinned digest before the build
# unpacks it. Python downloads it, because the base image has no curl.
ARG BATS_VERSION=1.14.0
ARG BATS_SHA256=bb537b70b15b732f6d8827dd6578e3d8ce166636ce1f18ea9a074184fcce9177

COPY fetch_bats.py /tmp/fetch_bats.py
RUN python /tmp/fetch_bats.py && rm /tmp/fetch_bats.py
RUN set -eu; \
    mkdir /tmp/bats; \
    tar -xzf /tmp/bats.tar.gz -C /tmp/bats --strip-components=1; \
    /tmp/bats/install.sh /usr/local; \
    rm -rf /tmp/bats /tmp/bats.tar.gz; \
    bats --version

# Run as a non-root user. The test command also sets the user at run time.
RUN useradd --create-home --uid 1000 forepass
USER forepass

ENTRYPOINT ["bats"]
