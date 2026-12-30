# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 614bd853-6d19-496e-873b-ddd200613225
# Created: 2026

# A self-built image for Infer 1.3.0 (#459). Infer has no official image. Its release has a Linux build for x86_64
# only, so the image is linux/amd64, and an arm64 host runs it under emulation. The base is the Temurin 21 image that
# the user approved, pinned by the digest of its index. Infer's Java capture runs the javac of this JDK.
#
# The release archive comes from Infer's GitHub release. The build checks its SHA-256 against the digest that
# GitHub's release API lists for the asset. The archive is xz-compressed. A builder stage installs xz-utils at a
# pinned version from Ubuntu's signed archive, and the final image copies only Infer's folder.
#
# The entrypoint is ForePass's driver, forepass-infer, beside this file. It captures each javac job of the Java
# build into one results folder, then analyzes them once.

ARG BASE_IMAGE=eclipse-temurin:21-jdk-noble@sha256:94b1944cddd1829ecf6adec6f7b0dd9eb8727320d91309cf053ee9429baf5630

FROM ${BASE_IMAGE} AS unpack

ARG INFER_VERSION=1.3.0
ARG INFER_SHA256=02be62ba931cb43e2d42bbf7abf4bd9a410cf8464cce5453934e25c90a825850
ARG XZ_VERSION=5.6.1+really5.4.5-1ubuntu0.4

# apt.txt pins xz-utils and each package that it adds or changes, and the build fails when apt changes any other
# package (#519).
COPY apt.txt /tmp/forepass-apt.txt
RUN set -eu; \
    grep -qx "xz-utils=${XZ_VERSION}" /tmp/forepass-apt.txt; \
    sed -e '/^#/d' -e '/^$/d' /tmp/forepass-apt.txt > /tmp/forepass-pins; \
    sort -o /tmp/forepass-pins /tmp/forepass-pins; \
    dpkg-query -W -f '${Package}=${Version}\n' > /tmp/forepass-before; \
    sort -o /tmp/forepass-before /tmp/forepass-before; \
    apt-get update; \
    xargs apt-get install --yes --no-install-recommends < /tmp/forepass-pins; \
    dpkg-query -W -f '${Package}=${Version}\n' > /tmp/forepass-after; \
    sort -o /tmp/forepass-after /tmp/forepass-after; \
    comm -13 /tmp/forepass-before /tmp/forepass-after > /tmp/forepass-changed; \
    if ! cmp -s /tmp/forepass-pins /tmp/forepass-changed; then \
        echo 'apt changed other packages than apt.txt names:' >&2; \
        diff /tmp/forepass-pins /tmp/forepass-changed >&2 || true; \
        exit 1; \
    fi; \
    rm -rf /var/lib/apt/lists/* /tmp/forepass-*; \
    archive="infer-linux-x86_64-v${INFER_VERSION}.tar.xz"; \
    curl -fsSL --proto '=https' -o "/tmp/${archive}" \
        "https://github.com/facebook/infer/releases/download/v${INFER_VERSION}/${archive}"; \
    echo "${INFER_SHA256}  /tmp/${archive}" | sha256sum -c -; \
    mkdir -p /opt/infer; \
    tar -xJf "/tmp/${archive}" -C /opt/infer --strip-components=1 --no-same-owner; \
    chmod -R a+rX /opt/infer

FROM ${BASE_IMAGE}

COPY --from=unpack /opt/infer /opt/infer

# Temurin 25 beside the base's Temurin 21 (#476), copied from the official Temurin 25 image that the user approved on
# 24 December 2026, pinned by the digest of its index. ForePass points JAVA_HOME at /opt/java/jdk25 for a module that
# compiles for Java 22 to 25. Every other module runs on JDK 21.
COPY --from=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 \
    /opt/java/openjdk /opt/java/jdk25
COPY --chmod=755 forepass-infer /usr/local/bin/forepass-infer

USER 1000:1000
ENV PATH="/opt/infer/bin:${PATH}"
ENTRYPOINT ["forepass-infer"]
