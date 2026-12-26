# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 48c36a42-11c1-403a-8722-c68e62d3f6be
# Created: 2026

# A self-built image for PMD. PMD has no official image.
# The base is the Temurin 21 image that the user approved, pinned by digest.
# PMD 7.30.0 comes from its GitHub release. The build checks its SHA-256, which
# matches the digest that GitHub lists for the asset, and its PGP signature. The
# signature must come from the signing subkey of the PMD Release Signing Key,
# whose fingerprints PMD's page "Signed releases" lists:
#   primary key  2EFA55D0785C31F956F2F87EA0B5CA1A4E086838
#   signing key  1E046C19ED2873D8C08AF7B8A0632691B78E3422
# The image keeps the whole distribution, so the copy and paste detector of
# PMD, CPD, can use it for each of its languages later.

FROM eclipse-temurin:21-jdk-noble@sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138

ARG PMD_VERSION=7.30.0
ARG PMD_SHA256=14fbf34dbcb51e895e27c33898cd6d7e9d028b1cc22ae23a5e8b100f7538446e
ARG PMD_SIGNER=1E046C19ED2873D8C08AF7B8A0632691B78E3422
ARG PMD_PRIMARY=2EFA55D0785C31F956F2F87EA0B5CA1A4E086838

COPY pmd-release-key.asc /tmp/pmd-release-key.asc

RUN set -eu; \
    base="https://github.com/pmd/pmd/releases/download/pmd_releases/${PMD_VERSION}"; \
    file="pmd-dist-${PMD_VERSION}-bin.zip"; \
    cd /tmp; \
    curl -fsSL --proto '=https' -o "${file}" "${base}/${file}"; \
    curl -fsSL --proto '=https' -o "${file}.asc" "${base}/${file}.asc"; \
    echo "${PMD_SHA256}  ${file}" | sha256sum -c -; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /tmp/pmd-release-key.asc; \
    gpg --batch --status-fd 1 --verify "${file}.asc" "${file}" > /tmp/verify.status; \
    grep -q "^\[GNUPG:\] VALIDSIG ${PMD_SIGNER} .* ${PMD_PRIMARY}$" /tmp/verify.status; \
    mkdir -p /opt/pmd-extract; \
    cd /opt/pmd-extract; \
    jar xf "/tmp/${file}"; \
    mv "/opt/pmd-extract/pmd-bin-${PMD_VERSION}" /opt/pmd; \
    rm -rf /opt/pmd-extract /tmp/* "${GNUPGHOME}"; \
    chmod -R a+rX /opt/pmd

# Temurin 25 beside the base's Temurin 21 (#476), copied from the official Temurin 25 image that the user approved on
# 24 December 2026, pinned by the digest of its index. ForePass points JAVA_HOME at /opt/java/jdk25 for a module that
# compiles for Java 22 to 25. Every other module runs on JDK 21.
COPY --from=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 \
    /opt/java/openjdk /opt/java/jdk25

USER 1000:1000
# The launcher script only builds this command line, so the image runs Java directly. The configuration folder
# holds PMD's logging settings, which send the log to standard error. The JVM is the one of JAVA_HOME.
ENTRYPOINT ["/bin/sh", "-c", "exec \"${JAVA_HOME}/bin/java\" \"$@\"", "java", \
            "-Xss8m", "-cp", "/opt/pmd/conf:/opt/pmd/lib/*", "net.sourceforge.pmd.cli.PmdCli"]
