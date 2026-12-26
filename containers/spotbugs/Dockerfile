# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 86b43887-e87b-4048-b676-17c819fa3bf1
# Created: 2026

# A self-built image for SpotBugs with the Find Security Bugs plugin. Neither tool has an official image.
# The base is the Temurin 21 image that the user approved, pinned by digest.
#
# SpotBugs 4.10.5 comes from its GitHub release, as the archive that holds SpotBugs and the libraries it needs. The
# archive has no signature. The build checks its SHA-256, which matches the digest that GitHub lists for the asset.
# It then checks that the archive's spotbugs.jar is the jar on Maven Central, whose PGP signature must come from
# the key of the SpotBugs maintainer Kengo Toda:
#   D878D4A823EAE731B729D1A8D2151178A123C97F
# Kengo Toda's own page signs his security.txt with this key, and Apache Groovy's Gradle settings trust it for the
# group com.github.spotbugs.
#
# Find Security Bugs 1.14.0 comes from Maven Central. The build checks its SHA-256 and its PGP signature, which must
# come from the key of its author, Philippe Arteau:
#   CFC10B69382CBCF5387E51484ECE492B63E38ACF
# That key expired in 2018, yet the signature of April 2025 is still valid in form, and gpg reports it as made by an
# expired key. Apache Groovy's Gradle settings trust this key for the group com.h3xstream.findsecbugs.

FROM eclipse-temurin:21-jdk-noble@sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138

ARG SPOTBUGS_VERSION=4.10.5
ARG SPOTBUGS_SHA256=cce3244900cc215ccd9f5a8db29ed9468fc47824faf662f4fad005343d96007e
ARG SPOTBUGS_JAR_SHA256=8d0af71a88a5324fbe10909cc2ac4145a358c9af52fd6f796bdc0b0e42c7665f
ARG SPOTBUGS_SIGNER=D878D4A823EAE731B729D1A8D2151178A123C97F
ARG FINDSECBUGS_VERSION=1.14.0
ARG FINDSECBUGS_SHA256=6fa340344fa433ff46c2985dab1010e8bc739f9395c983594a5240095e92abc8
ARG FINDSECBUGS_SIGNER=CFC10B69382CBCF5387E51484ECE492B63E38ACF

COPY spotbugs-release-key.asc findsecbugs-release-key.asc /tmp/keys/

RUN set -eu; \
    central="https://repo1.maven.org/maven2"; \
    archive="spotbugs-${SPOTBUGS_VERSION}.tgz"; \
    jar="spotbugs-${SPOTBUGS_VERSION}.jar"; \
    plugin="findsecbugs-plugin-${FINDSECBUGS_VERSION}.jar"; \
    cd /tmp; \
    curl -fsSL --proto '=https' -o "${archive}" \
        "https://github.com/spotbugs/spotbugs/releases/download/${SPOTBUGS_VERSION}/${archive}"; \
    echo "${SPOTBUGS_SHA256}  ${archive}" | sha256sum -c -; \
    curl -fsSL --proto '=https' -o "${jar}" "${central}/com/github/spotbugs/spotbugs/${SPOTBUGS_VERSION}/${jar}"; \
    curl -fsSL --proto '=https' -o "${jar}.asc" "${central}/com/github/spotbugs/spotbugs/${SPOTBUGS_VERSION}/${jar}.asc"; \
    echo "${SPOTBUGS_JAR_SHA256}  ${jar}" | sha256sum -c -; \
    path="com/h3xstream/findsecbugs/findsecbugs-plugin/${FINDSECBUGS_VERSION}"; \
    curl -fsSL --proto '=https' -o "${plugin}" "${central}/${path}/${plugin}"; \
    curl -fsSL --proto '=https' -o "${plugin}.asc" "${central}/${path}/${plugin}.asc"; \
    echo "${FINDSECBUGS_SHA256}  ${plugin}" | sha256sum -c -; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /tmp/keys/spotbugs-release-key.asc /tmp/keys/findsecbugs-release-key.asc; \
    gpg --batch --status-fd 1 --verify "${jar}.asc" "${jar}" > /tmp/spotbugs.status; \
    grep -q "^\[GNUPG:\] VALIDSIG ${SPOTBUGS_SIGNER} .* ${SPOTBUGS_SIGNER}$" /tmp/spotbugs.status; \
    gpg --batch --status-fd 1 --verify "${plugin}.asc" "${plugin}" > /tmp/plugin.status; \
    grep -q "^\[GNUPG:\] VALIDSIG ${FINDSECBUGS_SIGNER} .* ${FINDSECBUGS_SIGNER}$" /tmp/plugin.status; \
    mkdir -p /opt/spotbugs-extract; \
    tar -xzf "${archive}" -C /opt/spotbugs-extract; \
    mv "/opt/spotbugs-extract/spotbugs-${SPOTBUGS_VERSION}" /opt/spotbugs; \
    echo "${SPOTBUGS_JAR_SHA256}  /opt/spotbugs/lib/spotbugs.jar" | sha256sum -c -; \
    mkdir -p /opt/findsecbugs; \
    mv "${plugin}" /opt/findsecbugs/findsecbugs-plugin.jar; \
    rm -rf /opt/spotbugs-extract /tmp/* "${GNUPGHOME}"; \
    chmod -R a+rX /opt/spotbugs /opt/findsecbugs

# Temurin 25 beside the base's Temurin 21 (#476), copied from the official Temurin 25 image that the user approved on
# 24 December 2026, pinned by the digest of its index. ForePass points JAVA_HOME at /opt/java/jdk25 for a module that
# compiles for Java 22 to 25. Every other module runs on JDK 21.
COPY --from=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 \
    /opt/java/openjdk /opt/java/jdk25

USER 1000:1000
# The text interface of SpotBugs is the class FindBugs2. The image always loads Find Security Bugs. The JVM is the one
# of JAVA_HOME.
ENTRYPOINT ["/bin/sh", "-c", "exec \"${JAVA_HOME}/bin/java\" \"$@\"", "java", \
            "-cp", "/opt/spotbugs/lib/*", "edu.umd.cs.findbugs.FindBugs2", \
            "-pluginList", "/opt/findsecbugs/findsecbugs-plugin.jar"]
