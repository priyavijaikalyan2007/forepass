# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 1dba345c-d304-4250-a349-0be37f45d089
# Created: 2026

# A self-built image for Jazzer 0.30.0, the coverage-guided fuzzer for Java (#461). Jazzer has no official image.
# The base is the Temurin 21 image that the user approved, pinned by digest.
#
# The image holds three jars from Maven Central: jazzer, the fuzzer with its native driver for Linux on x86-64 and
# arm64, jazzer-api, and jazzer-junit, which runs a JUnit @FuzzTest. The build checks each jar's SHA-256, and its PGP
# signature against the key checked in beside this file. Jazzer's README, at tag v0.30.0, says that its Maven Central
# packages are signed with the key in deploy/maven.pub. The checked-in key is that file, of fingerprint
# D233B6C6E7EDC0866D486C166054D87C226DFDC2, "Code Intelligence GmbH - Signing".
#
# Jazzer unpacks its native driver into the JVM's temporary folder and loads it, so the container needs a /tmp that
# allows programs to run. The runner asks for one for this container only.

FROM eclipse-temurin:21-jdk-noble@sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138

ARG JAZZER_VERSION=0.30.0
ARG JAZZER_SIGNER=D233B6C6E7EDC0866D486C166054D87C226DFDC2

COPY jazzer-release-key.asc /tmp/keys/

RUN set -eu; \
    central="https://repo1.maven.org/maven2"; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /tmp/keys/*.asc; \
    mkdir -p /opt/jazzer; \
    fetch() { \
        path="$1"; sha="$2"; file="$(basename "${path}")"; \
        curl -fsSL --proto '=https' -o "/tmp/${file}" "${central}/${path}"; \
        curl -fsSL --proto '=https' -o "/tmp/${file}.asc" "${central}/${path}.asc"; \
        echo "${sha}  /tmp/${file}" | sha256sum -c -; \
        gpg --batch --status-fd 1 --verify "/tmp/${file}.asc" "/tmp/${file}" > "/tmp/${file}.status"; \
        grep -q "^\[GNUPG:\] VALIDSIG ${JAZZER_SIGNER} .* ${JAZZER_SIGNER}$" "/tmp/${file}.status"; \
        mv "/tmp/${file}" /opt/jazzer/; \
    }; \
    p="com/code-intelligence"; v="${JAZZER_VERSION}"; \
    fetch "${p}/jazzer/${v}/jazzer-${v}.jar" \
        8bdeac017bcd3d9473c9772fac62111c4df830188571def1d001a1b743a62b2f; \
    fetch "${p}/jazzer-api/${v}/jazzer-api-${v}.jar" \
        d36a725cfedcb7f3590206866cc2836f84d12afccf7c98912f5c720e4d2208d7; \
    fetch "${p}/jazzer-junit/${v}/jazzer-junit-${v}.jar" \
        1b1ae8658216031c50e989e6008193c04c2ad63c4c9b9876d4c66e23ecb75312; \
    rm -rf /tmp/* "${GNUPGHOME}"; \
    chmod -R a+rX /opt/jazzer

# Temurin 25 beside the base's Temurin 21 (#476), copied from the official Temurin 25 image that the user approved on
# 24 December 2026, pinned by the digest of its index. ForePass points JAVA_HOME at /opt/java/jdk25 for a module that
# compiles for Java 22 to 25. Every other module runs on JDK 21.
COPY --from=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 \
    /opt/java/openjdk /opt/java/jdk25

USER 1000:1000
ENTRYPOINT ["/bin/sh", "-c", "exec \"${JAVA_HOME}/bin/java\" \"$@\"", "java", \
            "-cp", "/opt/jazzer/*", "com.code_intelligence.jazzer.Jazzer"]
