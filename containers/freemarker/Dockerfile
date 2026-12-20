# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e272666e-4b77-42c5-90a6-8ccffeaa789c
# Created: 2026

# A self-built image for the ForePass FreeMarker parse. FreeMarker has no image.
# The base is the Temurin 21 image that the user approved, pinned by digest.
# FreeMarker 2.3.35 comes from Maven Central. The build checks its SHA-256, and
# its PGP signature against Daniel Dekany's key from Apache's FreeMarker KEYS
# file. The parser parses templates and never renders them.

FROM eclipse-temurin:21-jdk-noble@sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138

ARG FREEMARKER_VERSION=2.3.35
ARG FREEMARKER_SHA256=0fac87dddd78f1223139e8ef88e819c7f483c0a3835cdf5982ad5e4576d1d896
ARG FREEMARKER_SIGNER=13AC2213964ABE1D1C147C0E1939A2520BAB1D90

COPY freemarker-release-key.asc /tmp/freemarker-release-key.asc
COPY ForePassFreeMarker.java /opt/forepass/ForePassFreeMarker.java

RUN set -eu; \
    base="https://repo1.maven.org/maven2/org/freemarker/freemarker/${FREEMARKER_VERSION}"; \
    file="freemarker-${FREEMARKER_VERSION}.jar"; \
    cd /tmp; \
    curl -fsSL --proto '=https' -o "${file}" "${base}/${file}"; \
    curl -fsSL --proto '=https' -o "${file}.asc" "${base}/${file}.asc"; \
    echo "${FREEMARKER_SHA256}  ${file}" | sha256sum -c -; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /tmp/freemarker-release-key.asc; \
    gpg --batch --status-fd 1 --verify "${file}.asc" "${file}" > /tmp/verify.status; \
    grep -q "^\[GNUPG:\] VALIDSIG ${FREEMARKER_SIGNER} " /tmp/verify.status; \
    mv "${file}" /opt/forepass/freemarker.jar; \
    javac --release 21 -cp /opt/forepass/freemarker.jar -d /opt/forepass/classes /opt/forepass/ForePassFreeMarker.java; \
    rm -rf /tmp/* "${GNUPGHOME}"; \
    chmod -R a+rX /opt/forepass

USER 1000:1000
ENTRYPOINT ["java", "-Xss8m", "-Dorg.freemarker.loggerLibrary=none", "-cp", "/opt/forepass/freemarker.jar:/opt/forepass/classes", "ForePassFreeMarker"]
