# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5c7e2a19-d3f8-4b60-8e1a-9f4d6b2c7e85
# Created: 2026

# A self-built image for Error Prone 2.54.0 with NullAway 0.14.4 (#449). Neither tool has an official image. The
# base is the Temurin 21 image that the user approved, pinned by digest. Error Prone must run on JDK 21 or newer.
#
# Each jar comes from Maven Central. The build checks its SHA-256, and its PGP signature against the key checked in
# beside this file. Each key's tie to its project:
#
# - Error Prone, error_prone_core-2.54.0-with-dependencies.jar, by Liam Miller-Cushon's "Error Prone releases" key,
#   EE0CA873074092F806F59B65D364ABAA39A47320. The KEYS.txt file of google/turbine lists it.
# - EISOP's dataflow-errorprone-3.41.0-eisop1.jar, which Error Prone's install page names, by Werner M. Dietl's
#   key, 7186BBF993566D8C2F4F7ED7D945E643368FEF62. The key expired in 2021, and the signature of December 2023 is
#   still valid in form. Gradle's own verification metadata trusts this key for this jar.
# - NullAway, nullaway-0.14.4.jar, by the key of the Uber Open Source Program,
#   0C435808EE750CC72A8BA847136EA64D9C8C7A0F. NullAway signs in the release workflow that its maintainer added on
#   25 September 2026, with a key that the repository keeps secret. Releases since 0.14.3 carry this key, and
#   releases up to 0.14.0 another one. Gradle's own verification metadata trusts it for com.uber.nullaway.
# - The Checker Framework's dataflow-nullaway-4.3.1.jar and checker-qual-4.3.1.jar, which NullAway needs, by the
#   key "Checker Framework (Official Release)", 19BEAB2D799C020F17C69126B16698A4ADF4D638. Gradle's own
#   verification metadata trusts it for org.checkerframework.
# - JSpecify, jspecify-1.0.1.jar, by Chris Povirk's key, 41CD49B4EF5876F9E9F691DABAC30622339994C4. His GitHub
#   account lists the key.
#
# The image also compiles ForePass's javac driver and its check list from the sources beside this file.

FROM eclipse-temurin:21-jdk-noble@sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138

ARG ERRORPRONE_VERSION=2.54.0
ARG ERRORPRONE_SHA256=e0d348616bc1634db1e885406c749462e5dbae3dd88cb9020dad1cb89d0af35d
ARG ERRORPRONE_SIGNER=EE0CA873074092F806F59B65D364ABAA39A47320
ARG DATAFLOW_VERSION=3.41.0-eisop1
ARG DATAFLOW_SHA256=10434fba4e53f55fa9c76904cde414b918932548c9dfc4e2d634ac05ff7a7d10
ARG DATAFLOW_SIGNER=7186BBF993566D8C2F4F7ED7D945E643368FEF62
ARG NULLAWAY_VERSION=0.14.4
ARG NULLAWAY_SHA256=98c2efffc689fe6061b62da5390f6bbd53ddd88445b22d46e8946665669044ed
ARG NULLAWAY_SIGNER=0C435808EE750CC72A8BA847136EA64D9C8C7A0F
ARG CHECKER_VERSION=4.3.1
ARG CHECKER_DATAFLOW_SHA256=dc7b9ceddc9a68a1ffa9d66b5d62967ca3843712a671127c5a6c184f23a4f940
ARG CHECKER_QUAL_SHA256=66c061a19e20fb005c173169534aba7bf78e904a8a6da6fe8c6e97d277f6d347
ARG CHECKER_SIGNER=19BEAB2D799C020F17C69126B16698A4ADF4D638
ARG JSPECIFY_VERSION=1.0.1
ARG JSPECIFY_SHA256=070d75f261fe4c5b8202508366715f7f2d4660f88c8ef7e6d3575e48c9683b66
ARG JSPECIFY_SIGNER=41CD49B4EF5876F9E9F691DABAC30622339994C4

COPY errorprone-release-key.asc eisop-release-key.asc nullaway-release-key.asc checkerframework-release-key.asc \
     jspecify-release-key.asc /tmp/keys/
COPY ForePassJavac.java ForePassChecks.java /tmp/src/

RUN set -eu; \
    central="https://repo1.maven.org/maven2"; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /tmp/keys/*.asc; \
    mkdir -p /opt/errorprone/lib; \
    fetch() { \
        path="$1"; sha="$2"; signer="$3"; file="$(basename "${path}")"; \
        curl -fsSL --proto '=https' -o "/tmp/${file}" "${central}/${path}"; \
        curl -fsSL --proto '=https' -o "/tmp/${file}.asc" "${central}/${path}.asc"; \
        echo "${sha}  /tmp/${file}" | sha256sum -c -; \
        gpg --batch --status-fd 1 --verify "/tmp/${file}.asc" "/tmp/${file}" > "/tmp/${file}.status"; \
        grep -q "^\[GNUPG:\] VALIDSIG ${signer} .* ${signer}$" "/tmp/${file}.status"; \
        mv "/tmp/${file}" /opt/errorprone/lib/; \
    }; \
    fetch "com/google/errorprone/error_prone_core/${ERRORPRONE_VERSION}/error_prone_core-${ERRORPRONE_VERSION}-with-dependencies.jar" \
        "${ERRORPRONE_SHA256}" "${ERRORPRONE_SIGNER}"; \
    fetch "io/github/eisop/dataflow-errorprone/${DATAFLOW_VERSION}/dataflow-errorprone-${DATAFLOW_VERSION}.jar" \
        "${DATAFLOW_SHA256}" "${DATAFLOW_SIGNER}"; \
    fetch "com/uber/nullaway/nullaway/${NULLAWAY_VERSION}/nullaway-${NULLAWAY_VERSION}.jar" \
        "${NULLAWAY_SHA256}" "${NULLAWAY_SIGNER}"; \
    fetch "org/checkerframework/dataflow-nullaway/${CHECKER_VERSION}/dataflow-nullaway-${CHECKER_VERSION}.jar" \
        "${CHECKER_DATAFLOW_SHA256}" "${CHECKER_SIGNER}"; \
    fetch "org/checkerframework/checker-qual/${CHECKER_VERSION}/checker-qual-${CHECKER_VERSION}.jar" \
        "${CHECKER_QUAL_SHA256}" "${CHECKER_SIGNER}"; \
    fetch "org/jspecify/jspecify/${JSPECIFY_VERSION}/jspecify-${JSPECIFY_VERSION}.jar" \
        "${JSPECIFY_SHA256}" "${JSPECIFY_SIGNER}"; \
    mkdir -p /opt/forepass/errorprone; \
    javac --release 21 -d /opt/forepass/errorprone /tmp/src/ForePassJavac.java; \
    javac --release 21 -cp "/opt/errorprone/lib/error_prone_core-${ERRORPRONE_VERSION}-with-dependencies.jar" \
        -d /opt/forepass/errorprone /tmp/src/ForePassChecks.java; \
    rm -rf /tmp/* "${GNUPGHOME}"; \
    chmod -R a+rX /opt/errorprone /opt/forepass

# Temurin 25 beside the base's Temurin 21 (#476), copied from the official Temurin 25 image that the user approved on
# 24 December 2026, pinned by the digest of its index. ForePass points JAVA_HOME at /opt/java/jdk25 for a module that
# compiles for Java 22 to 25. Every other module runs on JDK 21.
COPY --from=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 \
    /opt/java/openjdk /opt/java/jdk25

USER 1000:1000
# Error Prone reaches into javac's internals, so the JVM opens them, as Error Prone's install page lists. The
# driver runs javac in process, so these are JVM options, not javac's -J options. ForePass passes the jars of
# /opt/errorprone/lib on the processor path of each job. The JVM is the one of JAVA_HOME, whose javac compiles.
ENTRYPOINT ["/bin/sh", "-c", "exec \"${JAVA_HOME}/bin/java\" \"$@\"", "java", \
            "--add-exports=jdk.compiler/com.sun.tools.javac.api=ALL-UNNAMED", \
            "--add-exports=jdk.compiler/com.sun.tools.javac.file=ALL-UNNAMED", \
            "--add-exports=jdk.compiler/com.sun.tools.javac.main=ALL-UNNAMED", \
            "--add-exports=jdk.compiler/com.sun.tools.javac.model=ALL-UNNAMED", \
            "--add-exports=jdk.compiler/com.sun.tools.javac.parser=ALL-UNNAMED", \
            "--add-exports=jdk.compiler/com.sun.tools.javac.processing=ALL-UNNAMED", \
            "--add-exports=jdk.compiler/com.sun.tools.javac.tree=ALL-UNNAMED", \
            "--add-exports=jdk.compiler/com.sun.tools.javac.util=ALL-UNNAMED", \
            "--add-opens=jdk.compiler/com.sun.tools.javac.code=ALL-UNNAMED", \
            "--add-opens=jdk.compiler/com.sun.tools.javac.comp=ALL-UNNAMED", \
            "-cp", "/opt/forepass/errorprone", "ForePassJavac"]
