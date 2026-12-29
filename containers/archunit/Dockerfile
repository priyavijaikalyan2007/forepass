# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f21c621c-2106-4f3c-824e-ff4a034c02c2
# Created: 2026

# A self-built image for ForePass's ArchUnit reader (#474). ArchUnit has no image.
# The base is the Temurin 21 image that the user approved, pinned by digest.
# ArchUnit 1.5.1 and its one runtime dependency, slf4j-api 2.0.20, come from
# Maven Central. The build checks the SHA-256 of each jar, and its PGP
# signature against a pinned key:
#   - ArchUnit: TNG Technology Consulting, key DB467D22A2666D061FDD120DB5BD4591883D638C.
#     Gradle's own gradle/verification-metadata.xml trusts this fingerprint for
#     the group com.tngtech.archunit, and the same key signed ArchUnit 1.4.2,
#     1.5.0, and 1.5.1. The copy here comes from keyserver.ubuntu.com, because
#     the copy on keys.openpgp.org holds no user ID, and gpg skips such a key.
#     The key expires on 11 February 2027. gpg still reports VALIDSIG for a
#     signature made before that date, so this build keeps working after it.
#   - slf4j-api: Ceki Gulcu, the same key that the Velocity image pins.
# The reader reads class files and runs no code of the target.

FROM eclipse-temurin:21-jdk-noble@sha256:94b1944cddd1829ecf6adec6f7b0dd9eb8727320d91309cf053ee9429baf5630

COPY release-keys.asc /tmp/release-keys.asc
COPY ForePassArchUnit.java /opt/forepass/ForePassArchUnit.java

RUN set -eu; \
    central="https://repo1.maven.org/maven2"; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /tmp/release-keys.asc; \
    mkdir -p /opt/forepass/lib; \
    cd /tmp; \
    while read -r path sha256 signer; do \
        file="$(basename "${path}").jar"; \
        curl -fsSL --proto '=https' -o "${file}" "${central}/${path}.jar"; \
        curl -fsSL --proto '=https' -o "${file}.asc" "${central}/${path}.jar.asc"; \
        echo "${sha256}  ${file}" | sha256sum -c -; \
        gpg --batch --status-fd 1 --verify "${file}.asc" "${file}" > verify.status; \
        grep -q "^\[GNUPG:\] VALIDSIG ${signer} " verify.status; \
        mv "${file}" /opt/forepass/lib/; \
    done <<'JARS'
com/tngtech/archunit/archunit/1.5.1/archunit-1.5.1 a4dbfc51c90005ad6ac9967672a7efb43aa6928287a57238b28e60e0a75c5c6f DB467D22A2666D061FDD120DB5BD4591883D638C
org/slf4j/slf4j-api/2.0.20/slf4j-api-2.0.20 7e1446499b359675d8aabe6af2de86b85e72ae8a2a932c0b40d0e5ba57097439 60200AC4AE761F1614D6C46766D68DAA073BE985
JARS
RUN javac --release 21 -cp '/opt/forepass/lib/*' -d /opt/forepass/classes /opt/forepass/ForePassArchUnit.java \
    && rm -rf /tmp/* \
    && chmod -R a+rX /opt/forepass

USER 1000:1000
ENTRYPOINT ["java", "-Dslf4j.internal.verbosity=ERROR", "-cp", "/opt/forepass/lib/*:/opt/forepass/classes", "ForePassArchUnit"]
