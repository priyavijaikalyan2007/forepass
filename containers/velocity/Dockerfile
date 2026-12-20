# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6badd6ae-d8d0-4b9b-9a63-520e1c499a98
# Created: 2026

# A self-built image for the ForePass Velocity parse. Velocity has no image.
# The base is the Temurin 21 image that the user approved, pinned by digest.
# Velocity 2.5 and its two runtime dependencies, commons-lang3 3.20.0 and
# slf4j-api 2.0.20, come from Maven Central. The build checks the SHA-256 of
# each jar, and its PGP signature against a pinned key:
#   - Velocity: Claude Brisson, from Apache's Velocity KEYS file
#   - commons-lang3: Gary Gregory, from Apache's Commons KEYS file
#   - slf4j-api: Ceki Gulcu, the author of slf4j, from keys.openpgp.org, which
#     publishes only an address that its owner confirmed. The same key signed
#     slf4j-api 2.0.17.
# The parser parses templates and never renders them.

FROM eclipse-temurin:21-jdk-noble@sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138

COPY release-keys.asc /tmp/release-keys.asc
COPY ForePassVelocity.java /opt/forepass/ForePassVelocity.java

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
org/apache/velocity/velocity-engine-core/2.5/velocity-engine-core-2.5 9d6ae5582b6ac80e93fdc2e540bab7fb237bc6ffb72a66d2abe9e9708c91c700 CE4439C1BEF3DA83B1832F9DBEFEEF227A98B809
org/apache/commons/commons-lang3/3.20.0/commons-lang3-3.20.0 69e5c9fa35da7a51a5fd2099dfe56a2d8d32cf233e2f6d770e796146440263f4 2DB4F1EF0FA761ECC4EA935C86FDC7E2A11262CB
org/slf4j/slf4j-api/2.0.20/slf4j-api-2.0.20 7e1446499b359675d8aabe6af2de86b85e72ae8a2a932c0b40d0e5ba57097439 60200AC4AE761F1614D6C46766D68DAA073BE985
JARS
RUN javac --release 21 -cp '/opt/forepass/lib/*' -d /opt/forepass/classes /opt/forepass/ForePassVelocity.java \
    && rm -rf /tmp/* \
    && chmod -R a+rX /opt/forepass

USER 1000:1000
ENTRYPOINT ["java", "-Xss8m", "-Dslf4j.internal.verbosity=ERROR", "-cp", "/opt/forepass/lib/*:/opt/forepass/classes", "ForePassVelocity"]
