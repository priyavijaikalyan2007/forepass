# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 82fb533d-16c0-4a31-a86f-e82c661e5ef3
# Created: 2026

# A self-built image for OWASP Dependency-Check 13.1.0, a scanner for dependencies with known vulnerabilities (#458).
# The user chose on 24 December 2026 a self-built image over the project's own, an Alpine image that adds .NET, Go,
# Ruby, npm, and an unpinned pnpm. The base is the Temurin 21 image that the user approved, pinned by digest.
#
# The image holds the CLI release zip from the GitHub release v13.1.0 of dependency-check/DependencyCheck. The build
# checks its SHA-256 against the value pinned here, which equals the digest that GitHub records for the release
# asset. On 24 December 2026, gpg checked the zip against its .asc file. The signing key is
# 259A 5540 7DD6 C002 99E6 607E FFDE 55BE 73A2 D1ED, Jeremy Long's, who created the project. The same key signs
# the project's artifacts on Maven Central, such as dependency-check-core 13.1.0.

FROM eclipse-temurin:21-jdk-noble@sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138

ARG DEPENDENCY_CHECK_VERSION=13.1.0
ARG DEPENDENCY_CHECK_SHA256=978733c2db2c55f60638deb2ea35f5dd05873e8417f408493f1e54aa7b4a525d

RUN set -eu; \
    url="https://github.com/dependency-check/DependencyCheck/releases/download/v${DEPENDENCY_CHECK_VERSION}/dependency-check-${DEPENDENCY_CHECK_VERSION}-release.zip"; \
    curl -fsSL --proto '=https' -o /tmp/dependency-check.zip "${url}"; \
    echo "${DEPENDENCY_CHECK_SHA256}  /tmp/dependency-check.zip" | sha256sum -c -; \
    cd /opt; \
    jar xf /tmp/dependency-check.zip; \
    chmod 0755 /opt/dependency-check/bin/dependency-check.sh; \
    rm -f /tmp/dependency-check.zip /opt/dependency-check/bin/dependency-check.bat

COPY --chmod=0755 forepass-dependency-check.sh /usr/local/bin/forepass-dependency-check

# Dependency-Check sends a usage ping to scarf.sh at each scan unless one of these is set.
ENV DO_NOT_TRACK=true \
    SCARF_NO_ANALYTICS=true

USER 1000:1000
ENTRYPOINT ["/usr/local/bin/forepass-dependency-check"]
