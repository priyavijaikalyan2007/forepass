# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 20979247-295a-4c99-85eb-6bdab47e732b
# Created: 2026

# A self-built image for osv-scanner 2.7.1, Google's scanner for dependencies with known vulnerabilities (#472).
# The user chose on 23 December 2026 a self-built image over Google's own, which runs as root on a golang base.
# The base is the Temurin 21 image that the user approved, pinned by digest.
#
# The image holds the release binary for the build's architecture, from the GitHub release v2.7.1 of
# google/osv-scanner. The build checks its SHA-256 against the value pinned here, which equals the value of the
# release's osv-scanner_SHA256SUMS. On 24 December 2026, `gh attestation verify` checked each binary against the
# release's Sigstore bundle, multiple.intoto.jsonl. The bundle says that the SLSA generator built each binary from
# google/osv-scanner at refs/tags/v2.7.1, commit 02f96a40691c2d155fdda799af436e111231e365.

FROM eclipse-temurin:21-jdk-noble@sha256:a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138

ARG OSV_SCANNER_VERSION=2.7.1
ARG TARGETARCH

RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
        amd64) arch=amd64; sha=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 ;; \
        arm64) arch=arm64; sha=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81 ;; \
        *) echo "No osv-scanner binary is pinned for this architecture." >&2; exit 1 ;; \
    esac; \
    url="https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${arch}"; \
    curl -fsSL --proto '=https' -o /tmp/osv-scanner "${url}"; \
    echo "${sha}  /tmp/osv-scanner" | sha256sum -c -; \
    install -m 0755 /tmp/osv-scanner /usr/local/bin/osv-scanner; \
    rm -f /tmp/osv-scanner

USER 1000:1000
ENTRYPOINT ["/usr/local/bin/osv-scanner"]
