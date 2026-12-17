# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e8ccd862-ce67-4ec5-a67c-fe534df096e2
# Created: 2026

# A self-built image for Opengrep, which ships a signed binary and no official
# container image. ForePass checks this Dockerfile in so a user can build it.
# The base image is pinned by digest and the binary by version and checksum.

# The fetch stage uses the Python base image that the Bandit image pins. Python
# downloads and checks the binary, so no package installs, and no package
# floats to whatever version the mirror holds on the day of the build.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS fetch

# TARGETARCH is set by the builder. Map it to the pinned asset and checksum.
ARG TARGETARCH
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) asset="opengrep_linux_x86"; sha="d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"; ;; \
      arm64) asset="opengrep_linux_aarch64"; sha="3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092"; ;; \
      *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1; ;; \
    esac; \
    python3 - "${asset}" "${sha}" <<'PY'
import hashlib, sys, urllib.request
asset, sha = sys.argv[1:3]
url = f"https://github.com/opengrep/opengrep/releases/download/v2.1.0/{asset}"
data = urllib.request.urlopen(url, timeout=300).read()
actual = hashlib.sha256(data).hexdigest()
if actual != sha:
    sys.exit(f"Checksum mismatch for {url}: {actual}")
with open("/opt/opengrep", "wb") as out:
    out.write(data)
PY
RUN chmod 0755 /opt/opengrep

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

COPY --from=fetch /opt/opengrep /usr/local/bin/opengrep

RUN useradd --create-home --uid 1000 forepass
USER forepass

ENTRYPOINT ["opengrep"]
