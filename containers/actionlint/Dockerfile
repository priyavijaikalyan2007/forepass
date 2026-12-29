# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 37d47cfa-2518-4fde-bee4-761a75a8dce1
# Created: 2026

# A self-built image for actionlint, which ForePass runs for GitHub Actions
# workflows. ForePass checks this Dockerfile in so a user can build the image.
# The base image is the one the Bandit image pins. actionlint runs ShellCheck
# on each shell run: step and pyflakes on each Python run: step, so the image
# holds both. ShellCheck is the same release archive, with the same sha256, as
# the ShellCheck image, so shell scripts and run: steps get one version.

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS fetch

# TARGETARCH is set by the builder. Map it to the pinned assets and checksums.
# actionlint is MIT, class A. Version 1.7.12 was released on 30 March 2026. Its
# checksums are from the release's actionlint_1.7.12_checksums.txt. ShellCheck
# is GPL-3.0, class A, version 0.12.0, released on 3 December 2026. Python
# downloads, checks, and unpacks each archive, so no package installs.
ARG TARGETARCH
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) al_arch="amd64"; al_sha="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"; \
             sc_arch="x86_64"; sc_sha="28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754"; ;; \
      arm64) al_arch="arm64"; al_sha="325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6"; \
             sc_arch="aarch64"; sc_sha="ce1d8583a588c1065afc6808ee2d80746d463228323281e625300b3c5df35491"; ;; \
      *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1; ;; \
    esac; \
    python3 - "${al_arch}" "${al_sha}" "${sc_arch}" "${sc_sha}" <<'PY'
import hashlib, io, sys, tarfile, urllib.request
al_arch, al_sha, sc_arch, sc_sha = sys.argv[1:5]

def fetch(url, sha):
    data = urllib.request.urlopen(url, timeout=120).read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha:
        sys.exit(f"Checksum mismatch for {url}: {actual}")
    return data

def extract(data, mode, member, target):
    with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as archive:
        with open(target, "wb") as out:
            out.write(archive.extractfile(archive.getmember(member)).read())

base = "https://github.com/rhysd/actionlint/releases/download/v1.7.12"
extract(fetch(f"{base}/actionlint_1.7.12_linux_{al_arch}.tar.gz", al_sha), "r:gz", "actionlint", "/opt/actionlint")
base = "https://github.com/koalaman/shellcheck/releases/download/v0.12.0"
extract(fetch(f"{base}/shellcheck-v0.12.0.linux.{sc_arch}.tar.xz", sc_sha), "r:xz", "shellcheck-v0.12.0/shellcheck", "/opt/shellcheck")
PY
RUN chmod 0755 /opt/actionlint /opt/shellcheck && /opt/actionlint -version && /opt/shellcheck --version

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

# Install pyflakes as a binary wheel pinned by hash, so no build
# script runs, per the supply-chain rules.
# Each package is pinned by version and hash, as a binary wheel only. The base image's pip has no
# --uploaded-prior-to, so it installs only the pinned pip of pip.txt. That pip then downloads every package,
# itself too, with --uploaded-prior-to P7D, so the build fails on any file younger than seven days (#319). The
# install reads only those downloads, and the image keeps pip's report as evidence.
COPY pip.txt requirements.txt /tmp/forepass-pip/
RUN set -eu; \
    cd /tmp/forepass-pip; \
    pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --no-deps --require-hashes -r pip.txt; \
    pip download --no-cache-dir --disable-pip-version-check --only-binary=:all: --no-deps --require-hashes \
        --uploaded-prior-to P7D --dest wheels -r pip.txt -r requirements.txt; \
    pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --no-deps --require-hashes \
        --no-index --find-links wheels --report /usr/local/share/forepass-pip-report.json -r requirements.txt; \
    date -u '+%Y-%m-%dT%H:%M:%SZ --uploaded-prior-to P7D' > /usr/local/share/forepass-pip-cutoff.txt; \
    cd /; rm -rf /tmp/forepass-pip

COPY --from=fetch /opt/actionlint /usr/local/bin/actionlint
COPY --from=fetch /opt/shellcheck /usr/local/bin/shellcheck

# Run as a non-root user. ForePass also sets the user at run time.
RUN useradd --create-home --uid 1000 forepass
USER forepass

ENTRYPOINT ["actionlint"]
