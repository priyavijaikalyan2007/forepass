# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e5d20d33-4ed7-49d8-a2dd-c0bb73cfdc5a
# Created: 2026

# A self-built image for the ForePass Jinja check. Jinja has no official image.
# The base image is pinned by digest. Jinja 3.1.6 and MarkupSafe 3.0.4, its one
# dependency, are pinned by exact version, and --no-deps keeps pip from adding
# any other package. The check compiles templates and never renders them.

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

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
COPY forepass_jinja.py /forepass/forepass_jinja.py
RUN useradd --create-home --uid 1000 forepass
USER forepass
ENTRYPOINT ["python", "-I", "/forepass/forepass_jinja.py"]
