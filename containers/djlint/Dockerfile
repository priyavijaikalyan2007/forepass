# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a53b9095-9b06-4bac-be25-dee8b0c30494
# Created: 2026

# A self-built image for djLint, which has no official image. The base image is
# pinned by digest, and requirements.txt pins every package by exact version.
# The ForePass wrapper runs only djLint's template defect rules, and it never
# loads a target's Python rule module.

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

COPY requirements.txt /forepass/requirements.txt
RUN pip install --no-cache-dir --no-deps --only-binary=:all: -r /forepass/requirements.txt
COPY forepass_djlint.py /forepass/forepass_djlint.py
RUN useradd --create-home --uid 1000 forepass
USER forepass
ENTRYPOINT ["python", "-I", "/forepass/forepass_djlint.py"]
