# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d86e63ae-a520-44cd-a0d5-d4d2343ce40d
# Created: 2026

# A self-built image for Ruff, which ForePass runs for the Python logic rules.
# ForePass checks this Dockerfile in so a user can build the image. The base
# image is the one the Bandit image pins, and the tool version is pinned. Only
# binary wheels install, so no build script runs, per the supply-chain rules.

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# Install Ruff as a pinned binary wheel only. MIT, class A. Version 0.17.6 was
# released on 19 November 2026, so it meets the seven-day rule.
RUN pip install --no-cache-dir --only-binary=:all: ruff==0.17.6

# Run as a non-root user. ForePass also sets the user at run time.
RUN useradd --create-home --uid 1000 forepass
USER forepass

ENTRYPOINT ["ruff"]
