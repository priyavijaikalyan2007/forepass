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

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN pip install --no-cache-dir --no-deps --only-binary=:all: jinja2==3.1.6 markupsafe==3.0.4
COPY forepass_jinja.py /forepass/forepass_jinja.py
RUN useradd --create-home --uid 1000 forepass
USER forepass
ENTRYPOINT ["python", "-I", "/forepass/forepass_jinja.py"]
