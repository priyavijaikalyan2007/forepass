# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 52482ba6-e4d0-41e7-92e4-89653b4bb912
# Created: 2026

# A self-built image for the ForePass check of Nunjucks, Handlebars, and EJS
# templates. None of the three has an official image. The base image is pinned
# by digest, and package-lock.json pins every package, so npm ci installs
# exactly that tree. The check compiles templates and never renders them.

FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

WORKDIR /forepass
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund --omit=dev && npm cache clean --force
COPY forepass_templates.mjs ./
USER node
ENTRYPOINT ["node", "/forepass/forepass_templates.mjs"]
