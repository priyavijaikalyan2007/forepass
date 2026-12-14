# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ca472646-87c6-4522-aca4-b44407b12b43
# Created: 2026

# A self-built image for ESLint with the security plugins, a tool chain with no
# official ForePass image. ForePass checks this Dockerfile in so a user can build
# the image. The base image is pinned by digest, and every package is pinned by
# an exact version in package.json. The ForePass flat config lives in the image,
# so a target cannot disable a security rule through its own config.

FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

# ESLint and the plugins install into /forepass, beside the ForePass config, so
# the config resolves its plugins and ForePass never touches the target tree.
WORKDIR /forepass
COPY package.json ./
RUN npm install --no-audit --no-fund --omit=dev && npm cache clean --force
COPY eslint.config.mjs ./

# Run as the non-root user that the Node base image provides. ForePass also sets
# the user at run time.
USER node

ENTRYPOINT ["/forepass/node_modules/.bin/eslint"]
