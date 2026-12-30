# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 66b54f39-b3e4-480f-9966-c303d603da6d
# Created: 2026

# A self-built image that adds plpgsql_check to a PostgreSQL image that the
# user chooses, so the check runs on the PostgreSQL version and extensions
# that the user's database has. build.sh passes the base image by digest, so
# the build never takes a newer image than the one on this machine.
#
# The base must come from the official postgres image, such as postgres:17 or
# pgvector/pgvector:pg17. Such an image sets PG_MAJOR and holds the PGDG apt
# source with its signing key, so apt checks the package signature.
#
# plpgsql_check is under the MIT license, class A. Version 2.12.1
# was released on 8 December 2026, so it meets the seven-day rule. The PGDG
# package version is "2.12.1-1.pgdg<Debian version>+<build>". The build takes
# the newest PGDG build of upstream version 2.12.1, and fails when there is none.
#
# The build adds only that package. A PGDG build can need a newer PostgreSQL
# server than the base holds, and apt would then upgrade the server, so the
# check would no longer run the user's version. The user chose on 30 December
# 2026 that the build fails then, and names the server version that the
# package needs (#521).

ARG BASE_IMAGE=postgres:17@sha256:e42539a54ee3e82e21f19d7eded61b579869585f86b90b5e851ff0d3dd8b4001
FROM ${BASE_IMAGE}

ARG PLPGSQL_CHECK_VERSION=2.12.1

LABEL org.forepass.tool="plpgsql_check" \
      org.forepass.tool-version="${PLPGSQL_CHECK_VERSION}"

SHELL ["/bin/bash", "-eu", "-o", "pipefail", "-c"]
RUN package="postgresql-${PG_MAJOR}-plpgsql-check"; \
    apt-get update; \
    version="$(apt-cache madison "${package}" | awk -v want="${PLPGSQL_CHECK_VERSION}-" 'index($3, want) == 1 { print $3; exit }')"; \
    if [ -z "${version}" ]; then echo "PGDG has no ${package} ${PLPGSQL_CHECK_VERSION} for this base image." >&2; exit 1; fi; \
    plan="$(apt-get install --yes --simulate --no-install-recommends "${package}=${version}" \
        | awk '/^Inst / { print $2 }')"; \
    if [ "${plan}" != "${package}" ]; then \
        needs="$(apt-cache show "${package}=${version}" | awk -F': ' '/^Depends:/ { print $2; exit }')"; \
        server="$(dpkg-query -W -f '${Version}' "postgresql-${PG_MAJOR}")"; \
        echo "${package} ${version} depends on: ${needs}. The base image has postgresql-${PG_MAJOR} ${server}," \
            "so apt would also install or upgrade: $(echo "${plan}" | grep -vx "${package}" | tr '\n' ' ')." \
            "Use a base image whose server meets that need, or an older plpgsql_check." >&2; \
        exit 1; \
    fi; \
    apt-get install --yes --no-install-recommends "${package}=${version}"; \
    rm -rf /var/lib/apt/lists/*

USER postgres
