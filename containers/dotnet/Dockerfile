# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2f0cae5d-40cf-463b-810a-ff4a2c3d4e27
# Created: 2026

# A self-built image for the .NET code-security runner. There is no official
# ForePass image, so a user builds this one. The base image is pinned by digest,
# and the two analyzer packages are pinned by exact version in analyzers.props.
# The base digest is a .NET 10 SDK build older than the seven-day age window, to
# match ForePass's own supply-chain caution.

FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:212fe4cb74627d5adf9817a4088906ae3edff1bd853bb27565d4b46731efe61e

ENV DOTNET_NOLOGO=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1

# The ForePass analyzer injection. ForePass imports this into every project in
# the target at scan time, so a project cannot override the settings.
COPY analyzers.props /forepass/analyzers.props

# Build a stub project through the exact injection path ForePass uses at scan
# time. This does three things. It pins and caches the analyzer packages into a
# read-only fallback folder, so the analyzer assets are available offline during
# a scan. It proves the packages restore on this SDK. And it fails the image
# build if any analyzer, such as the 2022-era Security Code Scan, cannot load on
# this SDK's Roslyn, which the compiler reports as a CS803x warning. A silent
# load failure would hide the gap until a real scan, so the build rejects it.
RUN set -eux; \
    mkdir -p /work/out /forepass/fallback /tmp/stub; \
    cd /tmp/stub; \
    dotnet new classlib -o . -n ForePassStub; \
    if ! HOME=/tmp NUGET_PACKAGES=/forepass/fallback \
        dotnet build ForePassStub.csproj -c Release \
        -p:CustomAfterMicrosoftCommonProps=/forepass/analyzers.props \
        > /tmp/stub-build.log 2>&1; then \
        cat /tmp/stub-build.log; echo 'The analyzer stub build failed.' >&2; exit 1; \
    fi; \
    cat /tmp/stub-build.log; \
    if grep -Eq 'warning CS803[0-9]' /tmp/stub-build.log; then \
        echo 'An analyzer could not load on this SDK (CS803x). The pin needs review.' >&2; \
        exit 1; \
    fi; \
    rm -rf /tmp/stub /tmp/stub-build.log /work; \
    chmod -R a+rX /forepass

# Run as a non-root user. ForePass also sets the user at run time, which
# overrides this, but a fixed non-root user is the safe default.
USER 1000:1000

ENTRYPOINT ["dotnet"]
