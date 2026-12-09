#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 1b1a6f1d-64a0-410a-b910-ad0cd582bef8
# Created: 2026

# AGENT: Research step 4 experiment. Runs the Coyote tests in a container
# that is not root. Phase "setup" restores packages with network access.
# Phase "test" builds, rewrites, and tests with no network.
#
# Usage: run.sh setup|test <knobby-copy> <work-folder> [iterations]

set -euo pipefail

phase="$1"
knobby="$2"
work="$3"
iterations="${4:-1000}"
here="$(cd "$(dirname "$0")" && pwd)"
image="mcr.microsoft.com/dotnet/sdk@sha256:212fe4cb74627d5adf9817a4088906ae3edff1bd853bb27565d4b46731efe61e"

network="none"
if [ "$phase" = "setup" ]; then
  network="bridge"
fi

mkdir -p "$work"

docker run --rm \
  --init \
  --user 1654:1654 \
  --cap-drop=ALL \
  --security-opt no-new-privileges \
  --read-only \
  --tmpfs /tmp:exec,size=2g \
  --network "$network" \
  -v "$knobby":/knobby:ro \
  -v "$here":/src:ro \
  -v "$work":/work \
  -e HOME=/tmp/home \
  -e DOTNET_CLI_HOME=/tmp/home \
  -e NUGET_PACKAGES=/work/nuget \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  -e DOTNET_NOLOGO=1 \
  -e DOTNET_ROLL_FORWARD=Major \
  -e COYOTE_CLI_TELEMETRY_OPTOUT=1 \
  -w /work \
  "$image" \
  bash -c '
    set -euo pipefail
    mkdir -p /work/project
    cp /src/*.cs /src/*.csproj /work/project/
    if [ "$0" = "setup" ]; then
      dotnet restore /work/project
      [ -x /work/tools/coyote ] || dotnet tool install --tool-path /work/tools Microsoft.Coyote.CLI --version 1.7.11
      exit 0
    fi
    dotnet build /work/project --no-restore -c Debug -o /work/bin
    /work/tools/coyote rewrite /work/bin/SessionRefreshLockCoyote.dll
    for test in MutualExclusionAndCleanup CancelledWaiterLeavesNoEntry ArrivalDuringReleaseUsesLiveEntry; do
      echo "== $test"
      /work/tools/coyote test /work/bin/SessionRefreshLockCoyote.dll \
        -m "ForePass.Research.Coyote.SessionRefreshLockTests.$test" \
        -i "$1" --outdir /work/out/$test || true
    done
  ' "$phase" "$iterations"
