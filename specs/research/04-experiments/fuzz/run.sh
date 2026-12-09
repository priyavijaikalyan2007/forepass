#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 06e424f0-f7fe-40de-b193-784ea3ddd2be
# Created: 2026

# AGENT: Research step 4 experiment. Builds the query language fuzz harness,
# instruments it with SharpFuzz, and runs AFL++. Every container runs as a
# user that is not root. Only the phase "setup" has network access.
#
# Usage: run.sh setup|build|fuzz|triage|replay <knobby-copy> <work-folder> [seconds|file]

set -euo pipefail

phase="$1"
knobby="$2"
work="$3"
argument="${4:-600}"
here="$(cd "$(dirname "$0")" && pwd)"
sdk="mcr.microsoft.com/dotnet/sdk@sha256:212fe4cb74627d5adf9817a4088906ae3edff1bd853bb27565d4b46731efe61e"
afl="aflplusplus/aflplusplus@sha256:4616a24e6e6d78ee6610c1b05f8719536925e246df0f3a112e0f405e3b97c825"

mkdir -p "$work"

run() {
  local image="$1" network="$2" user="$3"
  shift 3
  docker run --rm \
    --init \
    --user "$user" \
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
    -w /work \
    "$image" "$@"
}

case "$phase" in
  setup)
    run "$sdk" bridge 1654:1654 bash -c '
      set -euo pipefail
      rm -rf /work/knobby /work/harness
      mkdir -p /work/knobby /work/harness
      cp -R /knobby/querylanguage /knobby/.editorconfig /work/knobby/
      cp /src/*.cs /src/*.csproj /work/harness/
      dotnet restore /work/harness
      [ -x /work/tools/sharpfuzz ] || dotnet tool install --tool-path /work/tools SharpFuzz.CommandLine --version 2.3.0
    '
    # The AFL++ image has no curl. Copy the .NET runtime from the SDK image,
    # which is also Ubuntu 24.04, instead of downloading one.
    run "$sdk" none 1654:1654 bash -c '
      set -euo pipefail
      rm -rf /work/dotnet
      mkdir -p /work/dotnet/shared
      cp -R /usr/share/dotnet/dotnet /usr/share/dotnet/host /work/dotnet/
      cp -R /usr/share/dotnet/shared/Microsoft.NETCore.App /work/dotnet/shared/
    '
    ;;
  build)
    run "$sdk" none 1654:1654 bash -c '
      set -euo pipefail
      cp /src/*.cs /work/harness/
      dotnet build /work/harness --no-restore -c Release -o /work/out
      # A copy without instrumentation replays crashes outside AFL++. The
      # instrumented copy fails with an access violation when AFL++ is absent.
      rm -rf /work/plain
      cp -R /work/out /work/plain
      /work/tools/sharpfuzz /work/out/Knobby.QueryLanguage.dll
    '
    ;;
  fuzz)
    run "$afl" none 1654:1654 bash -c '
      set -euo pipefail
      export AFL_SKIP_BIN_CHECK=1 AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1
      export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1
      afl-fuzz -i /work/seeds -o /work/findings -t 10000 -m none -V "$0" \
        -- /work/dotnet/dotnet /work/out/QueryFuzz.dll
    ' "$argument"
    ;;
  triage)
    # Replays each saved crash and prints its first exception line.
    run "$afl" none 1654:1654 bash -c '
      for f in /work/findings/default/crashes/id:*; do
        line=$(/work/dotnet/dotnet /work/plain/QueryFuzz.dll "$f" 2>&1 | grep -m1 -E "Exception" || echo "no exception on replay")
        echo "$(basename "$f" | cut -c1-9) $line"
      done
    '
    ;;
  replay)
    run "$afl" none 1654:1654 /work/dotnet/dotnet /work/plain/QueryFuzz.dll "$argument"
    ;;
esac
