#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 294bf8f8-7ceb-462a-b550-7231da51f2ec
# Created: 2026

# AGENT: Research step 4, part 2. Runs the selected tools that ship as npm
# and NuGet packages on a copy of a target, for the noise measure. The tools
# and the target's dependencies are installed before this script, inside
# containers. Every scan here runs as a user that is not root, with no
# network. Each tool runs only when the target has the files it reads.
#
# Usage: run-packages.sh <target-copy-with-dependencies> <out-folder> <tools-folder> <nuget-folder>

set -euo pipefail

target="$1"
out="$2"
tools="$3"
nuget="$4"
here="$(cd "$(dirname "$0")" && pwd)"
node="node@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f"
sdk="mcr.microsoft.com/dotnet/sdk@sha256:212fe4cb74627d5adf9817a4088906ae3edff1bd853bb27565d4b46731efe61e"

mkdir -p "$out"

common=(
  --rm --init
  --cap-drop=ALL
  --security-opt no-new-privileges
  --read-only
  --tmpfs "/tmp:exec,size=2g,mode=1777"
  --network none
  -e HOME=/tmp
)

# Runs one shell command in the Node image, in /src, with the tools on PATH.
in_node() {
  docker run "${common[@]}" --user 65534:65534 \
    -v "$target":/src:ro \
    -v "$out":/out \
    -v "$tools":/tools:ro \
    -v "$here":/cfg:ro \
    -e NODE_PATH=/tools/node_modules \
    -e PATH=/tools/node_modules/.bin:/usr/local/bin:/usr/bin:/bin \
    -w /src \
    "$node" sh -c "$1"
}

has() {
  [ -n "$(find "$target" -path '*/node_modules' -prune -o -name "$1" -type f -print -quit)" ]
}

if has '*.ts' || has '*.js'; then
  echo "== eslint"
  in_node 'eslint --config /cfg/forepass.eslint.config.mjs -f json -o /out/eslint.json . 2> /out/eslint.log' || true
  echo "== jscpd"
  in_node 'jscpd --silent --reporters json --output /out/jscpd --ignore "**/node_modules/**,**/dist/**,**/build/**,**/coverage/**,**/vendor/**,**/bin/**,**/obj/**,**/*.min.js" . > /out/jscpd.log 2>&1' || true
  echo "== dependency-cruiser"
  in_node 'depcruise --config /cfg/forepass.dependency-cruiser.cjs --output-type json --output-to /out/depcruise.json . > /out/depcruise.log 2>&1' || true
  echo "== knip"
  in_node 'for p in $(find . -name package.json -not -path "*/node_modules/*"); do
             d=$(dirname "$p")
             [ -d "$d/node_modules" ] || continue
             name=$(echo "$d" | tr "/." "__")
             (cd "$d" && knip --no-progress --reporter json > "/out/knip$name.json" 2> "/out/knip$name.log") || true
           done'
fi

if has '*.md'; then
  echo "== markdownlint-cli2"
  in_node 'markdownlint-cli2 "**/*.md" "#**/node_modules" > /out/markdownlint.log 2>&1' || true
fi

if has '*.sql'; then
  echo "== squawk"
  in_node 'find . -name "*.sql" -not -path "*/node_modules/*" > /tmp/sql.txt
           xargs squawk --reporter json < /tmp/sql.txt > /out/squawk.json 2> /out/squawk.log' || true
fi

if has '*.html'; then
  echo "== html-validate"
  in_node 'html-validate --formatter json "**/*.html" > /out/html-validate.json 2> /out/html-validate.log' || true
fi

solution=$(find "$target" -maxdepth 2 -name '*.sln' -print -quit)
if [ -n "$solution" ]; then
  echo "== dotnet build with analyzers"
  mkdir -p "$out/dotnet"
  docker run "${common[@]}" --user 1654:1654 \
    -v "$target":/src \
    -v "$out":/out \
    -v "$nuget":/work/nuget:ro \
    -v "$here/forepass.analyzers.props":/cfg/forepass.analyzers.props:ro \
    -e DOTNET_CLI_HOME=/tmp/home -e NUGET_PACKAGES=/work/nuget \
    -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
    -w /src \
    "$sdk" dotnet build "/src/${solution#"$target"/}" --no-restore \
      -p:CustomBeforeMicrosoftCommonProps=/cfg/forepass.analyzers.props \
      -p:ForePassSarifFolder=/out/dotnet \
      -p:TreatWarningsAsErrors=false -p:WarningsAsErrors= \
      -p:CodeAnalysisTreatWarningsAsErrors=false \
      > "$out/dotnet-build.log" 2>&1 || echo "dotnet build failed, see dotnet-build.log"
fi
