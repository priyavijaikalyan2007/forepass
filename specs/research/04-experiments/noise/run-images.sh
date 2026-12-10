#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5536a4e8-e33f-4c14-a59f-297604777d83
# Created: 2026

# AGENT: Research step 4, part 2. Runs the selected tools that ship as
# container images on one read-only copy of a target, for the noise measure.
# Each scan runs as a user that is not root, with no network. Only the phase
# "setup" has network, to download the advisory databases of Grype and
# OSV-Scanner.
#
# Usage: run-images.sh setup <work-folder>
#        run-images.sh scan <target-copy> <out-folder> <work-folder>

set -euo pipefail

gitleaks="ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
trufflehog="trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452"
osv="ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde"
grype="anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c"
checkov="bridgecrew/checkov@sha256:3f1d4443b31f76a125764803a786f1370a0fe84627d531e8890b7b5d35f73511"
hadolint="hadolint/hadolint@sha256:27086352fd5e1907ea2b934eb1023f217c5ae087992eb59fde121dce9c9ff21e"
shellcheck="koalaman/shellcheck@sha256:61862eba1fcf09a484ebcc6feea46f1782532571a34ed51fedf90dd25f925a8d"
zizmor="ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516"
actionlint="rhysd/actionlint@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667"

phase="$1"

# Runs one container. The first argument is the network, the rest is passed
# to docker run after the common settings.
run() {
  local network="$1"
  shift
  docker run --rm \
    --init \
    --user 65534:65534 \
    --cap-drop=ALL \
    --security-opt no-new-privileges \
    --read-only \
    --tmpfs /tmp:exec,size=2g,mode=1777 \
    --network "$network" \
    -e HOME=/tmp \
    "$@"
}

if [ "$phase" = "setup" ]; then
  work="$2"
  mkdir -p "$work/grypedb" "$work/osvdb"
  run bridge -v "$work":/work \
    -e GRYPE_DB_CACHE_DIR=/work/grypedb \
    "$grype" db update
  # OSV-Scanner downloads the database of each ecosystem it sees. A small
  # folder with one manifest of each kind triggers the downloads.
  mkdir -p "$work/osv-seed"
  printf '{"name":"seed","lockfileVersion":3,"packages":{"":{"name":"seed"},"node_modules/left-pad":{"version":"1.3.0"}}}\n' > "$work/osv-seed/package-lock.json"
  printf '{"version":1,"dependencies":{"net10.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.1"}}}}\n' > "$work/osv-seed/packages.lock.json"
  run bridge -v "$work":/work \
    -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/work/osvdb \
    "$osv" scan source --offline --download-offline-databases -r /work/osv-seed || true
  exit 0
fi

target="$2"
out="$3"
work="$4"
mkdir -p "$out"
src=(-v "$target":/src:ro -v "$out":/out)

echo "== gitleaks"
run none "${src[@]}" "$gitleaks" dir /src --no-banner --exit-code 0 \
  --report-format sarif --report-path /out/gitleaks.sarif || echo "gitleaks failed"

echo "== trufflehog"
run none "${src[@]}" "$trufflehog" filesystem /src --no-verification --no-update --json \
  > "$out/trufflehog.jsonl" 2> "$out/trufflehog.log" || echo "trufflehog failed"

echo "== osv-scanner"
run none "${src[@]}" -v "$work":/work:ro \
  -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/work/osvdb \
  "$osv" scan source --offline -r /src --format sarif --output /out/osv.sarif \
  > "$out/osv.log" 2>&1 || true

echo "== grype"
run none "${src[@]}" -v "$work":/work:ro \
  -e GRYPE_DB_CACHE_DIR=/work/grypedb -e GRYPE_DB_AUTO_UPDATE=false \
  -e GRYPE_CHECK_FOR_APP_UPDATE=false \
  "$grype" dir:/src -o sarif --file /out/grype.sarif > "$out/grype.log" 2>&1 || echo "grype failed"

echo "== checkov"
run none "${src[@]}" "$checkov" -d /src -o sarif --output-file-path /out \
  --skip-download --quiet --compact > "$out/checkov.log" 2>&1 || true

dockerfiles=()
while IFS= read -r f; do dockerfiles+=("/src/${f#"$target"/}"); done \
  < <(find "$target" -name 'Dockerfile*' -not -path '*/node_modules/*')
if [ "${#dockerfiles[@]}" -gt 0 ]; then
  echo "== hadolint"
  run none "${src[@]}" "$hadolint" hadolint -f sarif "${dockerfiles[@]}" \
    > "$out/hadolint.sarif" || true
fi

scripts=()
while IFS= read -r f; do scripts+=("/src/${f#"$target"/}"); done \
  < <(find "$target" -name '*.sh' -not -path '*/node_modules/*')
if [ "${#scripts[@]}" -gt 0 ]; then
  echo "== shellcheck"
  run none "${src[@]}" "$shellcheck" -f json1 "${scripts[@]}" > "$out/shellcheck.json" || true
fi

workflows=()
while IFS= read -r f; do workflows+=("/src/${f#"$target"/}"); done \
  < <(find "$target/.github/workflows" -name '*.y*ml' 2>/dev/null)
if [ "${#workflows[@]}" -gt 0 ]; then
  echo "== zizmor"
  run none "${src[@]}" "$zizmor" --offline --format sarif /src > "$out/zizmor.sarif" 2> "$out/zizmor.log" || true
  echo "== actionlint"
  run none "${src[@]}" "$actionlint" -format '{{json .}}' "${workflows[@]}" \
    > "$out/actionlint.json" 2> "$out/actionlint.log" || true
fi
