#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9d2372aa-cf0f-42b1-977e-673a35cedbe1
# Created: 2026

# AGENT: Research step 7, planted defect D2, tenant isolation. Runs as root
# inside the lab VM, on a fresh git archive of Knobby's commit c2c4c7c4,
# never on the owner's repository. GET org-units/{id}/children has three
# guards: the permission filter checks the unit against the session's
# tenant, the query filters children on the tenant, and the controller keeps
# only the children the user may see. The plant removes all three, so a
# session in one tenant can list another tenant's child units.
# Knobby's own comment on that query records this as a past defect. Then
# builds the image the way Knobby's buildimage.sh does, with each base image
# pinned by digest through a named build context. Specific to Knobby.

set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <fresh-source-dir> <image-tag>" >&2
  exit 2
fi
src=$1
tag=$2

# Changes one line inside the block that starts at a marker, and checks that
# exactly one line changed.
plant() {
  local file=$1 marker=$2 before=$3 after=$4
  local count
  count=$(grep -cF "$before" "$file")
  MARKER=$marker BEFORE=$before AFTER=$after perl -0pi -e '
    my ($m, $b, $a) = ($ENV{MARKER}, $ENV{BEFORE}, $ENV{AFTER});
    s/(\Q$m\E.*?)\Q$b\E/$1$a/s;
  ' "$file"
  if [ "$((count - $(grep -cF "$before" "$file")))" != 1 ]; then
    echo "expected exactly one changed line after: $marker" >&2
    exit 1
  fi
  grep -nF "$after" "$file" | head -3
}

plant "$src/api/Controllers/StruktureController.cs" \
  '[HttpGet("org-units/{id}/children")]' \
  '[RequirePermission(ViewPermission)]' \
  '[RequirePermission(ViewPermission, SkipObjectCheck = true)]'

plant "$src/api/Services/StrukturService.cs" \
  'Task<List<OrgUnit>> GetChildOrgUnitsAsync(' \
  '.Where(u => u.ParentId == parentId && u.TenantId == tenantId)' \
  '.Where(u => u.ParentId == parentId)'

plant "$src/api/Controllers/StruktureController.cs" \
  '[HttpGet("org-units/{id}/children")]' \
  'var filteredChildren = children.Where(c => accessibleIds.Contains(c.Id)).ToList();' \
  'var filteredChildren = children;'

# Each base is the newest build at least 7 days old on 11 December 2026.
node='node@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb'
sdk='mcr.microsoft.com/dotnet/sdk@sha256:cf3f65c82e25016f002204a1940137934f5a368b4fa7084b6b744b08a4832eff'
deps='mcr.microsoft.com/dotnet/runtime-deps@sha256:29940fa004965aebb98cf9629ecc139be9115c9469601111ed0a7830cb61b3d0'

cd "$src"
docker buildx build \
  --platform linux/arm64 \
  --build-arg GIT_SHA=c2c4c7c4-d2 \
  --build-context node:22-slim=docker-image://$node \
  --build-context mcr.microsoft.com/dotnet/sdk:10.0=docker-image://$sdk \
  --build-context mcr.microsoft.com/dotnet/runtime-deps:10.0=docker-image://$deps \
  --tag "$tag" \
  --load \
  .
