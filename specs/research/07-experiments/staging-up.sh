#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 35c431a4-c5f6-446a-9337-71e8bbeb2e1b
# Created: 2026

# AGENT: Research step 7, phase 0. Runs as root inside the lab VM. Starts a
# fresh staging copy of Knobby from a source copy and a local image. Every
# run gets new containers and a new database. The database and Redis sit on
# the internal network "lab-back", which only the application joins. The
# application also joins "lab", where the frameworks run. The schema comes
# from Knobby's own scripts, in the order of its playbook
# BOOTSTRAP_FROM_SCRATCH.md. Only the copy's settings are changed, never the
# target repository. This script is specific to the Knobby sample. A ForePass
# run takes these steps from the target configuration.
#
# With a third argument, the database comes from a pg_dump archive in custom
# format instead of the playbook. Phase 0 needed this because the playbook's
# order is circular at the sample's commit (finding K6).
#
# Usage: staging-up.sh <source-copy-dir> <app-image> [<pg_dump-archive>]

set -euo pipefail

src="$1"
app_image="$2"
dump="${3:-}"
pg_image="pgvector/pgvector@sha256:ac08538c6f8b9904c33c8224c5e5706dbe760aca29db1d096972b4052c22a75d"
redis_image="redis@sha256:388ac71aef2483ab383a2efe3dfc8bbb1f746339e5239382969b35070b73d00b"
settings="$src/api/appsettings.test.json"

# Point the copy's test settings at the containers. The original file names
# localhost.
sed -i 's/Host=localhost;/Host=lab-db;/; s/"localhost:6379"/"lab-redis:6379"/' "$settings"
conn=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ConnectionStrings"]["DefaultConnection"])' "$settings")
field() { printf '%s' "$conn" | tr ';' '\n' | sed -n "s/^$1=//Ip" | head -1; }
pg_user=$(field Username); pg_pass=$(field Password); pg_db=$(field Database)

docker rm -f lab-app lab-db lab-redis >/dev/null 2>&1 || true
docker network inspect lab-back >/dev/null 2>&1 || docker network create --internal lab-back >/dev/null

docker run -d --name lab-db --network lab-back \
  --cap-drop=ALL --cap-add=CHOWN --cap-add=FOWNER --cap-add=SETUID --cap-add=SETGID --cap-add=DAC_OVERRIDE \
  --security-opt no-new-privileges \
  -e POSTGRES_DB="$pg_db" -e POSTGRES_USER="$pg_user" -e POSTGRES_PASSWORD="$pg_pass" \
  -e POSTGRES_INITDB_ARGS="--locale-provider=icu --icu-locale=en-US --encoding=UTF8 --lc-collate=en_US.UTF-8 --lc-ctype=en_US.UTF-8" \
  "$pg_image" >/dev/null
docker run -d --name lab-redis --network lab-back --user 999:999 \
  --cap-drop=ALL --security-opt no-new-privileges "$redis_image" >/dev/null

until docker exec lab-db pg_isready -U "$pg_user" -d "$pg_db" -q; do sleep 1; done
sleep 2
until docker exec lab-db pg_isready -U "$pg_user" -d "$pg_db" -q; do sleep 1; done

if [ -n "$dump" ]; then
  # Owners and grants are left out. The application connects as the
  # database's superuser, as Knobby's test settings do.
  docker exec -i lab-db pg_restore -U "$pg_user" -d "$pg_db" --no-owner --no-acl < "$dump" \
    > /tmp/restore.log 2>&1 || true
  echo "pg_restore reported $(grep -c 'error:' /tmp/restore.log) errors; first ones:"
  grep 'error:' /tmp/restore.log | head -5 || true
else
  # The extensions, in the schemas that Knobby's setup-local-stack.sh uses.
  sed -n "/^docker exec -i \"\$PG_CONTAINER\" psql .*<<'SQL'$/,/^SQL$/p" "$src/scripts/setup-local-stack.sh" \
    | sed '1d;$d' | docker exec -i lab-db psql -U "$pg_user" -d "$pg_db" -v ON_ERROR_STOP=1 -q
  
  # The schema and the seeds, with Knobby's own scripts, from a tools container.
  docker run --rm --network lab-back --cap-drop=ALL --security-opt no-new-privileges \
    -v "$src":/src -w /src --entrypoint bash "$pg_image" -c '
      set -e
      base=$(ls sql/schema/*_baseline.sql | head -1)
      ./runsql.sh test "$base" > /tmp/baseline.log 2>&1 || { tail -20 /tmp/baseline.log; exit 1; }
      ./scripts/migrate-sql.sh test baseline-through 20260802_0001_audit_logs_immutability.sql
      ./scripts/migrate-sql.sh test apply | tail -3
      ./runsql.sh test sql/seed/ontology_full_seed.sql | tail -1
      ./runsql.sh test sql/seed/rbac_platform_seed.sql | tail -1
      ./scripts/migrate-sql.sh test status | tail -2'
fi

# Knobby's setup-local-stack.sh puts the extensions schema on the database's
# search path. A dump does not carry that setting, and without it types such
# as ltree do not resolve.
docker exec lab-db psql -U "$pg_user" -d "$pg_db" -q \
  -c "ALTER DATABASE \"$pg_db\" SET search_path TO \"\$user\", public, extensions;"

docker run -d --name lab-app --network lab-back \
  --cap-drop=ALL --security-opt no-new-privileges --read-only --tmpfs /tmp \
  -e ASPNETCORE_ENVIRONMENT=test \
  -e ConnectionStrings__DefaultConnection="$conn" \
  -e Redis__ConnectionString=lab-redis:6379 \
  -e OpenTelemetry__Enabled=false -e OTEL_EXPORTER_OTLP_ENDPOINT= \
  -e AppSettings__AppBaseUrl=http://lab-app:8080 \
  "$app_image" >/dev/null
docker network connect lab lab-app

for i in $(seq 1 60); do
  if docker run --rm --network lab "$pg_image" bash -c 'exec 3<>/dev/tcp/lab-app/8080' 2>/dev/null; then break; fi
  sleep 2
done
echo "staging copy started: app lab-app:8080 on networks lab and lab-back"
