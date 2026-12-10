#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 638aa8f6-c47f-4140-8202-4362d600377a
# Created: 2026

# AGENT: Research step 4 experiment. Replays the SQL of the Knobby ordered
# drain (PendingJobTableQueue, commit 37d949d3) against PostgreSQL, in the
# order of the TLA+ trace for finding K3. The table copies the columns of
# sql/migrations/20260815_0001_path_repair_jobs.sql without the foreign key
# to tenants. PostgreSQL runs as its own user, with no network, and keeps its
# data in memory.
#
# Usage: run.sh

set -euo pipefail

image="pgvector/pgvector@sha256:ac08538c6f8b9904c33c8224c5e5706dbe760aca29db1d096972b4052c22a75d"
name="forepass-k3-replay"
tenant="11111111-1111-1111-1111-111111111111"
lock="SELECT pg_try_advisory_xact_lock(1246708273, hashtext('$tenant')) AS lock_acquired;"
claim="UPDATE path_repair_jobs
          SET locked_until = NOW() + interval '5 minutes',
              attempts     = attempts + 1
        WHERE id IN (
              SELECT id
                FROM path_repair_jobs
               WHERE tenant_id   = '$tenant'
                 AND consumed_at IS NULL
                 AND status      = 'pending'
                 AND (locked_until IS NULL OR locked_until < NOW())
               ORDER BY created_at
               LIMIT 1)
    RETURNING node_id AS claimed;"

docker run -d --rm --name "$name" \
  --init \
  --user 999:999 \
  --cap-drop=ALL \
  --security-opt no-new-privileges \
  --read-only \
  --tmpfs /tmp:size=512m \
  --tmpfs /var/run/postgresql:uid=999,gid=999 \
  --network none \
  -e PGDATA=/tmp/pgdata \
  -e POSTGRES_HOST_AUTH_METHOD=trust \
  "$image" >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

for _ in $(seq 1 60); do
  if docker exec "$name" pg_isready -q -U postgres 2>/dev/null; then break; fi
  sleep 1
done

sql() {
  docker exec -i "$name" psql -U postgres -X -q -v ON_ERROR_STOP=1 -P pager=off "$@"
}

echo "== Setup: three jobs for one tenant, in created_at order"
sql <<SQL
CREATE TABLE path_repair_jobs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL,
    node_id       UUID NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'dead')),
    created_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    locked_until  TIMESTAMP WITH TIME ZONE NULL,
    consumed_at   TIMESTAMP WITH TIME ZONE NULL,
    attempts      INT NOT NULL DEFAULT 0,
    last_error    TEXT NULL
);
INSERT INTO path_repair_jobs (tenant_id, node_id, created_at) VALUES
    ('$tenant', '00000000-0000-0000-0000-000000000001', NOW() - interval '3 minutes'),
    ('$tenant', '00000000-0000-0000-0000-000000000002', NOW() - interval '2 minutes'),
    ('$tenant', '00000000-0000-0000-0000-000000000003', NOW() - interval '1 minute');
SQL

echo "== Control: while drainer A's transaction is open, drainer B cannot take the lock"
sql -c "BEGIN; $lock SELECT pg_sleep(3); COMMIT;" >/dev/null &
sleep 1
sql -c "BEGIN; $lock COMMIT;"
wait

echo "== Drainer A: lock, claim, processing fails, commit (the catch block)"
sql -c "BEGIN; $lock $claim COMMIT;"

echo "== Drainer B: before A calls FailAsync, lock, claim, ack, commit"
sql -c "BEGIN; $lock $claim
UPDATE path_repair_jobs SET consumed_at = NOW(), locked_until = NULL
 WHERE node_id = '00000000-0000-0000-0000-000000000002' AND consumed_at IS NULL;
COMMIT;"

echo "== Result, in created_at order"
sql -c "SELECT right(node_id::text, 1) AS job,
               consumed_at IS NOT NULL AS done,
               locked_until > NOW() AS leased,
               attempts
          FROM path_repair_jobs ORDER BY created_at;"

echo "== Order check: a done job with an older job that is neither done nor dead"
sql -c "SELECT right(newer.node_id::text, 1) AS done_job, right(older.node_id::text, 1) AS skipped_job
          FROM path_repair_jobs newer
          JOIN path_repair_jobs older
            ON older.created_at < newer.created_at
         WHERE newer.consumed_at IS NOT NULL
           AND older.consumed_at IS NULL
           AND older.status <> 'dead';"
