-- SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
-- SPDX-FileCopyrightText: 2026 Outcrop Inc
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Repository: forepass
-- File GUID: 8ebbf0bd-8257-45cd-be54-18633fd963e8
-- Created: 2026

-- AGENT: Research step 6, Steampipe experiment. Lists each Cloud Run
-- service with its ingress setting, its own address, and whether anyone on
-- the internet may invoke it. Ingress "all" with a public invoker means the
-- service's own address bypasses any CDN or access gate in front of it. The
-- live track then compares protected paths at that address and through the
-- edge. The run script fills __REGIONS__ from the regions that the user
-- lists. Works for any GCP project.
--
-- Known gap: Cloud Run's setting invokerIamDisabled also makes a service
-- public, with no IAM grant. Plugin v1.15.0 has no column for it, so
-- public_invoker_by_iam can be false for a public service. ForePass must read
-- that setting from the Cloud Run API directly, or the plugin must add it.

select
  s.name,
  s.location,
  s.ingress,
  s.uri,
  exists (
    select 1
    from jsonb_array_elements(coalesce(s.iam_policy -> 'bindings', '[]'::jsonb)) as b
    where b ->> 'role' = 'roles/run.invoker'
      and b -> 'members' ?| array['allUsers', 'allAuthenticatedUsers']
  ) as public_invoker_by_iam
from
  gcp_cloud_run_service as s
where
  s.location in (__REGIONS__)
order by
  s.name;
