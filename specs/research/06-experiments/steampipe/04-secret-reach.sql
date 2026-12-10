-- SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
-- SPDX-FileCopyrightText: 2026 Outcrop Inc
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Repository: forepass
-- File GUID: a5f52be9-6deb-4aba-a80e-491c5f1c9ca7
-- Created: 2026

-- AGENT: Research step 6, Steampipe experiment. Lists each account that can
-- read every secret in the project, through a role granted on the whole
-- project, with the Cloud Run services that run as it. An account with no
-- service is a grant that nothing uses. The plugin cannot read grants on a
-- single secret, so this query sees project-wide grants only. Works for any
-- GCP project.

with runtime as (
  select
    s.name,
    coalesce(
      nullif(s.template ->> 'serviceAccount', ''),
      nullif(s.template ->> 'service_account', ''),
      p.project_number || '-compute@developer.gserviceaccount.com'
    ) as runtime_account
  from
    gcp_cloud_run_service as s
    cross join gcp_project as p
  where
    s.location in (__REGIONS__)
),
grants as (
  select
    b ->> 'role' as role,
    m as member
  from
    gcp_iam_policy as i,
    jsonb_array_elements(i.bindings) as b,
    jsonb_array_elements_text(b -> 'members') as m
  where
    b ->> 'role' in (
      'roles/owner',
      'roles/secretmanager.admin',
      'roles/secretmanager.secretAccessor'
    )
)
select
  g.member,
  g.role,
  (select count(*) from gcp_secret_manager_secret) as secrets_in_project,
  coalesce(
    (select array_agg(r.name order by r.name)
     from runtime as r
     where 'serviceAccount:' || r.runtime_account = g.member),
    '{}'
  ) as services_running_as_it
from
  grants as g
order by
  g.member,
  g.role;
