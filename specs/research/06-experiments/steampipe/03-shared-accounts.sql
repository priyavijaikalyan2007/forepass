-- SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
-- SPDX-FileCopyrightText: 2026 Outcrop Inc
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Repository: forepass
-- File GUID: acf4a45a-e653-455a-b948-42e49e28a6cc
-- Created: 2026

-- AGENT: Research step 6, Steampipe experiment. Lists each runtime account
-- that more than one Cloud Run service shares. Services that share an
-- account share every secret and role that the account holds. Works for any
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
)
select
  runtime_account,
  count(*) as services,
  array_agg(name order by name) as service_names
from
  runtime
group by
  runtime_account
having
  count(*) > 1
order by
  runtime_account;
