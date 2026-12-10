-- SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
-- SPDX-FileCopyrightText: 2026 Outcrop Inc
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Repository: forepass
-- File GUID: fd140244-e8ea-4777-a417-9e1d1ed53dc0
-- Created: 2026

-- AGENT: Research step 6, Steampipe experiment. Lists the account that each
-- Cloud Run service runs as. A service that names no account runs as the
-- project's default compute account, which often holds broad roles. The
-- query reads both key spellings of the template, because the plugin passes
-- the API's JSON through. Works for any GCP project.

select
  s.name,
  coalesce(
    nullif(s.template ->> 'serviceAccount', ''),
    nullif(s.template ->> 'service_account', ''),
    p.project_number || '-compute@developer.gserviceaccount.com'
  ) as runtime_account,
  coalesce(
    nullif(s.template ->> 'serviceAccount', ''),
    nullif(s.template ->> 'service_account', '')
  ) is null as names_no_account,
  coalesce(
    nullif(s.template ->> 'serviceAccount', ''),
    nullif(s.template ->> 'service_account', ''),
    ''
  ) like '%-compute@developer.gserviceaccount.com' as uses_default_compute_account
from
  gcp_cloud_run_service as s
  cross join gcp_project as p
where
  s.location in (__REGIONS__)
order by
  s.name;
