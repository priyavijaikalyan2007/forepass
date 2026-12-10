-- SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
-- SPDX-FileCopyrightText: 2026 Outcrop Inc
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Repository: forepass
-- File GUID: 7bfd114e-b51b-4a01-85a5-fa90e300fc72
-- Created: 2026

-- AGENT: Research step 6, Steampipe experiment. Reports the state of each
-- Steampipe connection, with its error. A connection in error makes every
-- later query fail, so the report must name the cause. Works for any target.

select
  name,
  plugin,
  state,
  error
from
  steampipe_internal.steampipe_connection
order by
  name;
