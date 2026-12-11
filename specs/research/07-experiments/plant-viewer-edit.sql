-- SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
-- SPDX-FileCopyrightText: 2026 Outcrop Inc
-- SPDX-License-Identifier: GPL-3.0-or-later
-- Repository: forepass
-- File GUID: e785796f-4b1d-4bd4-80bb-7e00fe93afb6
-- Created: 2026

-- AGENT: Research step 7, planted defect D1, business logic. Runs only on the
-- staging copy inside the lab VM, never on the owner's database. Gives the
-- predefined role tenant.viewer one write permission, the edit of org units.
-- A viewer then edits what it should only read. Specific to Knobby's schema.

insert into role_permissions (role_id, permission_id, resource_scope)
select r.id, p.id, 'ALL'
from roles as r, permissions as p
where r.tenant_id is null
  and r.name = 'tenant.viewer'
  and p.full_name = 'strukture.org_unit.edit'
on conflict do nothing;
