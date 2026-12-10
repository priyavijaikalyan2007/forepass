// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 42b44589-19f9-43bb-8331-df6f12251c88
// Created: 2026

// AGENT: Research step 4, part 2. The dependency-cruiser configuration that
// ForePass owns. It checks only for import cycles, which taxonomy rows T07-01
// to T07-03 name. Layer rules need the target's own architecture.

module.exports = {
  forbidden: [
    {
      name: "no-circular",
      severity: "warn",
      from: {},
      to: { circular: true },
    },
  ],
  options: {
    doNotFollow: { path: "node_modules" },
    exclude: { path: "(^|/)(node_modules|dist|build|coverage|vendor)/" },
    tsPreCompilationDeps: true,
  },
};
