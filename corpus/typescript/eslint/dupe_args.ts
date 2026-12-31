// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 87a56cbe-95f2-47be-863d-fd581a309daa
// Created: 2026

// COMPONENT: ForePassCorpusEslintDupeArgs
// PURPOSE: The cases of ESLint's no-dupe-args. The parser of typescript-eslint reads a repeated parameter (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// ruleid: eslint:no-dupe-args
export function pair(first, first) {
    return first;
}

// ok: eslint:no-dupe-args
export function both(first, second) {
    return first + second;
}
