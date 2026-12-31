// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 97a0afa8-8590-4ff7-a3ff-b40e98f15e95
// Created: 2026

// COMPONENT: ForePassCorpusEslintLoops
// PURPOSE: The cases of ESLint's rules for a loop or a callback that cannot do what it seems to do (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

export function loops(items: number[], limit: number): number {
    let total = 0;
    // ruleid: eslint:for-direction
    for (let index = 0; index < 10; index--) {
        total += index;
    }
    // ok: eslint:for-direction
    for (let index = 0; index < 10; index++) {
        total += index;
    }

    let cursor = 0;
    // ruleid: eslint:no-unmodified-loop-condition
    while (cursor < limit) {
        total += 1;
    }
    // ok: eslint:no-unmodified-loop-condition
    while (cursor < limit) {
        cursor += 1;
    }

    // ruleid: eslint:no-unreachable-loop
    for (const item of items) {
        return item;
    }
    // ok: eslint:no-unreachable-loop
    for (const item of items) {
        if (item > limit) {
            return item;
        }
    }

    // ruleid: eslint:array-callback-return
    const doubled = items.map((item) => {
        total += item;
    });
    // ok: eslint:array-callback-return
    const tripled = items.map((item) => {
        return item * 3;
    });

    // ruleid: eslint:no-sparse-arrays
    const gaps = [1, , 3];
    // ok: eslint:no-sparse-arrays
    const full = [1, 2, 3];
    return total + doubled.length + tripled.length + gaps.length + full.length;
}
