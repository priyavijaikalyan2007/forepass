// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: dada7e25-9c33-4b60-9419-7049d936b901
// Created: 2026

// COMPONENT: ForePassCorpusEslintAssign
// PURPOSE: The cases of ESLint's rules for an assignment to a name that must not change (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

import * as path from "node:path";

export function assignments(input: number): number {
    class Shape {}
    // ruleid: eslint:no-class-assign
    Shape = class {};
    let Other = class {};
    // ok: eslint:no-class-assign
    Other = class {};

    const limit = 1;
    // ruleid: eslint:no-const-assign
    limit = 2;
    let count = 1;
    // ok: eslint:no-const-assign
    count = 2;

    try {
        JSON.parse("{}");
    } catch (error) {
        // ruleid: eslint:no-ex-assign
        error = null;
    }
    try {
        JSON.parse("{}");
    } catch (error) {
        // ok: eslint:no-ex-assign
        const copy = error;
        console.log(copy);
    }

    function helper(): number {
        return 1;
    }
    // ruleid: eslint:no-func-assign
    helper = () => 2;
    let handler = () => 1;
    // ok: eslint:no-func-assign
    handler = () => 2;

    // ruleid: eslint:no-import-assign
    path.sep = "/";
    const local = { sep: "/" };
    // ok: eslint:no-import-assign
    local.sep = "\\";

    let total = input;
    // ruleid: eslint:no-self-assign
    total = total;
    // ok: eslint:no-self-assign
    total = total + 1;

    return limit + count + helper() + handler() + total + Shape.length + Other.length + local.sep.length;
}

export function unassigned(): number | undefined {
    // ruleid: eslint:no-unassigned-vars
    let missing: number | undefined;
    // ok: eslint:no-unassigned-vars
    let found: number | undefined;
    found = 1;
    return missing ?? found;
}
