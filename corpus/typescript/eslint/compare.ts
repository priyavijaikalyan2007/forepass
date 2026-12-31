// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 2589f469-669c-4853-bd42-3dc23ffe37c7
// Created: 2026

// COMPONENT: ForePassCorpusEslintCompare
// PURPOSE: The cases of ESLint's rules for a comparison or a condition that is always the same or always wrong (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

export function compare(value: number, name: unknown, items: Record<string, number>): number {
    let result = 0;
    // ruleid: eslint:no-compare-neg-zero
    if (value === -0) {
        result += 1;
    }
    // ok: eslint:no-compare-neg-zero
    if (Object.is(value, -0)) {
        result += 1;
    }

    // ruleid: eslint:no-self-compare
    if (value === value) {
        result += 1;
    }
    // ok: eslint:no-self-compare
    if (value === result) {
        result += 1;
    }

    // ruleid: eslint:use-isnan
    if (value === NaN) {
        result += 1;
    }
    // ok: eslint:use-isnan
    if (Number.isNaN(value)) {
        result += 1;
    }

    // ruleid: eslint:valid-typeof
    if (typeof name === "strnig") {
        result += 1;
    }
    // ok: eslint:valid-typeof
    if (typeof name === "string") {
        result += 1;
    }

    // ruleid: eslint:no-unsafe-negation
    if (!"key" in items) {
        result += 1;
    }
    // ok: eslint:no-unsafe-negation
    if (!("key" in items)) {
        result += 1;
    }

    // ruleid: eslint:no-constant-binary-expression
    const fallback = {} ?? items;
    // ok: eslint:no-constant-binary-expression
    const chosen = items.key ?? 0;

    // ruleid: eslint:no-constant-condition
    if (true) {
        result += 1;
    }
    // ok: eslint:no-constant-condition
    if (result > 2) {
        result += 1;
    }

    let next = 0;
    // ruleid: eslint:no-cond-assign
    if (next = value) {
        result += next;
    }
    // ok: eslint:no-cond-assign
    if ((next = value) > 0) {
        result += next;
    }

    // ok: eslint:no-dupe-else-if
    if (value > 10) {
        result += 1;
    // ruleid: eslint:no-dupe-else-if
    } else if (value > 10) {
        result += 2;
    }
    return result + Object.keys(fallback).length + chosen;
}

export function choose(kind: number): string {
    switch (kind) {
        case 1:
            return "one";
        // ruleid: eslint:no-duplicate-case
        case 1:
            return "first";
        // ok: eslint:no-duplicate-case
        case 2:
            return "two";
        default:
            return "other";
    }
}

// ESLint reads a comment that names a fallthrough before a case as on purpose, so each case names its own line.
export function fall(kind: number): number {
    let total = 0;
    switch (kind) {
        case 1:
            total += 1;
        case 2: // here-ruleid: eslint:no-fallthrough
            total += 2;
            break;
        case 3: // here-ok: eslint:no-fallthrough
            total += 3;
            break;
        default:
            total = 0;
    }
    return total;
}
