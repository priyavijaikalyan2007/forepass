// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: edb82aa8-389e-4b98-9294-461400b6d061
// Created: 2026

// COMPONENT: ForePassCorpusEslintPatterns
// PURPOSE: The cases of ESLint's rules for a regular expression that matches nothing or cannot be read (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

export function patterns(text: string): boolean[] {
    // ruleid: eslint:no-empty-character-class
    const nothing = /^a[]/;
    // ok: eslint:no-empty-character-class
    const something = /^a[b]/;

    // The security plugin cannot read the pattern either, so it reports the pattern as unsafe.
    // ruleid: eslint:no-invalid-regexp, eslint:security/detect-unsafe-regex
    const broken = new RegExp("[");
    // ok: eslint:no-invalid-regexp
    const fixed = new RegExp("\\[");

    // ruleid: eslint:no-misleading-character-class
    const joined = /^[\u{1F44D}\u{1F3FB}]$/u;
    // ok: eslint:no-misleading-character-class
    const single = /^[\u{1F44D}]$/u;

    // ruleid: eslint:no-useless-backreference
    const backward = /\1(a)/;
    // ok: eslint:no-useless-backreference
    const forward = /(a)\1/;

    return [nothing, something, broken, fixed, joined, single, backward, forward].map((item) => item.test(text));
}
