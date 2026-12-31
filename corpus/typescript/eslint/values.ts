// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: bf5fc8cb-e894-4ae9-a3c4-7caa63ad6629
// Created: 2026

// COMPONENT: ForePassCorpusEslintValues
// PURPOSE: The cases of ESLint's rules for a value that loses precision, a call that cannot work, and a line that runs on (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

export function values(name: string, run: () => number): number[] {
    // ruleid: eslint:no-loss-of-precision
    const large = 9007199254740993;
    // ok: eslint:no-loss-of-precision
    const exact = 9007199254740991;

    // ruleid: eslint:no-new-native-nonconstructor
    const made = new Symbol("tag");
    // ok: eslint:no-new-native-nonconstructor
    const tag = Symbol("tag");

    // ruleid: eslint:no-obj-calls
    const called = Math();
    // ok: eslint:no-obj-calls
    const rounded = Math.round(1.5);

    // ruleid: eslint:no-template-curly-in-string
    const plain = "Hello ${name}";
    // ok: eslint:no-template-curly-in-string
    const template = `Hello ${name}`;

    const first = run
    // ruleid: eslint:no-unexpected-multiline
    (function () { return 1; })();
    const second = run;
    // ok: eslint:no-unexpected-multiline
    (function () { return 1; })();

    return [large, exact, String(made).length, String(tag).length, Number(called), rounded,
        plain.length, template.length, Number(first), Number(second)];
}
