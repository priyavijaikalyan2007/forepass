// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: ae3c3863-8948-4a64-a0d0-3efb060c7e0b
// Created: 2026

// COMPONENT: ForePassCorpusForePassCommentsTypeScript
// PURPOSE: The cases of ForePass's rule for a suppression comment, one for each TypeScript marker (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// file-ok: forepass:forepass.suppression-file

export function comments(command: string, items: string[]): unknown[] {
    // ruleid: forepass:forepass.suppression-comment
    // eslint-disable-next-line no-self-compare -- The check finds NaN on purpose.
    const first = command === command; // here-ok: eslint:no-self-compare

    // ruleid: forepass:forepass.suppression-comment
    // ok: eslint:no-self-compare
    const second = command === command; // eslint-disable-line no-self-compare

    // ruleid: forepass:forepass.suppression-comment
    /* eslint-disable no-self-compare */
    // ok: eslint:no-self-compare
    const third = command === command;
    // ok: forepass:forepass.suppression-comment
    /* eslint-enable no-self-compare */

    // ruleid: forepass:forepass.suppression-comment
    /* eslint no-sparse-arrays: "off" */
    // ok: eslint:no-sparse-arrays
    const fourth = [1, , 2];

    // ESLint does not read an Opengrep comment, so it reports the call.
    // ruleid: forepass:forepass.suppression-comment, eslint:security/detect-eval-with-expression
    // ok: opengrep:forepass.javascript.dangerous-eval
    const fifth = eval(command); // nosemgrep

    // A ForePass comment drops the finding of its rule. The security plugin's rule is no twin, so it stays.
    // ruleid: forepass:forepass.suppression-comment, eslint:security/detect-eval-with-expression
    // ok: opengrep:forepass.javascript.dangerous-eval
    const sixth = eval(command); // forepass:ignore forepass.javascript.dangerous-eval -- The text is a constant.

    // ok: forepass:forepass.suppression-comment
    const plain = items.join(","); // A comment that hides nothing, such as one about eslint_disable.
    return [first, second, third, fourth, fifth, sixth, plain];
}
