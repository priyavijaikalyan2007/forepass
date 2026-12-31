// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 34393ba0-080d-4c6f-9ff1-d1a62d2685bb
// Created: 2026

// COMPONENT: ForePassCorpusEslintUnsanitized
// PURPOSE: The cases of the rules of eslint-plugin-no-unsanitized, for markup built from a value (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

export function render(element: HTMLElement, html: string): void {
    // ruleid: eslint:no-unsanitized/method
    element.insertAdjacentHTML("beforeend", html);
    // ok: eslint:no-unsanitized/method
    element.insertAdjacentHTML("beforeend", "<b>fixed</b>");

    // ruleid: eslint:no-unsanitized/property
    element.innerHTML = html;
    // ok: eslint:no-unsanitized/property
    element.textContent = html;
}
