// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: d3b00753-e71d-4038-bfdb-6518b795b012
// Created: 2026

// COMPONENT: ForePassCorpusEslintTypeScript
// PURPOSE: The cases of the rules of typescript-eslint that ForePass turns on (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

export enum Color {
    Red = 1,
    // ruleid: eslint:@typescript-eslint/no-duplicate-enum-values
    Crimson = 1,
    // ok: eslint:@typescript-eslint/no-duplicate-enum-values
    Blue = 2,
}

export function assertions(value: string | undefined, box: { value?: string }, config?: { name: string }): number {
    // ruleid: eslint:@typescript-eslint/no-extra-non-null-assertion
    const doubled = value!!.length;
    // ok: eslint:@typescript-eslint/no-extra-non-null-assertion
    const single = value!.length;

    // ruleid: eslint:@typescript-eslint/no-non-null-asserted-nullish-coalescing
    const forced = box.value! ?? "none";
    // ok: eslint:@typescript-eslint/no-non-null-asserted-nullish-coalescing
    const chosen = box.value ?? "none";

    // ruleid: eslint:@typescript-eslint/no-non-null-asserted-optional-chain
    const name = config?.name!;
    // ok: eslint:@typescript-eslint/no-non-null-asserted-optional-chain
    const label = config?.name;
    return doubled + single + forced.length + chosen.length + name.length + (label?.length ?? 0);
}

export interface Builder {
    // ruleid: eslint:@typescript-eslint/no-misused-new
    new (): Builder;
}

export interface Factory {
    // ok: eslint:@typescript-eslint/no-misused-new
    create(): Factory;
}

// ruleid: eslint:@typescript-eslint/no-unsafe-declaration-merging
interface Merged {
    size: number;
}
// ruleid: eslint:@typescript-eslint/no-unsafe-declaration-merging
class Merged {
    name = "";
}

interface Shaped {
    size: number;
}
// ok: eslint:@typescript-eslint/no-unsafe-declaration-merging
interface Shaped {
    name: string;
}

export const merged: Merged = new Merged();
export const shaped: Shaped = { size: 1, name: "" };
