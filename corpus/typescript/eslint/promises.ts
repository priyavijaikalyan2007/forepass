// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: af18786a-09ab-4823-9362-1e9a69b88ad0
// Created: 2026

// COMPONENT: ForePassCorpusEslintPromises
// PURPOSE: The cases of ESLint's rules for a promise executor, a finally block, and an optional chain (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

export function promises(load: () => Promise<number>): Promise<number>[] {
    // ruleid: eslint:no-async-promise-executor
    const first = new Promise<number>(async (resolve) => {
        resolve(await load());
    });
    // ok: eslint:no-async-promise-executor
    const second = new Promise<number>((resolve) => {
        load().then(resolve);
    });

    const third = new Promise<number>((resolve) => {
        // ruleid: eslint:no-promise-executor-return
        return resolve(1);
    });
    const fourth = new Promise<number>((resolve) => {
        // ok: eslint:no-promise-executor-return
        resolve(1);
    });
    return [first, second, third, fourth];
}

export function cleanup(work: () => number): number {
    try {
        return work();
    } finally {
        // ruleid: eslint:no-unsafe-finally
        return 0;
    }
}

export function settle(work: () => number): number {
    let result = 0;
    try {
        result = work();
    } finally {
        // ok: eslint:no-unsafe-finally
        console.log("done");
    }
    return result;
}

export function chain(config?: { run: () => number; list: number[] }): number {
    // ruleid: eslint:no-unsafe-optional-chaining
    const [head] = config?.list;
    // ok: eslint:no-unsafe-optional-chaining
    const [first] = config?.list ?? [];
    return (head ?? 0) + (first ?? 0) + (config?.run() ?? 0);
}
