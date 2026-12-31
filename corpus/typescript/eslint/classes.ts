// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 3032f03b-9c39-46f1-acb0-8b3ee2f86b84
// Created: 2026

// COMPONENT: ForePassCorpusEslintClasses
// PURPOSE: The cases of ESLint's rules for a constructor, a getter, a setter, and the keys of an object (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

class Base {
    constructor(readonly size: number) {}
}

export class Missing extends Base {
    // ruleid: eslint:constructor-super
    constructor() {
        console.log("no super call");
    }
}

export class Calling extends Base {
    // ok: eslint:constructor-super
    constructor() {
        super(1);
    }
}

export class Early extends Base {
    constructor() {
        // ruleid: eslint:no-this-before-super
        this.toString();
        super(2);
    }
}

export class Late extends Base {
    constructor() {
        super(2);
        // ok: eslint:no-this-before-super
        this.toString();
    }
}

export class Returning {
    constructor(readonly name: string) {
        // ruleid: eslint:no-constructor-return
        return { name };
    }
}

export class Plain {
    constructor(readonly name: string) {
        // ok: eslint:no-constructor-return
        return;
    }
}

export const counter = {
    stored: 0,
    // ruleid: eslint:getter-return
    get empty() {
        console.log(this.stored);
    },
    // ok: eslint:getter-return
    get value() {
        return this.stored;
    },
    set amount(next: number) {
        // ruleid: eslint:no-setter-return
        return void (this.stored = next);
    },
    set total(next: number) {
        // ok: eslint:no-setter-return
        this.stored = next;
    },
};

export const settings = {
    mode: "fast",
    // ruleid: eslint:no-dupe-keys
    mode: "slow",
    // ok: eslint:no-dupe-keys
    level: 1,
};
