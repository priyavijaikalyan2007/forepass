// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: a6a4ab64-9dbe-47fd-ae73-d578f631f7b8
// Created: 2026

// COMPONENT: ForePassCorpusEslintSecurity
// PURPOSE: The cases of the rules of eslint-plugin-security that ForePass turns on, but the two that need hidden characters (#299).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import { exec, execFile } from "node:child_process";

declare const require: (name: string) => unknown;
declare const app: { use(handler: unknown): void };
declare const express: { csrf(): unknown; methodOverride(): unknown };
declare const markup: { escapeMarkup: boolean };

// The plugin flags each method override after a CSRF check in the file, so the clean order comes first.
export function ordered(): void {
    app.use(express.methodOverride());
    // ok: eslint:security/detect-no-csrf-before-method-override
    app.use(express.csrf());
}

export function security(name: string, pattern: string, size: number, buffer: Buffer, code: string,
                         password: string, label: string): unknown[] {
    // ruleid: eslint:security/detect-buffer-noassert
    const unchecked = buffer.readUInt8(0, true);
    // ok: eslint:security/detect-buffer-noassert
    const checked = buffer.readUInt8(0);

    // ruleid: eslint:security/detect-child-process
    exec(name);
    // ok: eslint:security/detect-child-process
    execFile("ls", ["-l"]);

    // ruleid: eslint:security/detect-disable-mustache-escape
    markup.escapeMarkup = false;
    // ok: eslint:security/detect-disable-mustache-escape
    markup.escapeMarkup = true;

    // ruleid: eslint:security/detect-eval-with-expression, opengrep:forepass.javascript.dangerous-eval
    const evaluated = eval(code);
    // Opengrep reports each eval call, and the security plugin only one with an expression.
    // ruleid: opengrep:forepass.javascript.dangerous-eval
    // ok: eslint:security/detect-eval-with-expression
    const constant = eval("1 + 1");
    // ok: opengrep:forepass.javascript.dangerous-eval
    const parsed = JSON.parse(code);

    // ruleid: eslint:security/detect-new-buffer
    const old = new Buffer(size);
    // ok: eslint:security/detect-new-buffer
    const fresh = Buffer.alloc(size);

    app.use(express.csrf());
    // ruleid: eslint:security/detect-no-csrf-before-method-override
    app.use(express.methodOverride());

    // ruleid: eslint:security/detect-non-literal-fs-filename
    const text = fs.readFileSync(name);
    // ok: eslint:security/detect-non-literal-fs-filename
    const fixed = fs.readFileSync("config.json");

    // ruleid: eslint:security/detect-non-literal-regexp
    const built = new RegExp(pattern);
    // ok: eslint:security/detect-non-literal-regexp
    const literal = new RegExp("a+b");

    // ruleid: eslint:security/detect-non-literal-require
    const loaded = require(name);
    // ok: eslint:security/detect-non-literal-require
    const known = require("node:path");

    let matched = false;
    // ruleid: eslint:security/detect-possible-timing-attacks
    if (code === password) {
        matched = true;
    }
    // ok: eslint:security/detect-possible-timing-attacks
    if (code === label) {
        matched = true;
    }

    // ruleid: eslint:security/detect-pseudoRandomBytes
    const weak = crypto.pseudoRandomBytes(16);
    // ok: eslint:security/detect-pseudoRandomBytes
    const strong = crypto.randomBytes(16);

    // ruleid: eslint:security/detect-unsafe-regex
    const nested = /(a+)+$/;
    // ok: eslint:security/detect-unsafe-regex
    const flat = /a+$/;

    return [unchecked, checked, evaluated, constant, parsed, old, fresh, text, fixed, built, literal, loaded, known,
        matched, weak, strong, nested, flat];
}
