// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 65b0bc63-e049-460a-9349-72d08da7ddfd
// Created: 2026

// COMPONENT: ForePassEslintConfig
// PURPOSE: The ForePass ESLint flat config: the security and logic rules, non-type-aware.
// RELATES: [[ForePassEslintRunner]]
// SECURITY: Runs only the security and logic rules, so a scan reports defects, not style.

// This is the ForePass ESLint configuration. ForePass runs ESLint with this
// config and with config look-up disabled, so a target cannot disable a
// security rule through its own config. It enables the security plugins and
// the logic rules of taxonomy row T19-01, and it parses with the TypeScript
// parser without type information, so a scan needs no installed dependencies
// and runs offline.

import security from "eslint-plugin-security";
import noUnsanitized from "eslint-plugin-no-unsanitized";
import tseslint from "typescript-eslint";

// The logic rules of row T19-01. Each is an ESLint rule of type "problem" that
// needs no type information. The recommended set of ESLint or typescript-eslint
// holds each rule at "error", as a definite defect. The rules at "warn" are not in that set, so a
// finding of one does not fail a run. Rules that give false results on
// TypeScript without type information stay off: no-undef, no-redeclare, and
// no-dupe-class-members, which reads an overload as a duplicate.
const logicRules = {
  "array-callback-return": "warn",
  "constructor-super": "error",
  "for-direction": "error",
  "getter-return": "error",
  "no-async-promise-executor": "error",
  "no-class-assign": "error",
  "no-compare-neg-zero": "error",
  "no-cond-assign": "error",
  "no-const-assign": "error",
  "no-constant-binary-expression": "error",
  "no-constant-condition": "error",
  "no-constructor-return": "warn",
  "no-dupe-args": "error",
  "no-dupe-else-if": "error",
  "no-dupe-keys": "error",
  "no-duplicate-case": "error",
  "no-empty-character-class": "error",
  "no-ex-assign": "error",
  "no-fallthrough": "error",
  "no-func-assign": "error",
  "no-import-assign": "error",
  "no-invalid-regexp": "error",
  "no-loss-of-precision": "error",
  "no-misleading-character-class": "error",
  "no-new-native-nonconstructor": "error",
  "no-obj-calls": "error",
  "no-promise-executor-return": "warn",
  "no-self-assign": "error",
  "no-self-compare": "warn",
  "no-setter-return": "error",
  "no-sparse-arrays": "error",
  "no-template-curly-in-string": "warn",
  "no-this-before-super": "error",
  "no-unassigned-vars": "error",
  "no-unexpected-multiline": "error",
  "no-unmodified-loop-condition": "warn",
  "no-unreachable-loop": "warn",
  "no-unsafe-finally": "error",
  "no-unsafe-negation": "error",
  "no-unsafe-optional-chaining": "error",
  "no-useless-backreference": "error",
  "use-isnan": "error",
  "valid-typeof": "error",
  "@typescript-eslint/no-duplicate-enum-values": "error",
  "@typescript-eslint/no-extra-non-null-assertion": "error",
  "@typescript-eslint/no-misused-new": "error",
  "@typescript-eslint/no-non-null-asserted-nullish-coalescing": "warn",
  "@typescript-eslint/no-non-null-asserted-optional-chain": "error",
  "@typescript-eslint/no-unsafe-declaration-merging": "error",
};

export default [
  {
    files: ["**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}"],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: {
        ecmaVersion: "latest",
        sourceType: "module",
        ecmaFeatures: { jsx: true },
      },
    },
    plugins: {
      security,
      "no-unsanitized": noUnsanitized,
      "@typescript-eslint": tseslint.plugin,
    },
    rules: {
      ...security.configs.recommended.rules,
      "no-unsanitized/method": "error",
      "no-unsanitized/property": "error",
      // detect-object-injection flags every bracket access, so it is noise on a
      // real codebase. ForePass turns it off by default, as the brief directs.
      "security/detect-object-injection": "off",
      ...logicRules,
    },
  },
];
