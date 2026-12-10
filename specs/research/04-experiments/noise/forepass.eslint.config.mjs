// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: b68a9595-4d5e-447f-9e4d-5ebcdc10ba1c
// Created: 2026

// AGENT: Research step 4, part 2. The ESLint configuration that ForePass
// owns. It loads only the security plugins, with no style rules, and does not
// read the target's own ESLint configuration. It parses TypeScript without
// type information, because type-aware rules need the target's tsconfig.

// The configuration lives outside the tools folder, so the plugins are
// imported by absolute path.
import tsParser from "/tools/node_modules/@typescript-eslint/parser/dist/index.js";
import security from "/tools/node_modules/eslint-plugin-security/index.js";
import noUnsanitized from "/tools/node_modules/eslint-plugin-no-unsanitized/index.js";

export default [
  {
    ignores: [
      "**/node_modules/**",
      "**/dist/**",
      "**/build/**",
      "**/coverage/**",
      "**/vendor/**",
      "**/bin/**",
      "**/obj/**",
      "**/*.min.js",
    ],
  },
  {
    files: ["**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}"],
    linterOptions: {
      reportUnusedDisableDirectives: "off",
      noInlineConfig: true,
    },
    languageOptions: {
      parser: tsParser,
      ecmaVersion: "latest",
      sourceType: "module",
    },
    plugins: {
      security,
      "no-unsanitized": noUnsanitized,
    },
    rules: {
      ...security.configs.recommended.rules,
      ...noUnsanitized.configs.recommended.rules,
    },
  },
];
