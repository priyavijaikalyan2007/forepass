// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 65b0bc63-e049-460a-9349-72d08da7ddfd
// Created: 2026

// COMPONENT: ForePassEslintConfig
// PURPOSE: The ForePass ESLint flat config: the security rules only, non-type-aware.
// RELATES: [[ForePassEslintRunner]]
// SECURITY: Runs only the security rules, so a scan reports defects, not style.

// This is the ForePass ESLint configuration. ForePass runs ESLint with this
// config and with config look-up disabled, so a target cannot disable a
// security rule through its own config. It enables the security plugins only,
// and it parses with the TypeScript parser without type information, so a scan
// needs no installed dependencies and runs offline.

import security from "eslint-plugin-security";
import noUnsanitized from "eslint-plugin-no-unsanitized";
import tseslint from "typescript-eslint";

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
    },
    rules: {
      ...security.configs.recommended.rules,
      "no-unsanitized/method": "error",
      "no-unsanitized/property": "error",
      // detect-object-injection flags every bracket access, so it is noise on a
      // real codebase. ForePass turns it off by default, as the brief directs.
      "security/detect-object-injection": "off",
    },
  },
];
