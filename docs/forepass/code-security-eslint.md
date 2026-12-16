<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 32299d5b-f24f-4721-9e7a-d05da89332b7
Created: 2026
-->

<!-- AGENT: User documentation for the ESLint JavaScript and TypeScript code-security runner. -->

# Static analysis with ESLint

ESLint with the security plugins covers the JavaScript and TypeScript
code-security rows, beside Opengrep. It runs eslint-plugin-security and
eslint-plugin-no-unsanitized, with the TypeScript parser, from a self-built
image. It runs offline, over the target mounted read-only.

## Build the image first

```bash
./containers/eslint/build.sh
```

The Dockerfile pins the Node base image by digest, and
`containers/eslint/package.json` pins ESLint and every plugin by an exact
version. See `containers/README.md`. If the image is not built, the runner skips
with a hint, and the run continues.

## How it runs

ForePass ships its own flat config in the image and runs ESLint with it, with
config look-up disabled. A target cannot disable a rule through its own
`eslint.config.*`, because ForePass does not read the target config.

The setting `inline_suppressions` decides whether ESLint honors an
`eslint-disable` comment or an inline rule comment in the target. The default,
`always`, honors them. The modes `forepass` and `never` run ESLint with
`--no-inline-config`, so each such comment is ignored. In every mode, each
comment is a finding of rule `forepass.suppression-comment`. The configuration
page describes the modes.

The scan parses without type information, so it needs no installed dependencies.
A finding's rule is the ESLint rule identifier, such as
`security/detect-child-process` or `no-unsanitized/property`. A rule at the error
severity becomes an error, and a rule at the warning severity becomes a warning.

## Default rules

The config enables the recommended security rules and the no-unsanitized rules.
It turns `security/detect-object-injection` off, because that rule flags every
bracket access and is noise on a real codebase.

## Run it

```bash
forepass code <FOLDER>
```

ESLint is part of the code track. Suppress a noisy rule in `forepass.toml`, the
same way as any runner, by its rule identifier.

```toml
[[suppressions]]
rule = "security/detect-non-literal-fs-filename"
paths = ["scripts/"]
```
