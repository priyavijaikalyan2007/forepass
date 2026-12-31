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
image. It also runs the ESLint and typescript-eslint rules that find a likely
logic defect, for taxonomy row T19-01. It runs offline, over the target
mounted read-only.

## Build the image first

```bash
./containers/eslint/build.sh
```

The Dockerfile pins the Node base image by digest, and
`containers/eslint/package.json` pins ESLint and every plugin by an exact
version. `package-lock.json` pins every package that they need, by version and
SHA-512. Each locked version is at least seven days old, and the build runs no
package's install script. See `containers/README.md`. If the image is not built, the runner skips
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

ESLint writes a JSON list even when it finds nothing. Any other output means
that its check did not complete, so the run exits with status 3. A file that
ESLint could not parse is named in `not-tested.md`, and an earlier finding in
it is not reported as fixed.

## Default rules

The config enables the recommended security rules and the no-unsanitized rules.
It turns `security/detect-object-injection` off, because that rule flags every
bracket access and is noise on a real codebase.

Two of the security rules are narrower than their names suggest:

- `security/detect-invisible-characters` reports only the Hangul filler, U+3164,
  and its half-width form, U+FFA0. It does not report a zero-width space.
- `security/detect-no-csrf-before-method-override` reads the order across a
  whole file. Once a file calls `csrf()`, the rule reports each later call of
  `methodOverride()` in that file.

## Logic rules

The config enables the rules of type "problem" that find a likely logic
defect and need no type information. Each finding of one is in category 19,
"Logic correctness". The list is `logicRules` in
`containers/eslint/eslint.config.mjs`.

| Defect | Rules |
|---|---|
| A test that is always true or always false | `no-constant-binary-expression`, `no-constant-condition`, `no-self-compare`, `no-compare-neg-zero`, `use-isnan`, `valid-typeof`, `no-unsafe-negation` |
| A branch or a key that repeats | `no-dupe-else-if`, `no-duplicate-case`, `no-dupe-keys`, `no-dupe-args`, `@typescript-eslint/no-duplicate-enum-values` |
| A loop that runs the wrong way, once, or forever | `for-direction`, `no-unreachable-loop`, `no-unmodified-loop-condition` |
| An assignment that is likely a mistake | `no-cond-assign`, `no-self-assign`, `no-const-assign`, `no-class-assign`, `no-func-assign`, `no-import-assign`, `no-ex-assign`, `no-unassigned-vars` |
| A value that is lost or wrong | `no-loss-of-precision`, `no-sparse-arrays`, `no-unsafe-optional-chaining`, `no-template-curly-in-string`, `no-unexpected-multiline`, `no-fallthrough` |
| A function or a class that returns the wrong thing | `array-callback-return`, `getter-return`, `no-setter-return`, `no-constructor-return`, `no-promise-executor-return`, `no-async-promise-executor`, `no-unsafe-finally` |
| A constructor called wrong | `constructor-super`, `no-this-before-super`, `no-new-native-nonconstructor`, `no-obj-calls`, `@typescript-eslint/no-misused-new` |
| A regular expression that cannot match as written | `no-invalid-regexp`, `no-empty-character-class`, `no-misleading-character-class`, `no-useless-backreference` |
| A non-null assertion that hides a null | `@typescript-eslint/no-non-null-asserted-optional-chain`, `@typescript-eslint/no-non-null-asserted-nullish-coalescing`, `@typescript-eslint/no-extra-non-null-assertion` |
| A class and an interface that merge by mistake | `@typescript-eslint/no-unsafe-declaration-merging` |

A rule in the recommended set of ESLint or typescript-eslint is an error, so a
new finding of it fails a run. The other rules are warnings: `no-self-compare`,
`array-callback-return`, `no-constructor-return`, `no-promise-executor-return`,
`no-template-curly-in-string`, `no-unmodified-loop-condition`,
`no-unreachable-loop`, and `@typescript-eslint/no-non-null-asserted-nullish-coalescing`.

Three rules stay off, because without type information they misread
TypeScript: `no-undef`, `no-redeclare`, and `no-dupe-class-members`, which reads
an overload as a duplicate.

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
