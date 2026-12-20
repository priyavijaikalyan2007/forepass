<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 810ca808-3922-4c92-936c-de3a8fbf2244
Created: 2026
-->

<!-- AGENT: User documentation for the Opengrep static-analysis runner. -->

# Static analysis with Opengrep

Opengrep is the default static analyzer. It finds code-security patterns across
the tier-1 languages. ForePass runs it from a self-built image, because Opengrep
ships a signed binary and no official image. It runs offline, with a rule set
mounted read-only.

## Build the image first

```bash
./containers/opengrep/build.sh
```

The Dockerfile pins the base image by digest and the Opengrep binary by
checksum. See `containers/README.md`. If the image is not built, the runner
skips with a hint, and the run continues.

## The rule set

ForePass ships its rules in `rules/opengrep`:

- `forepass/`: ForePass-authored rules, under GPL, covering the tier-1
  languages and growing by measured noise. A rule whose ID starts with
  `forepass.logic.` covers a logic defect that a pinned tool misses, and its
  findings are in category 19. The first, `forepass.logic.csharp.orderby-discards-sort`,
  finds a second `OrderBy` that discards the first sort.
- `vendor/`: community rule packs under the MIT license, vendored with
  attribution. They cover generic patterns, Go, and Java.

The comprehensive packs for JavaScript, TypeScript, Python, and C# are under a
Commons Clause, which ForePass does not vendor. To use them, bring your own copy
under their terms. See `rules/opengrep/README.md` and issue #19.

## Run it

```bash
forepass code <FOLDER>
```

Opengrep is part of the code track. A finding's rule is the rule identifier,
such as `forepass.python.dangerous-eval`. Suppress a noisy rule in
`forepass.toml`, the same way as any runner.

## What it scans

Opengrep has its own ignore list, which skips test folders and scans build
output, and it reads a target's `.semgrepignore` file. ForePass disables both
and passes its own default exclusions, so Opengrep scans the same files as the
other tools, test folders included. To leave a path out, use a
`.forepassignore` file, `exclude_paths`, or `.gitignore`, as the
[configuration page](configuration.md) describes.

## Levels

A finding takes the severity of its rule. A rule of severity `ERROR` gives an
`error`, which fails the run when the finding is new.

By default, ForePass reports a rule in the maintainability category (6) or the performance and resource category (8) as a `note`. This applies whatever its severity, so the rule never fails a run. The Go pack marks most rules as `ERROR`, including the deprecated calls.
The .NET runner applies the same policy. The setting `note_categories` can
keep the rule's severity for either category, as
[Configuration](configuration.md) explains.

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `nosemgrep`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. The [configuration page](configuration.md)
describes the modes.
