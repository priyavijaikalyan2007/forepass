<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d8b06826-0187-4df9-99a3-6b28e4933ff7
Created: 2026
-->

<!-- AGENT: The Opengrep rule set that ForePass runs, and how to extend it. -->

# Opengrep rules

ForePass runs Opengrep with this rule set. It is mounted read-only into the
Opengrep container and passed with `--config`. The scan runs offline.

## Layout

- `forepass/`: ForePass-authored rules, under GPL. They cover the tier-1
  languages and grow by measured noise. A rule file can have a test file of
  the same name beside it, such as `forepass-java.java`, with `// ruleid:` and
  `// ok:` lines for `opengrep test`. A rule names its taxonomy row in its
  metadata, as `forepass-row: T08-03`, and the row gives its category.
- `vendor/`: community rule packs under the MIT license, vendored unmodified
  with their `LICENSE` and a `NOTICE.md`. They cover generic patterns, Go, and
  Java. ForePass claims no copyright over them.

## Bring your own rules, and the broad packs

The comprehensive rule packs for JavaScript, TypeScript, Python, and C# live in
the Opengrep and Semgrep registries under a Commons Clause. That clause is not
an open source license, and ForePass does not vendor those packs. A user who
accepts those terms can point ForePass at them. This is the bring-your-own
path, tracked in issue #19.

- Place extra rules in a directory and name it in the target configuration.
- Or enable the registry packs, which needs the Opengrep network. ForePass is
  offline by default, so this is an explicit opt-in.

## Licensing

The `forepass/` rules are GPL. Each `vendor/` pack keeps its own MIT `LICENSE`.
ForePass does not vendor any pack under a Commons Clause or a non-open license.
