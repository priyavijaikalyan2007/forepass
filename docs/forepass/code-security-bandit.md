<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 924cd68a-d4e3-4c08-a58d-9f35d4a3de68
Created: 2026
-->

<!-- AGENT: User documentation for the Bandit Python code-security runner. -->

# Static analysis with Bandit

Bandit scans Python source for common security defects, such as a subprocess
call with a shell, weak cryptography, and insecure deserialization. It joins the
code-security concern beside Opengrep. ForePass runs it from a self-built image,
because Bandit has no official image. It runs offline, over the target mounted
read-only.

## Build the image first

```bash
./containers/bandit/build.sh
```

The Dockerfile pins the base image by digest and Bandit at version 1.9.4, from
binary wheels only. See `containers/README.md`. If the image is not built, the
runner skips with a hint, and the run continues.

## Run it

```bash
forepass code <FOLDER>
```

Bandit is part of the code track. A finding's rule is the Bandit test
identifier, such as `bandit.B602`. The documentation for each test is at the
Bandit site, keyed by that identifier. Bandit reports a severity and a
confidence. ForePass maps the severity to the finding level: high to an error,
medium to a warning, and low to a note. It records the confidence in the message,
so you can judge a finding.

## Suppress a noisy test

Bandit reports some tests often, such as the assert test in test folders.
Suppress a test in `forepass.toml`, the same way as any runner, by its rule
identifier.

```toml
[[suppressions]]
rule = "bandit.B101"
paths = ["tests/"]
```

## No secret reaches a report

Two Bandit fields can carry a secret value. The code field holds the source
lines, and the message of the hardcoded-password tests embeds the literal.
ForePass never reads the code field, and for those tests it reports a fixed
message instead of the literal, so no secret value reaches a report.

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `# nosec`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. The [configuration page](configuration.md)
describes the modes.
