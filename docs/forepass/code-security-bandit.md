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

## Test files and the assert test

The assert test, `bandit.B101`, does not run on test files. An `assert` in a test is how pytest checks a result. The Bandit test matters only for code that runs with optimization, which removes each `assert`. A test file is one that matches
`*/tests/*`, `*/test/*`, `*/test_*.py`, `*_test.py`, or `*/conftest.py`. Every
other test, such as `bandit.B602`, still runs on test files.

## The target's Bandit settings

Bandit reads a `.bandit` file from anywhere in the target unless it is told
which file to use. Such a file can skip a test or a path, so ForePass passes its
own settings, and Bandit reads no `.bandit` file from the target. To leave a
path out, use a `.forepassignore` file, `exclude_paths`, or `.gitignore`, as the
[configuration page](configuration.md) describes.

## Suppress a noisy test

Suppress a test in `forepass.toml`, the same way as any runner, by its rule
identifier.

```toml
[[suppressions]]
rule = "bandit.B105"
paths = ["fixtures/"]
```

## No secret reaches a report

Two Bandit fields can carry a secret value. The code field holds the source
lines, and the message of the hardcoded-password tests embeds the literal.
ForePass never reads the code field. For those tests, it reports a fixed message instead of the literal, so no secret value reaches a report.

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `# nosec`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. The [configuration page](configuration.md)
describes the modes.

## When the check does not complete

Bandit writes its JSON report even when it finds nothing. Any other output, or none,
means that its check did not complete, so the run exits with status 3.
