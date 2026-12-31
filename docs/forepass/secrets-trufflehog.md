<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 7eaafb72-7436-497c-88fc-b9a2cb51f24d
Created: 2026
-->

<!-- AGENT: User documentation for the secrets runner, which uses TruffleHog. -->

# Secrets scanning with TruffleHog

The secrets runner finds committed secrets in a code folder. It uses TruffleHog,
which ForePass runs in a container from a pinned digest.

## What you need

- Docker or Podman. The default is Docker. Set `FOREPASS_CONTAINER_RUNTIME`, or
  the setting `container_runtime`, to choose Podman.
- A `tools.lock` file that pins TruffleHog. The repository ships one.
- The TruffleHog image, pinned by its digest in `tools.lock`. A scan never
  pulls an image, so pull it once yourself.

```bash
docker pull ghcr.io/trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452
```

ForePass runs the tool in a hardened container: a non-root user, a read-only
root filesystem, no added privileges, and no network by default.

## Run it

```bash
forepass code <FOLDER>
```

This runs the code track against the folder. The secrets runner is part of that
track. ForePass writes the run to `.forepass/history/<run>` inside the folder,
unless you pass `--out <DIR>`.

## What it writes

- `findings.sarif`: every finding, with a rule, a file, a line, a stable
  fingerprint, and its baseline state.
- `summary.md`: the counts by state and by level, and the findings as a table. It also holds the active suppressions, how many findings they removed, and the runner status.
- `agent-brief.md`: the findings grouped by the fix that removes them, for a
  coding agent to act on a cluster at once.
- `not-tested.md`: the runners that did not run, with the reason.
- `diff.md`: the change from the baseline, as the new and the fixed findings.
- `report.html`: a self-contained page to open in a browser, with the counts
  and the findings. A standard SARIF viewer can open `findings.sarif` instead.

## The baseline and the diff

ForePass labels each finding against a baseline. By default the baseline is the
latest finished run of the same target in the output folder. So a second run
shows only what is new. See
[Compare two runs](run-outputs.md#compare-two-runs).
Pass `--baseline <RUN_OR_FILE>` to compare against a specific run instead.

## Quieting noise

A noisy rule can be suppressed in `forepass.toml` in the target. A suppression
removes a finding from later runs, and the summary records how many it removed,
so nothing is hidden in silence.

```toml
[[suppressions]]
rule = "secret.github"
paths = ["vendor/"]
```

Each finding has a rule like `secret.aws` or `secret.privatekey`, named after
the detector.

## Verification and the network

TruffleHog can verify a secret by contacting the provider. Verification needs
network access, which is off by default. Without the network, ForePass disables
verification, and every finding is reported as a warning rather than an error.

To allow verification for a target, grant the network to TruffleHog in the
per-target configuration. Only the per-target file may grant the network.

```toml
[network]
trufflehog = "bridge"
```

## Findings that TruffleHog's word lists would drop

TruffleHog drops an unverified finding whose secret holds a word of its word
lists, such as `webhook` or `discord`. Without the network, each finding is
unverified. So TruffleHog alone would never report a real Discord webhook URL,
since the URL holds those words.

ForePass keeps such findings by default, with the setting
`trufflehog_word_filter`. It takes `"keep"`, the default, or `"drop"`, which
lets TruffleHog drop them. A network grant does not change this. A secret
that fails its check, such as a revoked key, stays unverified.

```toml
trufflehog_word_filter = "drop"
```

## Exit status

A verified secret is a finding at the high level, so it makes the run exit with
status 1. [Run outputs](run-outputs.md#exit-status) lists each exit status.

TruffleHog writes one JSON line for each finding, and nothing when it finds
none. A line that is not JSON names no file. So ForePass keeps the findings of
the other lines and counts the whole target as not checked. An earlier secret
is then not reported as fixed.

## Connection strings with a placeholder

A connection string such as `postgres://app:$pg_pass@db/app` names a variable,
not a password. ForePass drops such a finding when each password on the line is
a placeholder: `$VAR`, `${VAR}`, `{{ name }}`, `%s`, `%(name)s`, or `<name>`.
A literal password is still reported. ForePass reads the line in memory and
writes none of it to a report.

## What is never written

ForePass never writes a raw secret to a report. The fingerprint of a finding
holds its detector and a sha256 hash of the secret, which ForePass makes in
memory. The redacted value is empty for many detectors, such as GitHub, so it
cannot tell two secrets in one file apart.

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `trufflehog:ignore`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. The [configuration page](configuration.md)
describes the modes.
