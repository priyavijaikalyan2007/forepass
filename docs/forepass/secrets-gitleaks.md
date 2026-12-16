<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 7ab9b2cf-9ef5-4463-b5fa-aa0b1ed1ef2f
Created: 2026
-->

<!-- AGENT: User documentation for the gitleaks secrets runner. -->

# Secrets scanning with gitleaks

gitleaks is the second secrets runner in the code track. It detects committed
secrets by pattern. ForePass runs it in a container from a pinned digest, with
no network, because gitleaks does not verify a secret against a provider.

ForePass runs gitleaks and TruffleHog together in the code track. Two tools give
broader coverage. When both report the same secret, you see one finding from
each, because each tool reports it in its own way.

## What you need

- Docker or Podman, the same requirement as the other runners.
- A `tools.lock` that pins gitleaks. The repository ships one.

## Run it

```bash
forepass code <FOLDER>
```

gitleaks is part of the code track, so the same command runs it. Its findings
join the same reports: `findings.sarif`, `summary.md`, `agent-brief.md`, and
`report.html`.

## Rules and quieting noise

A gitleaks rule appears as `secret.<rule>`, such as `secret.private-key`. To
quiet a noisy rule, suppress it in `forepass.toml`, the same way as any runner.

```toml
[[suppressions]]
rule = "secret.generic-api-key"
paths = ["test/"]
```

## What is never written

ForePass reads the gitleaks rule, file, and line. It hashes the secret with
sha256 in memory, and the fingerprint holds only that hash, so a secret that
moves to another line keeps its fingerprint. ForePass never reads the match,
and a secret value never reaches a report.

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `gitleaks:allow`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. ForePass never applies a `.gitleaksignore`
file from the target, and reports it as a note of rule
`forepass.suppression-file`. The [configuration page](configuration.md)
describes the modes.
