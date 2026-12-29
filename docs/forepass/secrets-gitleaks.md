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
- The gitleaks image, pinned by its digest in `tools.lock`. A scan never pulls
  an image, so pull it once yourself. The scope stage runs git in this image
  too.

```bash
docker pull ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
```

## Run it

```bash
forepass code <FOLDER>
```

gitleaks is part of the code track, so the same command runs it. Its findings
join the same reports: `findings.sarif`, `summary.md`, `agent-brief.md`, and
`report.html`.

gitleaks writes a JSON list even when it finds nothing. Any other output, or none,
means that its check did not complete, so the run exits with status 3.

## Rules and quieting noise

A gitleaks rule appears as `secret.<rule>`, such as `secret.private-key`. To
quiet a noisy rule, suppress it in `forepass.toml`, the same way as any runner.

```toml
[[suppressions]]
rule = "secret.generic-api-key"
paths = ["test/"]
```

## What is never written

ForePass reads the gitleaks rule, file, and line. It hashes the secret with sha256 in memory, and the fingerprint holds only that hash. So a secret that moves to another line keeps its fingerprint. ForePass never reads the match,
and a secret value never reaches a report.

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `gitleaks:allow`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. ForePass never applies a `.gitleaksignore`
file from the target, and reports it as a note of rule
`forepass.suppression-file`. The [configuration page](configuration.md)
describes the modes.

## The gitleaks config of a target

A target can keep a config in `.gitleaks.toml` at its root, with rules of its
own for its own kinds of secret. ForePass passes a config of its own, which
keeps the gitleaks default rules and adds each rule of the target's config. An
added rule's name takes the prefix `target-`, such as `target-acme-token`, so
it never replaces a default rule, and its findings take the rule
`secret.target-acme-token`. ForePass drops each allowlist, the list of
disabled rules, and `useDefault = false`, because each one hides findings. A
config that holds one of them is a note of rule `forepass.suppression-file`.

If gitleaks cannot load an added rule, such as a pattern that its regular
expression engine rejects, it would stop. So the runner scans again with the
default rules alone, and its message in `summary.md` says so.
