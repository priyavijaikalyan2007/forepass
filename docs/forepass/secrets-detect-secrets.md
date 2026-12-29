<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 342dd61d-dcf7-4765-898e-f7ed75ca1986
Created: 2026
-->

<!-- AGENT: User documentation for the detect-secrets secrets runner. -->

# Secrets scanning with detect-secrets

detect-secrets is the third secrets runner in the code track. It finds secrets
with entropy and keyword heuristics. It complements TruffleHog and gitleaks.

detect-secrets has no official container image, so ForePass runs a self-built
image. The Dockerfile and the build script are in the repository, so you build
the image yourself.

## Build the image first

```bash
./containers/detect-secrets/build.sh
```

The Dockerfile pins the base image by digest and detect-secrets by version, and
it installs binary wheels only. Set `FOREPASS_CONTAINER_RUNTIME=podman` to build
with Podman. See `containers/README.md` for the full convention.

If you run the code track before you build the image, the detect-secrets runner reports a skip. The skip tells you to run the build script, and the run continues.

## Run it

```bash
forepass code <FOLDER>
```

detect-secrets is part of the code track. Its findings join the same reports.
A rule appears as `secret.<type>`, such as `secret.private-key`. Suppress a
noisy rule in `forepass.toml`, the same way as any runner.

## Hashes are not secrets

A digest pin, a checksum, and a list of file hashes are long hex values, so
detect-secrets reads them as high-entropy strings. ForePass skips a line that
holds a hash in one of these forms:

- A digest pin, such as `image@sha256:<HEX>` or `digest = "sha256:<HEX>"`.
- A hash key with a hex value, such as `ARG BATS_SHA256=<HEX>`,
  `"checksum": "<HEX>"`, `"commit_sha": "<HEX>"`, or `fingerprint = "<HEX>"`.
  The keys are `sha`, `sha1` to `sha512`, `sha256sum`, `checksum`, `digest`,
  `integrity`, and `fingerprint`.
- A line that holds only a sha256 value, such as an element of a hash list.
- A line of a checksum file, such as `SHA256SUMS`, or a `sha256sum` check.

A key must name a hash, so `api_key = "<HEX>"` and `shared_secret = "<HEX>"`
are still scanned. detect-secrets skips each secret on a skipped line, so do not
put a secret on the same line as a hash.

## Connection strings with a placeholder

A connection string such as `postgres://app:$pg_pass@db/app` names a variable,
not a password. ForePass drops such a finding when each password on the line is
a placeholder: `$VAR`, `${VAR}`, `{{ name }}`, `%s`, `%(name)s`, or `<name>`.
A literal password is still reported. ForePass reads the line in memory and
writes none of it to a report.

## What is never written

detect-secrets stores a hash of each secret, never the secret itself. ForePass
reads the type, the line, and the hash, so a secret value never reaches a report.

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `pragma: allowlist secret`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. The [configuration page](configuration.md)
describes the modes.

## When the check does not complete

detect-secrets writes its JSON report even when it finds nothing. Any other output, or none,
means that its check did not complete, so the run exits with status 3.
