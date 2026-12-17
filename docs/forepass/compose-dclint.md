<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 21e218f4-425a-47b1-8531-0a382b6113cd
Created: 2026
-->

<!-- AGENT: User documentation for the dclint Compose runner. -->

# Compose files with dclint

dclint is a linter for Docker Compose files. ForePass runs two of its rules,
the two that no other ForePass runner covers:

| Rule | What it finds | Category |
|---|---|---|
| `dclint.service-image-require-explicit-tag` | An image with no tag, or a moving tag such as `latest`, so each pull can get a different image. An error | 2, as hadolint's DL3007 for a Dockerfile |
| `dclint.no-version-field` | The top-level `version` key, which Compose ignores. A note | 6 |

ForePass turns off the other rules of dclint 3.1.0:

- Three rules check what another runner checks better. The
  [Docker Compose runner](compose-docker-compose.md) finds two services that
  publish one host port, with override files and port ranges, and it rejects
  two services with one container name. The KICS Compose queries find a port
  bound to every host address.
- `no-build-and-image` is off, because Compose allows both keys: it builds the
  image and tags it with the name.
- `require-quotes-in-ports` is off, because Compose reads an unquoted
  `22:22` as a port, as a test with Compose 5.8.1 showed.
- The rest are style rules, such as the order of keys and services.

## The image

ForePass runs the official image, `zavoloklom/dclint` version 3.1.0, pinned by
its digest in `tools.lock`. The digest covers amd64 and arm64. dclint is MIT,
so it is class A. Version 3.1.0 was released on 24 July 2025, and the project
has had no release since.

```bash
docker pull zavoloklom/dclint@sha256:dd6e0faa9fa8856a643a1e55476077d555b8e9c946cc481f8fbee203662c3e77
```

The run is offline, on a scratch copy of the Compose files, as a user that is
not root.

## Settings and comments

dclint reads its rule levels from a file such as `.dclintrc` or
`dclint.config.js`. Such a file only turns rules on or off, and a JavaScript
one would run your code, so ForePass passes its own settings and dclint reads
none of yours. Each such file is a note of rule `forepass.suppression-file`.

dclint honors `# dclint disable`, `# dclint disable-file`, and
`# dclint disable-line` comments. It has no option to ignore them, so in the
modes `forepass` and `never` ForePass scans a copy without them. In every mode,
each one is a finding of rule `forepass.suppression-comment`. dclint reads the
words after the comment as rule names, so it has no place for a reason.

## Run it

```bash
forepass code <FOLDER>
```

dclint is part of the code track. Suppress a noisy rule in `forepass.toml`, or
accept a finding in the [accepted-risk register](accepted-risks.md).
