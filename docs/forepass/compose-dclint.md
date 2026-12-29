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

dclint is a linter for Docker Compose files. By default, ForePass runs each of
its rules that finds a defect, at dclint's own level:

| Rule | What it finds | Category |
|---|---|---|
| `dclint.service-image-require-explicit-tag` | An image with no tag, or a moving tag such as `latest`, so each pull can get a different image. An error | 2, as hadolint's DL3007 for a Dockerfile |
| `dclint.no-duplicate-exported-ports` | Two services that publish one host port. An error | 19 |
| `dclint.no-duplicate-container-names` | Two services with one `container_name`. An error | 19 |
| `dclint.no-unbound-port-interfaces` | A port with no host address, so it listens on every address. A warning | 2, row T02-17 |
| `dclint.no-version-field` | The top-level `version` key, which Compose ignores. A note | 6 |

The [Docker Compose runner](compose-docker-compose.md) and
[KICS](compose-kics.md) check three of these too. The section below says how a
run counts such a finding once.

ForePass disables the other rules of dclint 3.1.0:

- `no-build-and-image` is off, because Compose allows both keys: it builds the
  image and tags it with the name.
- `require-quotes-in-ports` is off, because Compose reads an unquoted
  `22:22` as a port, as a test with Compose 5.8.1 showed.
- The rest are style rules, such as the order of keys and services.

## When two tools report one issue

ForePass runs each tool's check even when another tool checks the same issue,
so if one tool stops reporting an issue, another still does. The merged view of a run is in `summary.md`, the HTML report, and the agent brief. It counts such a finding once and names each tool that agreed, such as "compose, dclint". The
SARIF keeps each tool's finding. ForePass places each one at the same line for
this:

| Issue | Rules | Line |
|---|---|---|
| Two services on one host port | `compose.duplicate-published-port`, `dclint.no-duplicate-exported-ports` | The `ports:` key of the later service |
| Two services with one container name | `compose.duplicate-container-name`, `dclint.no-duplicate-container-names` | The last `container_name:` with the name |
| A port bound to every host address | `dclint.no-unbound-port-interfaces`, `kics.container-traffic-not-bound-to-host-interface` | The `ports:` key of the service |
| No resource limit | `compose.no-resource-limit`, `kics.memory-not-limited`, `kics.cpus-not-limited`, `kics.pids-limit-not-set` | The service |

An accepted risk or a suppression for one tool's finding covers the other
tool's finding of the same issue.

dclint compares the port numbers alone. ForePass checks each dclint duplicate
port against the file. Two services on different host addresses do not
conflict, so that finding becomes a note that says so. Two services in profiles
that share none conflict only when both profiles are on, so that finding is a
warning that says so. The Docker Compose port check reports such a pair the same
way.

Each tool also finds cases that the other misses. Compose reads the project
with its override files, so it finds a port that the base file and an override
file both publish. dclint and KICS read each file alone. So they still report an issue in a project that Compose rejected at an earlier error.

## The image

ForePass runs the official image, `zavoloklom/dclint` version 3.1.0, pinned by
its digest in `tools.lock`. The digest covers amd64 and arm64. dclint is MIT,
so it is class A. Version 3.1.0 was released on 24 July 2025, and the project
has had no release since. A scan never pulls an image, so pull it once
yourself:

```bash
docker pull zavoloklom/dclint@sha256:dd6e0faa9fa8856a643a1e55476077d555b8e9c946cc481f8fbee203662c3e77
```

The run is offline, on a scratch copy of the Compose files. It runs as the host user, not root. dclint reads only the settings that ForePass writes for the run.

## Settings and comments

dclint reads its settings from the first of these files at the target root:

- `package.json` with a `dclint` key
- `.dclintrc`, `.dclintrc.json`, `.dclintrc.yaml`, or `.dclintrc.yml`
- the same names under `.config/`, without the leading dot
- a file in JavaScript or TypeScript, such as `dclint.config.js`

ForePass reads the JSON and YAML forms as data, per
[the settings file rules](configuration.md):

- A rule that you enable runs, with the options that dclint 3.1.0 accepts for
  it, such as `quoteType` for `require-quotes-in-ports`. Its findings are in
  category 12, "Guide conformance".
- A higher level for a rule that ForePass runs is applied.
- More `prohibitedTags` for `service-image-require-explicit-tag` are added to
  the default tags, which are `latest`, `stable`, `edge`, `test`, `nightly`,
  `dev`, `beta`, `canary`, and `lts`.
- A rule disabled or lowered, a tag list without a default tag, `exclude`,
  and `quiet` hide findings, so ForePass drops them.

A settings file that has a setting that hides findings is a note of rule
`forepass.suppression-file`, which names what ForePass applied and what it
dropped. ForePass never runs a settings file in JavaScript or TypeScript, so
such a file is a note too.

dclint honors `# dclint disable`, `# dclint disable-file`, and
`# dclint disable-line` comments. It has no option to ignore them, so in the
modes `forepass` and `never` ForePass scans a copy without them. In every mode,
each one is a finding of rule `forepass.suppression-comment`. dclint reads the
words after the comment as rule names, so it has no place for a reason.

## Files that dclint cannot check

dclint checks a file only when it is valid YAML and its Compose schema of July
2025 accepts it. It reports any other file under the rules `invalid-yaml`,
`invalid-schema`, or `unknown-error`, and runs no rule on it. The
[Docker Compose runner](compose-docker-compose.md) reports the defect that
stops such a file, so ForePass does not report it twice. The dclint line of the
run names each file that dclint could not check. A test with Compose 5.8.1
keys of 2026, such as `models`, `provider`, and `use_api_socket`, found no key
that the schema rejects.

## Run it

```bash
forepass code <FOLDER>
```

dclint is part of the code track. Suppress a noisy rule in `forepass.toml`, or
accept a finding in the [accepted-risk register](accepted-risks.md).
