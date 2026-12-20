<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 3ef56e4a-a88e-4ae5-b4fb-491b6213cf83
Created: 2026
-->

<!-- AGENT: User documentation for the hadolint Dockerfile runner. -->

# Dockerfiles with hadolint

hadolint checks Dockerfiles. ForePass runs it for two kinds of defect:

- A Dockerfile that does not do what it reads as. Examples are a second `CMD` that replaces the first, and `COPY --from` a stage that does not exist. Another is a `RUN` with a pipe that loses a failure. These findings are in category 19, "Logic
  correctness".
- A supply-chain or build defect. Examples are an install with no pinned version, a base image with no tag, and a container that runs as root. These findings are
  in category 2, "Supply chain and system security".

hadolint also runs ShellCheck on the shell code of each `RUN` instruction. A
ShellCheck result maps to a category as in a shell script, as
[Shell scripts with ShellCheck](shell-shellcheck.md) describes. hadolint builds
ShellCheck in as a library, so its ShellCheck version is its own, 0.11 or 0.12.

## The image

ForePass runs the official hadolint image, `hadolint/hadolint` version 2.16.1,
pinned by its digest in `tools.lock`. The digest covers both amd64 and arm64.
hadolint is GPL-3.0, so it is class A. Version 2.16.1 was released on
7 December 2026. The container runtime pulls the image by that digest on the
first run, so no other image can take its place. The image holds only the
hadolint binary.

To pull it before a run:

```bash
docker pull hadolint/hadolint@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d
```

## Which files it checks

The runner checks each file in the scan scope that is named `Dockerfile`,
`Dockerfile.<name>`, `<name>.dockerfile`, `Containerfile`, or
`Containerfile.<name>`, in any case. A target with no Dockerfile skips the
runner, and `not-tested.md` says so.

A Dockerfile that hadolint cannot parse is a finding of rule
`hadolint.DL1000`, and hadolint checks no more of it. The runner's message in
`summary.md` counts such files.

## How findings map

The runner reports each error and warning. It omits the levels "info" and
"style", as the ShellCheck runner does. A finding's rule takes the form
`hadolint.DL3008`. A hadolint error is an error, so a new one fails a run. A
hadolint warning is a warning.

`HADOLINT_LOGIC_RULES` in `src/tool/forepass/normalizer/categories.py` names
the 19 rules in category 19. Each rule and its level was read from the source
of release 2.16.1:

| Kind | Rules |
|---|---|
| An instruction out of place: before `FROM`, a relative `WORKDIR`, or a relative `COPY` with no `WORKDIR` | DL3061, DL3000, DL3045 |
| A second `CMD`, `ENTRYPOINT`, or `HEALTHCHECK`, which replaces the first | DL4003, DL4004, DL3012 |
| A stage name used twice or that is a reserved word, and `COPY --from` a stage that does not exist or is the current one | DL3024, DL3063, DL3022, DL3023 |
| `COPY` of several files to a destination that is not a folder. An `ENV` that reads a variable that it defines. `ONBUILD` of `FROM` or `ONBUILD` | DL3021, DL3044, DL3043 |
| A port outside 0 to 65535 | DL3011 |
| An install without `-y`, which waits for input and fails the build | DL3014, DL3030, DL3034, DL3038 |
| A `RUN` with a pipe and no `pipefail`, so a failure before the pipe is lost | DL4006 |

`MAINTAINER`, DL4000, is a deprecated instruction, in category 6, so it is a
note by default. Each other rule is in category 2:

| Taxonomy row | Rules |
|---|---|
| T02-04, an image with no tag or the tag `latest` | DL3006, DL3007 |
| T02-05, a container that runs as root | DL3002, DL3004 |
| T02-06, a secret in `ARG` or `ENV` | DL3064 |
| T02-13, an install or a download with no pinned version | DL3008, DL3013, DL3016, DL3018, DL3028, DL3033, DL3037, DL3041, DL3062, DL3068, DL3069 |
| T02-16, each other rule. Examples are a parse error, `CMD` in shell form, and `apt` in place of `apt-get`. Others are a cache that stays in the image, an untrusted registry, and a label | The rest |

## The hadolint config of a target

A target can keep a config in `.hadolint.yaml` or `.hadolint.yml` at its root.
It can add checks, and it can ignore rules or lower their levels. ForePass
passes a config of its own, so hadolint reads no config from the target. That
config keeps the settings of the target's config that add checks:

- `trustedRegistries`, the registries that a `FROM` image may come from. An
  image from another registry is a finding of rule `hadolint.DL3026`.
- `label-schema` and `strict-labels`, the labels that each image must have, and
  their formats. A missing or malformed label is a finding of a label rule,
  DL3048 to DL3058.
- `override.error`, the rules raised to an error.

ForePass drops `ignored`, the other levels of `override`, which can lower a
level, `failure-threshold`, and `no-fail`, because each one can hide a
finding. A config that holds one of them is a note of rule
`forepass.suppression-file`, in category 12, which names what ForePass applied
and what it dropped. To keep a finding out of the failures, add it to the
[accepted-risk register](accepted-risks.md). The runner's message in
`summary.md` names the settings that it used.

hadolint rejects a whole config that holds a value that it does not know. An example is a label type other than `email`, `hash`, `text`, `rfc3339`, `semver`, `spdx`, or `url`. ForePass drops such a value. If hadolint still rejects the config, the
runner scans again without the target's settings, and its message says so. A
missing label, DL3049, and an extra label, DL3050, are at the level "info", so
they show only when `override.error` lists them.

## Suppression comments

hadolint honors `# hadolint ignore=DL3008` on the line before an instruction,
`# hadolint stage ignore=...` for a stage, and `# hadolint global ignore=...`
for the whole file. The setting `inline_suppressions` decides whether it
honors them. The default, `always`, honors them. The modes `forepass` and
`never` run hadolint with `--disable-ignore-pragma`, which disables each
one. In every mode, each comment is a finding of rule
`forepass.suppression-comment`. hadolint allows text after the rule list only
as a second comment, so a reason is the text after a second `#`:

```dockerfile
# hadolint ignore=DL3008 # the base image digest fixes the package versions
RUN apt-get update && apt-get install -y curl
```

## Run it

```bash
forepass code <FOLDER>
```

hadolint is part of the code track. Suppress a noisy rule in
`forepass.toml`, or accept a finding in the
[accepted-risk register](accepted-risks.md).
