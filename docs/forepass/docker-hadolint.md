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

- A Dockerfile that does not do what it reads as, such as a second `CMD` that
  replaces the first, `COPY --from` a stage that does not exist, or a `RUN`
  with a pipe that loses a failure. These findings are in category 19, "Logic
  correctness".
- A supply-chain or build defect, such as an install with no pinned version, a
  base image with no tag, or a container that runs as root. These findings are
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

The runner reports each error and warning. It leaves out the levels "info" and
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
| `COPY` of several files to a destination that is not a folder, an `ENV` that reads a variable it defines, and `ONBUILD` of `FROM` or `ONBUILD` | DL3021, DL3044, DL3043 |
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
| T02-16, each other rule, such as a parse error, `CMD` in shell form, `apt` in place of `apt-get`, or a cache left in the image | The rest |

## The hadolint config of a target

A target can keep a config in `.hadolint.yaml` or `.hadolint.yml`. It can
ignore rules, lower their levels, and name trusted registries and required
labels. ForePass passes a config of its own, an empty one, so hadolint reads
no config from the target. A target's config is a note of rule
`forepass.suppression-file`, in category 12. To keep a finding out of the
failures, add it to the [accepted-risk register](accepted-risks.md).

So a target's trusted registries and required labels do not apply. These
settings add checks, DL3026 and the label rules. ForePass does not read them
yet, because the hadolint image holds no YAML reader that the runner can use.

## Suppression comments

hadolint honors `# hadolint ignore=DL3008` on the line before an instruction,
`# hadolint stage ignore=...` for a stage, and `# hadolint global ignore=...`
for the whole file. The setting `inline_suppressions` decides whether it
honors them. The default, `always`, honors them. The modes `forepass` and
`never` run hadolint with `--disable-ignore-pragma`, which turns off each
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
