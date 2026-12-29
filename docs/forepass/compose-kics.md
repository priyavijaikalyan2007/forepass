<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 3b0519cd-cc6b-4872-b7a3-1d1f982c3b50
Created: 2026
-->

<!-- AGENT: User documentation for the KICS Compose runner. -->

# Compose files with KICS

KICS checks the runtime posture of each service in a Docker Compose file. It
runs its 21 Docker Compose queries, which follow the CIS Docker Benchmark.
ForePass sorts them into three rows:

| Row | Category | Queries |
|---|---|---|
| T02-17, a setting that weakens isolation or exposes a service | 2 | A privileged container, a shared host namespace (`pid`, `ipc`, `network_mode`, `userns_mode`), or the Docker socket or a sensitive host folder in a volume. An added capability, no `cap_drop`, seccomp disabled, no `no-new-privileges`, no `security_opt`, or a cgroup parent. Shared mount propagation, a volume shared between services, a port bound to every host address, or a privileged port |
| T08-13, no resource limit | 8 | No memory, CPU, or process limit |
| T16-11, no health check, or an unusual retry count | 16 | No `healthcheck`, and an `on-failure` restart policy whose retry count is not 5, the CIS value |

Each rule is named `kics.<query>`, such as `kics.privileged-containers-enabled`.

The three resource limit queries read only some files. As their KICS source shows, the memory and CPU queries read only a file whose `version` key is 3 or higher. The processes query reads only a file whose `version` is below 3. A current Compose file
has no `version` key, so they do not run on it. The [Docker Compose runner](compose-docker-compose.md) also checks the limits of row T08-13. It reads the resolved project, with the override files applied, so every file gets the check.

## Levels

A query that finds an unsafe setting that is present, such as
`privileged: true`, keeps the KICS severity. HIGH is an error, MEDIUM a
warning, and LOW or INFO a note. A query that finds an absent setting, such as a service with no `healthcheck` or no `cap_drop`, is a note. It gives advice for every service, and does not show a defect of one. A test on an ordinary development file with two services gave six notes for absent settings. It also gave a note of severity INFO for a named volume, and one warning, for a port bound to every host address.

The privileged port query is a note too. KICS reports a port below 1024 on the
container side as well as the host side, unless the service drops
`NET_BIND_SERVICE`. A container that listens on port 80 inside, as the nginx
image does, is ordinary, and the result does not say which side matched.

To keep the KICS severity for both, set this in `forepass.toml`:

```toml
compose_hardening = "required"
```

The setting applies to the resource limit check of the Docker Compose runner
too, when `note_categories` omits 8, as
[the configuration](configuration.md) describes.

## Limits

KICS checks each file alone. An override file can set a health check or `cap_drop` for a service. That setting does not count for the base file, so the base file gets a note that the setting is absent. Under `compose_hardening = "required"`
such a note becomes a warning, so set the value in the base file.

KICS checks a file only when it reads it as a Compose file. An override file
with no `image` or `build` key is not one, nor is a file that is not valid
YAML. The KICS line of the run names each such file, and each file that a
`# kics-scan ignore` comment made KICS skip. The
[Docker Compose runner](compose-docker-compose.md) still checks each of them as
part of its project.

## What other runners check

The [Docker Compose runner](compose-docker-compose.md) rejects what Compose
rejects, finds two services on one host port, and finds a service without a
resource limit. [dclint](compose-dclint.md) finds a moving image tag, and a
port bound to every host address. When KICS and another runner report one
issue, the run counts it once, as
[the dclint page](compose-dclint.md#when-two-tools-report-one-issue) describes.

## The image

ForePass runs the official image, `checkmarx/kics` version 2.2.3, pinned by its
digest in `tools.lock`. The digest covers amd64 and arm64. KICS is Apache-2.0,
so it is class A. Version 2.2.3 was released on 4 December 2026. A scan never
pulls an image, so pull it once yourself:

```bash
docker pull checkmarx/kics@sha256:3a4b37f6dc3e76b0169130e670f439f6d58e3a297734ff9ce1ceac5430634120
```

The run is offline, on a scratch copy of the Compose files, as the host user,
not root. Secret scanning is off, because the secret runners cover it. No value
from a Compose file, such as an environment value, reaches a message. KICS
reads `.gitignore` to omit files by default, and ForePass disables that,
because the [scan scope](configuration.md) already decides which files run.

## Settings and comments

KICS reads `kics.config` from the folder it scans. Each of its settings either
hides results, such as `exclude-queries`, or sets the output, which ForePass
sets for itself. So ForePass applies none of it. The copy that KICS scans holds
only Compose files, so KICS never reads the target's file. A `kics.config`
that holds a hiding setting is a note of rule `forepass.suppression-file`.

KICS honors `# kics-scan` comments: `ignore`, `disable=<id>`, and
`enable=<id>` at the start of a file, and `ignore-line` and `ignore-block`
before a line or a block. It has no option to ignore them, so in the modes
`forepass` and `never` ForePass scans a copy without them. In every mode, each
one is a finding of rule `forepass.suppression-comment`. KICS reads only the
command, so it has no place for a reason.

## Run it

```bash
forepass code <FOLDER>
```

KICS is part of the code track. Suppress a noisy rule in `forepass.toml`, or
accept a finding in the [accepted-risk register](accepted-risks.md).
