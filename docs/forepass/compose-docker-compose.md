<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 1cea6b86-d623-45ae-b220-a2a8ed2bd724
Created: 2026
-->

<!-- AGENT: User documentation for the Docker Compose runner. -->

# Compose files with Docker Compose

ForePass runs `docker compose config` on each Compose project of the target.
It reads a project the way `docker compose up` does, so it finds what Compose
would reject when you start the project:

| Rule | What it finds |
|---|---|
| `compose.undefined-service` | A `depends_on` entry that names no service |
| `compose.undefined-network`, `compose.undefined-volume`, `compose.undefined-secret`, `compose.undefined-config` | A reference to a network, volume, secret, or config that the file does not declare |
| `compose.unknown-key` | A key that Compose does not know, such as `enviroment` |
| `compose.duplicate-key` | A key given twice in one mapping, where the second hides the first |
| `compose.duplicate-container-name` | Two services with the same `container_name` |
| `compose.invalid-value` | A value of the wrong type, such as `interval: 10` in place of `"10s"` |
| `compose.yaml-syntax` | A file that is not valid YAML |
| `compose.invalid-project` | Any other error that stops Compose |
| `compose.unset-variable` | A variable with no value and no default, such as `${TAG}`, which becomes an empty string. A warning |

ForePass then checks the resolved project for two services that publish the
same host port, rule `compose.duplicate-published-port`. Compose accepts
such a file, but the second service fails to start. Two bindings conflict when
they share the port and the protocol and their host addresses overlap. A port
with no host address listens on every address, `0.0.0.0` on every IPv4
address, and `::` on every IPv6 address. Services in profiles that share none,
such as `debug` and `prod`, conflict only when the user turns on both, so such
a pair is a warning that names the profiles.

ForePass also checks each service of the resolved project for a memory, CPU,
and process limit, rule `compose.no-resource-limit`, for row T08-13. A limit
counts whether it is `mem_limit`, `cpus`, and `pids_limit` on the service, or
`deploy.resources.limits`, and whether the base file or an override file sets
it. A service without one is a note in category 8, per decisions D33 and D39.
It is a warning only when `compose_hardening = "required"` and
`note_categories` leaves out 8. The finding points at the service in the base
file. KICS has queries for limits too, but they read only a file with the
obsolete `version` key. When both report a service, the run counts it once.

dclint also finds two services on one host port and two services with one
container name, each in one file. When dclint and this runner report the same
issue, the run counts it once and names both tools, as
[the dclint page](compose-dclint.md#when-two-tools-report-one-issue) describes.

Each other finding is in category 19, "Logic correctness". Compose stops at the
first error of a project, so a project gives at most one error a run. Fix it
and run again to see the next one.

## The projects

A Compose file is a file named `compose.yaml`, `compose.yml`,
`docker-compose.yaml`, or `docker-compose.yml`, or one of these names with a
part before the extension, such as `compose.prod.yaml`. ForePass groups them
into projects, the way you run them:

- In a folder with a default file, Compose's own discovery reads it, and adds
  `compose.override.yaml` when it is there.
- Each other file in that folder, such as `compose.prod.yaml`, is read with
  the default file before it, as `docker compose -f compose.yaml -f
  compose.prod.yaml` reads it.
- A file in a folder without a default file is read alone.

Every profile is on, so a service in a profile is checked too. Compose fills in
variables from the folder's `.env` file, as it does at start. It does not read
the files of `env_file`, which are often ignored by git and missing from a
checkout. ForePass masks each value in a message that has the shape of a key
or a token.

## The image

ForePass builds the image itself from `containers/compose/Dockerfile`. The
build downloads the Docker Compose v5.8.1 release binary from GitHub and checks
it against the sha256 that the release publishes beside it. Docker Compose is
Apache-2.0, so it is class A. Version 5.8.1 was released on 27 November 2026.

```bash
containers/compose/build.sh
```

The run is offline, in a container with a read-only file system, as a user
that is not root. `docker compose config` needs no Docker daemon, so no
Docker socket is mounted.

## Run it

```bash
forepass code <FOLDER>
```

Docker Compose is part of the code track. Suppress a noisy rule in
`forepass.toml`, or accept a finding in the
[accepted-risk register](accepted-risks.md).
