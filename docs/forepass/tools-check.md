<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 966a0912-d9ee-465c-803b-e1f381b5fabd
Created: 2026
-->

<!-- AGENT: User documentation for `forepass tools check`, and the global settings tools_check_network and
github_login. -->

# Checking ForePass's own tools

ForePass pins each tool that it runs, by version and digest, in `tools.lock`.
A pin can go stale. A new advisory can name a pinned version, or a package can
leave its archive. `forepass tools check` reads public services about those
pins, and it reports each one that needs a look.

```sh
forepass tools check --out tools-report
```

The command starts no action. It never changes `tools.lock`, and it writes only
to the folder of `--out`. Without `--out`, it prints the report and writes no
file.

## What it checks

| Source | Host | What it checks |
|---|---|---|
| `ubuntu` | `api.launchpad.net` | Each package pin of the [test VM](test-vm.md), for arm64 and amd64 |

The option `--source ubuntu` reads that source alone. Repeat it to name more.

Launchpad is Ubuntu's own record of its archive. For each pin, it gives each
build that Ubuntu publishes, in each pocket, such as Updates or Security. The
report names two kinds of pin:

- A **replaced pin**, which Ubuntu no longer publishes in a pocket that the VM
  reads. The VM reads Release, Updates, Backports, and Security, but not
  Proposed. `forepass init` cannot create the VM until ForePass has a newer
  pin. The report names each build that Ubuntu publishes now.
- A **newer build**, which Ubuntu publishes in Updates or Security beside the
  pinned one. A build in Security fixes a vulnerability.

For example:

```text
- **the test VM's package uidmap** (replaced-pin): ForePass pins uidmap
  1:4.13+dfsg1-4ubuntu3.0. For arm64, amd64, Ubuntu noble publishes it in no
  pocket that the VM reads: Release, Updates, Backports, or Security. ...
```

ForePass compares versions in Debian's order, as `dpkg` does. A package can
have an older build in one pocket and a newer one in another. Only a newer
build counts.

## The network

The command contacts no service until you allow it. The global setting
`tools_check_network = true` allows it:

```toml
tools_check_network = true
```

The command sends only the names and versions of ForePass's own tools, such as
`uidmap`. It sends nothing about your code or your machine. Each request names
the client `forepass-tools-check`, and nothing more. Each source reads only its
own hosts, over HTTPS, and a redirect to another host stops the request.

Without the setting, the command says which hosts it would read, and it exits
with status 3.

## GitHub

Later sources of the command read GitHub's API, which allows about 60 calls an
hour with no token. The global setting `github_login` chooses how the command
calls it:

| Value | What it does |
|---|---|
| `"none"` | Sends no token. This is the default |
| `"token"` | Sends the token in the environment variable `FOREPASS_GITHUB_TOKEN` |
| `"current"` | Sends the token of the GitHub CLI's current login, from `gh auth token` |

ForePass sends a token only to `api.github.com`. It never stores or prints the
token.

## The report

With `--out`, the command writes two files:

- `tools-check.md`, the report for people.
- `tools-check.json`, the same items for tools.

A part that a source did not check, such as when a service did not answer, is
listed under "Not checked". It never counts as clean.

| Exit status | Meaning |
|---|---|
| 0 | Each part was checked, and nothing needs a look |
| 1 | Something needs a look, or the command failed, such as on a setting that is not valid. The message says which |
| 2 | A usage problem, or `forepass tools upgrade`, which is not built yet |
| 3 | Nothing needs a look, but some part was not checked |

## Settings

Only the global file may set these, since the command has no target. A
per-target `forepass.toml` that sets one fails.

| Setting | Values | Default |
|---|---|---|
| `tools_check_network` | `true` or `false` | `false` |
| `github_login` | `"none"`, `"token"`, or `"current"` | `"none"` |

The option `--global-config` names the global file. See
[Configuration](configuration.md).

## Limits

- The command checks the test VM's pins only, so far. Advisories for each tool,
  and the state of each tool's repository, are tracked by Feature #316.
