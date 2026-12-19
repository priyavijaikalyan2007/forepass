<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: ddef682a-2fcc-4a33-8cc3-a944eddb2608
Created: 2026
-->

<!-- AGENT: User documentation for the Dependabot coverage check. -->

# Dependabot coverage

Dependabot opens update pull requests only for the folders that an entry of
`.github/dependabot.yml` names. A manifest in another folder gets no update,
so its dependencies can fall behind without notice. This happens when a
project adds a module or an image after it wrote its Dependabot file. The
check runs inside ForePass, when the target has a Dependabot file.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `dependabot-coverage.unwatched-folder` | A folder with a manifest of an ecosystem that the file updates, which no entry of that ecosystem watches | Warning | 2, row T02-20 |
| `dependabot-coverage.unwatched-ecosystem` | An ecosystem with manifests in the target and no entry in the file | Note | 2, row T02-20 |

A project can update an ecosystem another way, such as with Renovate or by
hand. So an ecosystem with no entry is one note, at the `updates` key of the
Dependabot file, and not one finding for each folder.

## Ecosystems

The check covers three ecosystems. For each, it follows Dependabot's own file
fetcher:

| Ecosystem | What an entry for a folder watches |
|---|---|
| `maven` | The folder's `pom.xml`, each module that it lists, also in a profile, and each parent pom that `<relativePath>` names. It follows each module and parent in turn |
| `docker` | Each file in the folder whose name holds `dockerfile` or `containerfile`, in any case. Dependabot does not read subfolders |
| `github-actions` | The workflows in `.github/workflows`, when an entry names the root folder, `/` |

Issue #464 adds more ecosystems.

## Entries

An entry names its folders with `directory` or `directories`. A leading or
trailing `/` does not matter. `directories` takes globs:

| Glob | Matches |
|---|---|
| `/services/*` | Each folder one level under `services` |
| `/services/**` | `services` and each folder under it |
| `/**` | Each folder |

An entry's `exclude-paths` leaves files and folders out on purpose. They are
relative to the entry's folder. The check does not report a manifest that an
entry leaves out.

## Where the finding lands

The finding lands in the first manifest of the folder:

- in a `pom.xml`, on the `<project>` line. A comment can sit between the XML
  declaration and that line.
- in a Dockerfile or a workflow, on the first line that is not blank and not a
  comment

## Comments

Put a [ForePass comment](configuration.md#the-forepass-comment) on the line
above the finding. In a `pom.xml`, the words after the rule are the reason:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!-- forepass:ignore dependabot-coverage.unwatched-folder this sample module is never deployed -->
<project xmlns="http://maven.apache.org/POM/4.0.0">
```

To leave a folder out for Dependabot too, use `exclude-paths` in the entry.

## What it does not check

- An ecosystem other than the three above
- A folder that only a `target-branch` entry watches. The check reads each
  entry as if it watched the default branch.
- Renovate's settings

## Run it

```bash
forepass code <FOLDER>
```
