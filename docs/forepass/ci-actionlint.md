<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: e3ad16ee-5ee1-4c98-bb31-f20fda5595f3
Created: 2026
-->

<!-- AGENT: User documentation for the actionlint GitHub Actions workflow runner. -->

# GitHub Actions workflows with actionlint

actionlint checks GitHub Actions workflows. It reads what a workflow means, not
only its syntax. ForePass runs it to find a workflow that does not do what it
reads as. Examples are an `if:` that is always true, and a job that needs a job that does not exist. Other examples are a cron line that cannot match, and an input that an action does not have. These findings are in category 19, "Logic correctness".

actionlint also runs two tools on the scripts inside a workflow:

- ShellCheck, on each shell `run:` step. A ShellCheck result maps to a
  category in the same way as in a shell script, as
  [Shell scripts with ShellCheck](shell-shellcheck.md) describes.
- pyflakes, on each `run:` step whose shell is `python`.

ForePass runs actionlint from a self-built image, offline, over the target
mounted read-only.

## Build the image first

```bash
./containers/actionlint/build.sh
```

The Dockerfile builds on the Python base image that the Bandit image pins. It
downloads two release archives from GitHub and checks each one against a
pinned sha256:

- actionlint 1.7.12, MIT, released on 30 March 2026. The checksums come from
  the release's own checksums file.
- ShellCheck 0.12.0, the same archive as the ShellCheck image. So shell
  scripts and `run:` steps are checked by the same ShellCheck version.

It installs pyflakes 4.1.0 as a binary wheel pinned by hash.
Each tool is MIT or GPL-3.0, so each is class A. If the image is not built, the
runner skips with a hint, and the run continues.

## Which files it checks

The runner checks each file named `.yml` or `.yaml` directly in a
`.github/workflows` folder in the scan scope. GitHub runs only those files. A
target can hold more than one such folder, such as `apps/.github/workflows`
in a repository with several projects. The runner checks each project folder
on its own. A target with no workflow skips the runner, and `not-tested.md`
says so.

## How findings map

| Finding | Rule | Category |
|---|---|---|
| A workflow that does not do what it reads as. Examples are a syntax error, a wrong expression type, an `if:` that is constant, and a missing or cyclic `needs`. Others are a repeated matrix value or step ID, a bad glob or cron line, an unknown action input, and an unknown runner label | `actionlint.<kind>`, such as `actionlint.if-cond` | 19 |
| Untrusted input, such as a pull request title, placed into a script, which allows script injection | `actionlint.untrusted-input` | 1 |
| A password written into a workflow | `actionlint.credentials` | 1 |
| A deprecated workflow command, such as `::set-output` | `actionlint.deprecated-commands` | 6, row T06-09 |
| A Python name imported or assigned and never used | `actionlint.pyflakes-unused` | 6 |
| Any other pyflakes result, such as an undefined name | `actionlint.pyflakes` | 19 |
| A ShellCheck result | `shellcheck.SC<code>`, such as `shellcheck.SC2066` | As for a shell script |

Each finding is an error, except three kinds. A deprecated command and an unused Python name are warnings. In category 6, each is a note by default, as [Configuration](configuration.md) describes for the setting `note_categories`. A ShellCheck result keeps the ShellCheck level, and a result
at the level "info" or "style" is dropped, as the ShellCheck runner drops it.

actionlint omits seven ShellCheck checks on `run:` steps: SC1091,
SC2043, SC2050, SC2153, SC2154, SC2157, and SC2194. Its source gives the
reasons. It replaces each `${{ }}` expression with a placeholder before it
runs ShellCheck, so a test or a loop can look constant. A variable can come
from the `env:` section of the workflow. A sourced file can exist only on the
runner.

ForePass keeps that choice. The ShellCheck runner still checks shell
script files with each of these checks.

## The actionlint config of a target

A target can keep a config in `.github/actionlint.yaml` or
`.github/actionlint.yml`. It can hold three things:

- The labels of the target's self-hosted runners. Without them, actionlint
  reports each such label as unknown.
- The target's configuration variables, for the `vars` context.
- Ignore patterns that hide matching errors.

ForePass uses the first two, because they are facts about the target. It does
not use the ignore patterns, because they can hide a finding with no trace in
the workflow. A config with an ignore pattern is a note of rule
`forepass.suppression-file`, in category 12. To keep a finding out of the
failures, add it to the [accepted-risk register](accepted-risks.md).

ForePass reads the config itself, as data, with PyYAML. A config that does not
parse gives no labels or variables, and the runner's message in `summary.md`
says so. [Configuration](configuration.md) lists the settings that ForePass
applies for each tool.

## Suppression comments

actionlint has no suppression comment of its own. A ShellCheck directive inside
a `run:` step, such as `# shellcheck disable=SC2086`, works as in a shell
script. The setting `inline_suppressions` decides whether it applies. In the
modes `forepass` and `never`, the runner mounts a copy of each such workflow,
with each `disable=` removed, over the original. The copy is removed after the
scan, and the target does not change. In every mode, each directive is a
finding of rule `forepass.suppression-comment`.

## Run it

```bash
forepass code <FOLDER>
```

actionlint is part of the code track. Suppress a noisy rule in
`forepass.toml`, or accept a finding in the
[accepted-risk register](accepted-risks.md).
