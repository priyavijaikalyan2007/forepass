<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 348864af-cfb1-4afe-a00e-10bb063a737b
Created: 2026
-->

<!-- AGENT: User documentation for the ShellCheck shell script runner. -->

# Shell scripts with ShellCheck

ShellCheck checks shell scripts. ForePass runs it for two taxonomy rows:

- Row T19-01, a likely logic defect. Examples are a test that is always true, `||` where `&&` was meant, and a loop that runs only once. These findings are in
  category 19, "Logic correctness".
- Row T02-15, each other defect that ShellCheck reports as an error or a warning. Examples are a syntax error, `rm -rf "$dir/"*` on a variable that can be empty, and a `cd` with no check. These findings are in category 2.

ForePass runs ShellCheck from a self-built image, offline, on a copy of the
target's scripts.

## Build the image first

```bash
./containers/shellcheck/build.sh
```

The Dockerfile builds on the Python base image that the Bandit image pins. It
downloads the ShellCheck v0.12.0 release archive from GitHub and checks it
against a pinned sha256, since the release has no checksum file. ShellCheck is
GPL-3.0, so it is class A. Version 0.12.0 was released on 3 December 2026. If
the image is not built, the runner skips with a hint, and the run continues.

## Which files it checks

ShellCheck checks only the files that it is given. The runner finds each shell
script in the scan scope:

- Each file whose name ends in `.sh`, `.bash`, or `.bats`.
- Each other file whose first line is a shebang for `sh`, `bash`, `dash`,
  `ksh`, `busybox`, or `bats`, such as `#!/usr/bin/env bash`.

A script whose shebang names another shell, such as zsh, is not checked,
because ShellCheck does not support it. The runner's message in `summary.md`
counts such scripts. A target with no shell script skips the runner, and
`not-tested.md` says so.

## How it runs

The runner reports each error and each warning. It omits the levels "info" and "style". The noise run of research step 4 found that each false finding was at one of those levels.

`SHELLCHECK_LOGIC_RULES` in `src/tool/forepass/normalizer/categories.py` names
the 197 checks in category 19. Each code and its level was read from the source
of the pinned release. They are 185 of the 238 checks in ShellCheck's analyzer
that can be an error or a warning, and 12 parser checks:

| Kind | Examples |
|---|---|
| A constant test | `[ name = admin ]` with a missing `$`, `[ 0 ]`, which is true, and `[ -n $var ]`, which is true when the variable is empty |
| A wrong operator | `[ a ] \|\| [ b ]` that is always true, `&` or `\|` where `&&` or `\|\|` was meant, and `=~` with a glob |
| A loop | A quoted list that runs once, and a nested loop that overrides the index of its parent |
| A command misread | `x = 5`, which runs `x`, `cp` with no destination, a function called before its definition, and `$10`, which is `$1` then `0` |
| A value read at the wrong time | A `trap` or an `alias` in double quotes, which expands at once, and `$?` that reads the status of the wrong command |
| A status out of range | `exit 300` or `return 256`, which wrap |
| A pipeline that loses a status | `echo "$x" \| grep -q y` under `pipefail`, which can fail when `grep` stops reading early |

Three analyzer checks fit other rows. An unused variable, `SC2034`, is dead
code, row T06-04, in category 6. So it is a note by default, as
[Configuration](configuration.md) describes for the setting `note_categories`.
A Bats `!` that never fails its test, `SC2314` and `SC2315`, is a test with no
assertion, row T10-01, in category 10.

The other 50 analyzer errors and warnings, the other parser checks, and the
portability checks for `sh` are in category 2, row T02-15. They cover quoting,
portability, and unsafe commands.

A finding's rule takes the prefix `shellcheck.`, such as
`shellcheck.SC2050`. A ShellCheck error is an error, so a new finding of one
fails a run. A ShellCheck warning is a warning.

ShellCheck reads a `.shellcheckrc` or `shellcheckrc` from the folder of each
script and from each folder above it, and the nearest one applies. ForePass copies each such file of the target beside the scripts that it checks. The copy keeps only the settings that describe the scripts or add checks: `shell`, `source-path`, `external-sources`, `enable`, and `extended-analysis=full`. It
drops `disable`, in every mode, so a target cannot turn a check off. An rc
file with `disable` is a category 12 note, as [Configuration](configuration.md)
describes. The runner's message in `summary.md` names the rc files it used.

ShellCheck stops at a syntax error that it cannot recover from, so it checks
the rest of that script only in part. The syntax error is a finding, and the
runner's message in `summary.md` counts such scripts.

## Suppression comments

ShellCheck honors a directive such as `# shellcheck disable=SC2086`, on the
line above a command or at the top of a script. The setting
`inline_suppressions` decides whether ShellCheck honors it. The default,
`always`, honors it.

ShellCheck has no option to ignore its own directives. So the runner always
scans a copy of the scripts, inside the run folder. In the modes `forepass`
and `never`, it removes each `disable=` from the copy and keeps each line in
place. Other keys, such as `shell=` and `source=`, stay. The copy is removed
after the scan, and the target does not change.

In every mode, each directive with `disable=` is a finding of rule
`forepass.suppression-comment`. ShellCheck allows text after a directive only
as a second comment, so a reason is the text after a second `#`:

```bash
# shellcheck disable=SC2086 # the flags are meant to split into words
$CC $CFLAGS main.c
```

## Run it

```bash
forepass code <FOLDER>
```

ShellCheck is part of the code track. Suppress a noisy rule in
`forepass.toml`, or accept a finding in the
[accepted-risk register](accepted-risks.md).
