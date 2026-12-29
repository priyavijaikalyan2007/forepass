<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d8d8b590-2fd8-4c77-94ad-96689daff7b3
Created: 2026
-->

<!-- AGENT: User documentation for the Ruff Python logic runner. -->

# Logic rules for Python with Ruff

Ruff checks Python source. ForePass runs it for taxonomy row T19-01: a likely logic defect that a code pattern shows. Examples are a comparison of a value with itself, and an `is` test against a literal. Another is a closure that does not bind its loop variable.

Each finding is in category 19, "Logic correctness". Bandit still
covers the Python security rules. ForePass runs Ruff from a self-built image,
offline, over the target mounted read-only.

## Build the image first

```bash
./containers/ruff/build.sh
```

The Dockerfile builds on the Python base image that the Bandit image pins, and
it installs Ruff 0.17.6 from a binary wheel only. Ruff is MIT, so it is class A.
Version 0.17.6 was released on 19 November 2026. If the image is not built, the
runner skips with a hint, and the run continues.

## How it runs

The runner selects 129 stable Ruff rules. Each was listed from
`ruff rule --all` in the pinned image, and `LOGIC_RULES` in
`src/tool/forepass/runners/code_security/ruff.py` names them.

| Source | Defects |
|---|---|
| Pyflakes (`F`) | A format string that does not match its arguments, and a repeated dictionary key. An `if` or an `assert` on a tuple, which is always true. An `is` test on a literal, a `break` outside a loop, and an undefined name |
| flake8-bugbear (`B`) | A mutable default argument, `++x`, and a `return` in `finally`. A useless comparison or expression. A closure that does not bind its loop variable, and a duplicate set item |
| flake8-pie (`PIE`) | A class field or an enum value that repeats |
| Pylint (`PLE`, `PLW`, `PLR`) | A special method that returns the wrong type, and a logging call with the wrong arguments. A comparison with itself, a NaN test with `==`, and a self-assignment. An exception that is built and never raised |
| Ruff (`RUF`) | A mutable dataclass default, and a `print` or an assignment inside an `assert`. A test on an empty collection, and a file mode that is not octal, such as `644` |
| flake8-2020 (`YTT`) | A version test that breaks on a later Python version, such as `sys.version[:3]` |

A finding's rule takes the prefix `ruff.`, such as `ruff.F632`, because a
Ruff code can look like a Bandit test. A Pyflakes rule is an error, so a new
finding of one fails a run. Pyflakes is Ruff's own default set. Each other rule
is a warning.

Ruff reads a `pyproject.toml`, a `ruff.toml`, or a `.ruff.toml` in each
folder, and the nearest one applies to each file. ForePass mounts a file of its own over each one. That file keeps only the Python version that the folder declares: its `target-version`, or the lower bound of its `requires-python`. So
Ruff checks each folder for that version.

Syntax that the version does not have is a finding of rule `ruff.unsupported-syntax`, in row T19-02. An example is a `match` statement in a project that allows Python 3.9. It is an error,
because the code does not run on a version the project says it supports.

ForePass's file drops each setting that hides findings, such as `ignore` or
`per-file-ignores`, so a target cannot disable a rule. A file that holds one
is a category 12 note, as [Configuration](configuration.md) describes. A file
that does not parse gets an empty file of ForePass's own, so Ruff still runs.

A config file can be a link to another file in the target. ForePass then mounts its file over the file that the link points to, so the link hides nothing.
The rules that ForePass selects on the command line apply in every folder.
ForePass decides the scan scope, so Ruff does not read `.gitignore` itself.

A file that Ruff cannot parse is not checked. The runner's message in
`summary.md` counts such files.

## Suppression comments

Ruff honors `# noqa`, `# noqa: F632`, the file-level `# ruff: noqa` and
`# flake8: noqa`, `# ruff: ignore[F632]`, and the range comment
`# ruff: disable[F632]`. The setting `inline_suppressions` decides whether
Ruff honors them. The default, `always`, honors them. The modes `forepass`
and `never` run Ruff with `--ignore-noqa`, which disables every one of these
comments. In every mode, each comment is a finding of rule
`forepass.suppression-comment`. A reason is any word after the rule codes:

```python
import plugin  # noqa: F401 the import registers the plugin
```

## Run it

```bash
forepass code <FOLDER>
```

Ruff is part of the code track. Suppress a noisy rule in `forepass.toml`, or
accept a finding in the [accepted-risk register](accepted-risks.md).

## When the check does not complete

Ruff writes a JSON list even when it finds nothing. Any other output, or none,
means that its check did not complete, so the run exits with status 3.
