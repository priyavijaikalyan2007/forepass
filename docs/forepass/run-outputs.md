<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: fb7b9d03-0bc6-4930-afee-9e7193a2db50
Created: 2026
-->

<!-- AGENT: User documentation for the files that each ForePass run writes. -->

# Run outputs

Each run writes one folder, `run-<TIME>`, inside the output folder. The default
output folder is `.forepass/history` inside the target. The option `--out`
names another folder.

| File | Reader | Content |
|---|---|---|
| `findings.sarif` | Tools | All findings in one SARIF file, with fingerprints and the baseline state of each finding |
| `summary.md` | People | Counts, the findings by state, the active suppressions, and the status of each runner |
| `agent-brief.md` | Coding agents | Findings grouped by fix, each with file, line, rule, and a suggested remedy |
| `not-tested.md` | People and testers | The runners that did not run, with the reason |
| `diff.md` | People | The change from the baseline |
| `report.html` | People | A self-contained HTML view of the run |
| `run.json` | Tools and auditors | The run record. The next section describes it |

## The run record

ForePass writes `run.json` last. It holds no finding text, so no secret that a
runner reported can reach it.

| Field | Content |
|---|---|
| `schema` | The record format, `forepass-run/1` |
| `run_id` | The name of the run folder |
| `started_at` | The start time of the run, in Coordinated Universal Time |
| `forepass_version` | The ForePass version that made the run |
| `target.path` | The resolved path of the target folder |
| `target.git` | The commit and the branch of the target, or null when the target is not a Git repository. The branch is null for a detached head. The commit is null for a branch with no commit yet |
| `tools` | Each pinned tool from `tools.lock`: its identifier, version, digest, license class, and source |
| `packages` | The packages that the run installed. The list is empty today, because no runner installs a package |
| `models` | The language models that the run used. The list is empty today, because no runner uses a model |
| `runners` | The status of each runner: `RAN`, `SKIPPED`, or `FAILED` |
| `outputs` | A sha256 hash of each other file in the run folder, by its path in the folder |

ForePass reads the Git data of the target as files. It runs no Git command, and
it changes nothing in the target.

## Check a run

An auditor can confirm that the files of a run did not change after the run.
Compute the sha256 hash of each file and compare it with its entry in
`outputs`. For example:

```bash
cd .forepass/history/run-20261216T093000Z
shasum -a 256 summary.md
```

A hash in `run.json` proves only that a file matches the record. A person who
can change a file can also change `run.json`. Keep a copy of `run.json` in a
place that the person who runs the scan cannot change, when the audit needs that
proof.
