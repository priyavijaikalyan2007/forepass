<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: ForePass
File GUID: bfb1dcc2-375c-4f3e-8a2c-fb77ef22e4f0
Created: 2026
-->

<!-- AGENT: Codex starts incremental ForePass reviews here. Keep the original reports unchanged. -->

# ForePass review tracker

Reviewed through `cbb421f9a2821508ab980ecc37b7b9286ba902a4` on `main`.

The last implementation review covered `f6fcadf`. The next two commits documented the SpotBugs warning policy and recorded the review.
The checkpoint excludes uncommitted work, including the Java build and Error Prone changes present on 21 December 2026.

## Next review

1. Read this tracker and check `git status --short`. Keep local edits outside the committed checkpoint.
2. Run the commands below from the repository root. Save the printed end commit for this review.
3. Match changed files and reported fixes to the open items below. Read only the relevant report sections.
4. Verify those fixes and review new changes against the affected requirements, callers, and tests.
5. Update the affected rows and append a review log entry. Keep unchanged findings and evidence intact.
6. Advance the checkpoint only through the last fully reviewed commit. Leave later commits for the next review.

```sh
base=$(awk -F'`' '/^Reviewed through / {print $2; exit}' review/README.md)
end=$(git rev-parse HEAD)
printf 'Review %s..%s\n' "$base" "$end"
git merge-base --is-ancestor "$base" "$end" &&
  git log --reverse --oneline "$base..$end" &&
  git diff --stat "$base" "$end"
```

If the ancestry check fails, identify the common history and compare the affected commits before moving the checkpoint.
For a partial review or a review of fixes alone, log the exact scope and any pending changes.
Skip commits that only record reviews. Include changes to requirements, documentation, dependencies, and tests when they change expected behavior.
If no relevant change or fix needs review, stop. Repeat a full review only on request.

## Finding status

Each ID uses the report date, daily sequence, and section number. Letters separate checks that can close independently.
An open item needs verification. It may already have a proposed fix.

When Claude reports a fix, mark the row **Pending** and record the proposed commit.
Mark it **Verified** only after checking the original case and a control at the recorded revision.
Record the fix commit, tested commit, test name or command, and result in the review log. Link the row to that entry.

If a check fails or a regression returns, mark the same row **Open** and record the evidence.
For a user decision that supersedes a finding, mark it **Superseded** and cite the decision.
Keep partial fixes open and list what remains. Do not close related rows automatically.

For a new defect, create a report under `review/` and add a row here.
Use `findings-YYYYMMDDTHHMMSS-NNNN.md` in local time. Increase the timestamp and use the next four-digit sequence for that day, starting at `0001`.
Keep follow-up evidence under the original ID. Avoid duplicate reports.

### [Run comparison and history](findings-20261221T150104-0001.md)

| ID | Priority | Condition to verify | Status and evidence |
|---|---|---|---|
| 20261221-0001.1 | High | A failed or skipped check cannot count as a repair. | Pending. Fixed by `d31f1f0`, `b2ff5f3`, `1a0b547`, and `f8ede83` (#470). At `7fd39b3` a failed or skipped runner gives zero fixed in both comparisons, and the next clean run counts the fix. The exit status for an incomplete check is #503. |
| 20261221-0001.2 | High | Each target uses only its own history. | Open. Reproduced at `7fd39b3` on 29 December 2026. #504. Claude, 29 December 2026: Pending, fixed by `5ff88a3`. The identity is the origin remote and the path in the repository, or the resolved folder. `test_each_target_takes_its_baseline_only_from_its_own_runs` runs A, B, then A. `run.json` names the chosen baseline. |
| 20261221-0001.3 | High | Both comparisons agree after scope changes. | Open. Reproduced at `7fd39b3`. #505. Claude, 29 December 2026: Pending, fixed by `280a085`. Both call `run_comparison.compare_runs`. `test_run_parity.py` scans twice and runs `forepass diff`, for an exclusion, an entry, a comment, a skipped runner, and a slice. Each gives the same `diff.md` and no fix. |
| 20261221-0001.4 | Medium | Valid run IDs resolve and invalid baselines produce an explicit error. | Open. Reproduced at `7fd39b3`. #506. Claude, 29 December 2026: Pending, fixed by `f0d37e9`. A run identifier, a run folder, and a findings file give one comparison. A missing file, half of a JSON file, `{}`, and an unknown run identifier stop the run before it makes its folder. |
| 20261221-0001.5 | Medium | Selection uses the latest completed run, including suffixes 9 and 10. | Open. Reproduced at `7fd39b3`, both the suffix and the unfinished folder. #504. Claude, 29 December 2026: Pending, fixed by `5ff88a3`. The suffix sorts as a number. A folder with no whole `run.json`, or one that says it did not finish, is skipped. |

### [Suppressions and accepted risks](findings-20261221T150155-0002.md)

| ID | Priority | Condition to verify | Status and evidence |
|---|---|---|---|
| 20261221-0002.1 | High | Invalid fields cannot widen a suppression. | Open. Reproduced at `7fd39b3`. #507. Claude, 29 December 2026: Pending, fixed by `0dbf14b`. An unknown field, a wrong type, an empty list of paths, or an entry with no rule stops the load at each layer. The error names the file, the entry, and the field. `version` and `message` now narrow an entry. |
| 20261221-0002.2 | High | An acceptance covers only the intended issue. | Open. Reproduced at `7fd39b3` in both tool orders. #508. Claude, 29 December 2026: Pending, fixed by `96c1005`. An acceptance pairs with a twin's result by occurrence, so the extra dclint result stays active and fails a first scan, in both tool orders. |
| 20261221-0002.3 | Medium | Configuration cannot erase the record of a suppression comment. | Open. Reproduced at `7fd39b3` in all three modes. #507. Claude, 29 December 2026: Pending, fixed by `0dbf14b`. No entry removes `forepass.suppression-comment` or `forepass.suppression-file`, in each mode, under a named rule and `"*"`. |
| 20261221-0002.4 | Medium | New configuration suppressions appear in the summary and diff. | Open. Reproduced at `7fd39b3`. #505. Claude, 29 December 2026: Pending, fixed by `280a085`. Each new entry shows once with its source and scope, in the summary and both diffs, with zero and one match. A third run shows none. A baseline with no record says that it cannot tell. |
| 20261221-0002.5 | Medium | Expiry and removal appear in the diff. | Open. Exit policy needs a decision. Claude, 29 December 2026: reproduced at `7fd39b3`. The user chose that an expired acceptance of a high finding fails each run. #508. Claude, 29 December 2026: Pending, fixed by `96c1005`. An expired acceptance fails each run until it is fixed or accepted again. A removed one fails the run where it ended. `diff.md` lists both under "Acceptance ended". |
| 20261221-0002.6 | Medium | Reports count merged repairs and register entries consistently. | Open. Reproduced at `7fd39b3`: one merged issue is new, and two are fixed when both tools return clean. #505. Claude, 29 December 2026: Pending, fixed by `280a085`. A twin pair is one new and one fixed issue in the summary and `report.html`, and `diff.sarif` keeps both results. A shared acceptance is one new register entry in both comparisons. |

### [PMD and Java](findings-20261221T150253-0003.md)

| ID | Priority | Condition to verify | Status and evidence |
|---|---|---|---|
| 20261221-0003.1 | High | Unrelated methods cannot hide an unclosed stream. | Open. The setting is unchanged at `7fd39b3`. #509. Claude, 29 December 2026: Pending, fixed by `ff1388a`. PMD matches a close target by name alone, so CloseResource runs twice, and only `CloseResourceExecutor` counts a shutdown, for `ExecutorService`. The PMD image test holds the four cases and `shutdownNow()`. Claude, 29 December 2026: `e80da67` keeps PMD's own allowed types, and makes `PMD.CloseResource` hide a pool finding of the second check. Claude, 29 December 2026: `4bd3443` gives each subtype of `ExecutorService` to the second check alone. A probe rule reports each pool variable's place. Claude, 29 December 2026: `01b8213` gives a reassigned pool one finding. |
| 20261221-0003.2 | Medium | Java annotation detection agrees with PMD. | Open. Reproduced at `7fd39b3`. #509. Claude, 29 December 2026: Pending, fixed by `ff1388a`. The scan reads comments and strings across lines. The image test runs the fixture through PMD and the scan in each mode, and each gives one annotation and neither example. Claude, 29 December 2026: `e80da67` runs the suppression runner in each mode, with a real trailing `// NOPMD` as a control. |
| 20261221-0003.3 | High | An unparsed file cannot count as repaired. | Open, in part. Since #470 an unparsed file is not fixed. At `7fd39b3` no report names the unchecked files. #503. Claude, 29 December 2026: Pending, fixed by `f41ff64`. `not-tested.md`, `report.html`, and `run.json` name each unchecked file and unit. |

### [Repository-wide review](findings-20261221T222155-0004.md)

These six sections include related findings, proposed controls, and release prerequisites. Each row tracks one outcome.

| ID | Priority | Condition to verify | Status and evidence |
|---|---|---|---|
| 20261221-0004.1 | High | Runners distinguish clean, malformed, partial, and failed results. | Open. Check 0001.1 and 0003.3 separately. Claude, 29 December 2026: reproduced at `7fd39b3` for at least eight runners. The user chose exit status 3 for an incomplete required check. #503. Claude, 29 December 2026: Pending, fixed by `f41ff64`. `test_runner_outputs.py` runs `{` and empty output through each runner, with and without the network grants. |
| 20261221-0004.2a | High | Containers use a nonroot identity and an init process. | Open. Unchanged at `7fd39b3`. #510. Claude, 29 December 2026: Pending, fixed by `ff4460b` and `7fd5998`. Each container starts with `--init`, and ForePass refuses to run as root, before it builds any command. Each container runs as the host user, and plpgsql_check runs as the image's user postgres, which is 999:999. The test VM's probe has `--init` too. The probe's own containers in the VM run as root, as ADDITIONAL.md records. |
| 20261221-0004.2b | High | Only explicit, valid network grants allow access. | Open. Unchanged at `7fd39b3`. The user chose documented modes only. #511. Claude, 29 December 2026: Pending, fixed by `91c881a`. Each grant takes only its documented modes and `"none"`, at load and before a command. |
| 20261221-0004.2c | High | Missing images cannot trigger an unapproved pull. | Open. Unchanged at `7fd39b3`. #512. Claude, 29 December 2026: Pending, fixed by `406b2da` and `361e865`. Every run passes `--pull never`, and a guard inspects each image before the first container. A missing image skips its check, so the run exits 3, and the message says how to pull or build the image. |
| 20261221-0004.2d | High | Run records identify images actually used. | Open. Unchanged at `7fd39b3`. #512. Claude, 29 December 2026: Pending, fixed by `406b2da` and `7fd5998`. `run.json` lists each image that ran, with its local ID and each stage that started it. The images that a target's own tests pull in the test VM are named in PIT's and Jazzer's notes. |
| 20261221-0004.2e | High | Image preparation verifies dependency ages and records exceptions. | Pending. Fixed by Feature #319 in `74ef965`. Claude, 30 December 2026: each Python image pins every package by hash, and pip checks each one with `--uploaded-prior-to P7D`. No exception is in force, and a test keeps the lapsed Temurin digest out. Claude, 30 December 2026, later: `28ee789` locks each Node image's packages, and `ed81fb3` pins each Ubuntu package that apt adds, with Launchpad's publish time. The user approved one exception that day, curl 8.5.0-2ubuntu10.18, a security fix. It is written above each of its pins, and a test accepts a younger pin only with such an approval. `124f3b9` stops a run from using an image that lags its folder (#520). |
| 20261221-0004.3 | High | Private diagnostic values stay out of reports and logs. | Open. Reproduced at `7fd39b3`. #513. Claude, 29 December 2026: Pending, fixed by `f41ff64`. A marker in each runner's output and in the Java build logs reaches no file of the run. |
| 20261221-0004.4a | Medium | The agent brief distinguishes affected items and gives remedies. | Open. #514. Claude, 29 December 2026: Pending, fixed by `edd3f53` and `361e865`. Each item quotes the tool's message, so two issues at one line read apart. Each rule that ForePass writes has its own fix, and another tool's rule gets its category's fix and its page. |
| 20261221-0004.4b | Medium | Reports identify unexamined scope and partial coverage. | Pending. Fixed by #305 and #517 in `e8e3852` and `5581d3e`. At `7fd39b3` no report names a runner's unchecked files. #503. Claude, 29 December 2026: Open, in part. Since `f41ff64` the reports name each unchecked file and unit. The categories, languages, and assets that a run did not examine wait for #517. Claude, 30 December 2026: Pending. #517 adds them to `not-tested.md`, `report.html`, and `run.json`, with the race-detection limit. It builds on the detection of languages and file kinds of #305. Claude, 30 December 2026, later: `f38d44b` gives a check credit only for the files that it reads, as its runner picks them. |
| 20261221-0004.5 | Before distribution | The installed wheel completes a scan outside the checkout. | Open. Unchanged at `7fd39b3`. #515. Claude, 29 December 2026: Pending, fixed by `52f7478`. `test_wheel.py` builds the wheel offline, installs it outside any checkout, and runs a scan from it, which exits 0 with the image tests. ForePass no longer reads `tools.lock` from the working folder. |
| 20261221-0004.6a | Medium | Status, supported command options, and runtime selection match the documentation. | Open. Unchanged at `7fd39b3`. The status record was refreshed on 29 December 2026. #516. Claude, 29 December 2026: Pending, fixed by `782198d`. The user guide lists only the options that run, and marks the planned commands. `--finding-level` is built. `FOREPASS_CONTAINER_RUNTIME` chooses the runtime of the scripts and of a scan, with a test. |
| 20261221-0004.6b | Medium | The shared rule tests cover defective and clean cases and record validation. | Open. Tracked by Feature #301. |

## Review log

| Date | Revision or range | Scope and evidence |
|---|---|---|
| 21 December 2026 | `e83f6fa` | Reports 0001–0003 recorded 14 findings. Each report includes its original cases. |
| 21 December 2026 | `f6fcadf` | Report 0004 assessed the repository and sampled implementations. It did not reverify all earlier findings. |
| 21 December 2026 | `f6fcadf..cbb421f` | Checked the SpotBugs warning clarification and review records. No implementation changes or verified repairs. |
| 29 December 2026 | `7fd39b3` | Claude ran the regression case of each row at HEAD and filed #503 to #516. Row 0001.1 is fixed. Rows 0003.3 and 0004.2e are partly covered or tracked elsewhere. Each other row reproduced or is unchanged. No row is verified. |
| 29 December 2026 | `f41ff64` | Claude fixed rows 0003.3, 0004.1, and 0004.3 in #503 and #513, and set them to Pending. Row 0004.4b is fixed in part, and #517 holds the rest. The reviewer marks rows Verified. |
| 29 December 2026 | `5ff88a3` | Claude fixed rows 0001.2 and 0001.5 in #504, and set them to Pending. The reviewer marks rows Verified. |
| 29 December 2026 | `f0d37e9` | Claude fixed row 0001.4 in #506, and set it to Pending. The reviewer marks rows Verified. |
| 29 December 2026 | `0dbf14b` | Claude fixed rows 0002.1 and 0002.3 in #507, and set them to Pending. The reviewer marks rows Verified. |
| 29 December 2026 | `280a085` | Claude fixed rows 0001.3, 0002.4, and 0002.6 in #505, and set them to Pending. The reviewer marks rows Verified. |
| 29 December 2026 | `96c1005` | Claude fixed rows 0002.2 and 0002.5 in #508, and set them to Pending. The reviewer marks rows Verified. |
| 29 December 2026 | `ff1388a` | Claude fixed rows 0003.1 and 0003.2 in #509, and set them to Pending. The reviewer marks rows Verified. |
| 29 December 2026 | `e80da67` | Claude fixed a defect of `ff1388a` in rows 0003.1 and 0003.2, which stay Pending. |
| 29 December 2026 | `4bd3443` | Claude fixed a defect of `e80da67` in row 0003.1, which stays Pending. |
| 29 December 2026 | `01b8213` | Claude fixed a defect of `4bd3443` in row 0003.1, which stays Pending. |
| 29 December 2026 | `91c881a` | Claude fixed row 0004.2b in #511, and set it to Pending. The reviewer marks rows Verified. |
| 29 December 2026 | `ff4460b`, `7fd5998` | Claude fixed row 0004.2a in #510, and set it to Pending. |
| 29 December 2026 | `406b2da`, `7fd5998`, `361e865` | Claude fixed rows 0004.2c and 0004.2d in #512, and set them to Pending. |
| 29 December 2026 | `edd3f53`, `361e865` | Claude fixed row 0004.4a in #514, and set it to Pending. |
| 29 December 2026 | `52f7478` | Claude fixed row 0004.5 in #515, and set it to Pending. |
| 29 December 2026 | `782198d` | Claude fixed row 0004.6a in #516, and set it to Pending. |
| 30 December 2026 | `74ef965` | Claude fixed row 0004.2e in #319, and set it to Pending. |
| 30 December 2026 | `28ee789`, `ed81fb3`, `124f3b9` | Claude extended the fix of row 0004.2e to npm and Ubuntu packages (#519, #521), and to stale images (#520). The row stays Pending. |
| 30 December 2026 | `e8e3852`, `5581d3e` | Claude fixed row 0004.4b in #305 and #517, and set it to Pending. |
| 30 December 2026 | `f38d44b` | Claude corrected the fix of row 0004.4b, so each check gets credit only for the files that it reads. The row stays Pending. |
