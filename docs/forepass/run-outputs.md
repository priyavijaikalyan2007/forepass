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

A run of `forepass code` on a slice writes its folder in `code/<SLICE>/` under
the output folder. A run of the whole target writes in the output folder itself.
See [A slice of the target](configuration.md#a-slice-of-the-target).

A run of `forepass mutate` writes its folder in `mutate/<SLICE>/` under the
output folder, so it is never the baseline of a code run. See
[Mutation testing with PIT](java-pit.md). A run of `forepass fuzz` writes its
folder in `fuzz/<SLICE>/`, and keeps the corpus and the failing inputs of each
fuzz test in `fuzz/state/`. See [Fuzz testing with Jazzer](java-jazzer.md).

osv-scanner keeps the OSV database in `osv-db/` under the output folder, and
each run reuses it. See [Dependencies with osv-scanner](dependencies-osv-scanner.md).
Dependency-Check keeps the NVD data in `nvd-db/` under the output folder, and
each run refreshes it. See
[Dependencies with Dependency-Check](dependencies-dependency-check.md).

ForePass's own Gradle build keeps each Gradle release that it downloaded in
`gradle-dists/` under the output folder, and checks it again on each run.
`forepass mutate` and `forepass fuzz` keep their own in each slice's folder,
such as `mutate/all/gradle-dists/`. See
[ForePass's own Gradle build](java-build.md#forepasss-own-gradle-build).

| File | Reader | Content |
|---|---|---|
| `findings.sarif` | Tools | All findings in one SARIF file, with fingerprints and the baseline state of each finding |
| `unchecked.sarif` | Tools | The earlier findings that this run did not look for. Only a run with such findings writes it |
| `summary.md` | People | Counts by state, level, and category, and the findings. The active suppressions, the scan scope, the languages and file kinds, and each setting with no effect yet. The status of each runner |
| `agent-brief.md` | Coding agents | Findings grouped by fix, each with file, line, rule, the tool's message, and a suggested remedy. The section "The agent brief" describes it |
| `not-tested.md` | People and testers | Each check that did not complete, with each file and unit that it did not read. Then the checks that wait for a setting, the checks that your settings disable, and the checks with nothing to check. Then the categories, the languages, and the assets that the run did not examine, and the race-detection limit |
| `diff.md` | People | The change from the baseline, by state. The section "Compare two runs" describes it |
| `report.html` | People | A self-contained HTML view of the run. It names the categories that no check examined, and counts the files that no check read |
| `run.json` | Tools and auditors | The run record. The next section describes it |

## Exit status

The `code`, `mutate`, and `fuzz` commands exit with one of these statuses.

| Status | Meaning |
|---|---|
| 0 | Each check that the run needed completed, and no new finding is at the fail level, which is high unless `--finding-level` lowers it |
| 1 | A new finding is at the fail level or above, or an accepted risk of such a finding has expired or was removed. The console then names the fail level. A run that stopped on an error exits with 1 too. Examples are a setting that is not valid, a baseline that ForePass cannot read, and a run as root. The message says which |
| 2 | The command line has an error, or the command is not built yet |
| 3 | No new high finding, but a check that the run needed did not complete. An example is a tool whose image is not on the machine, since a scan never pulls one |
| 4 | Each check completed, but a check waits for a setting that your `forepass.toml` does not have |

A check did not complete when its tool failed, or when its tool wrote output
that ForePass could not read. It also did not complete when its tool could not
read some files, or when its image is not on your machine. A run that exits
with status 3 cannot say that the code is clean. `not-tested.md` names each
such check and each file that it did not read.

ForePass reads a tool's output as untrusted. Opengrep and the .NET compiler
write SARIF logs, and ForePass checks each field that it reads. A field of the
wrong type makes the log unreadable. So does a value past a limit, such as
more than 250,000 results or a message longer than 64 KiB. A path outside the
target does too, such as `/etc/passwd` or one with `..`. Such a log never
counts as clean, and no part of it reaches a report.

ForePass also checks the results of each check before it compares or reports
them. A result of the wrong shape fails that check alone. An error inside
ForePass while a check runs fails that check too. The report names the type of
the error, such as `KeyError`, and asks you to report it.

A rule name, a message, a file path, and a reason come from a tool or from the
target. So each report shows such text only as text. A Markdown report puts a
rule, a path, and each value of a suppression entry in a code span. It keeps
each character, and a code span makes no link. In other text, a backslash
escapes each character that could start a link, an image, HTML, emphasis, a
code span, or a table cell. The HTML report escapes each character of HTML.

GitHub also makes a link of a bare address, a name that starts with `www.`, or
an email address. So a Markdown report escapes the colon of `://` and the dot
of `www.`. It puts the `@` of an email address in a code span of its own.

A command's output can hold a byte that is not UTF-8, such as one of a file's
name. ForePass reads such a byte as the character U+FFFD, so it cannot stop a
run. A path with such a byte matches no file, so no container mask hides it.
The run still drops its findings when the path is out of the scope.

The terminal output, each Markdown report, and the HTML report show a control
character as `?`. So does a character that hides text or turns it around, such
as U+202E. The JSON and SARIF files write each such character as a JSON
escape.

These skips never give status 3:

- A check with nothing to check, such as ESLint on a target with no JavaScript.
- A check that you disabled, such as with `infer = false` or a grant of
  `"none"`.
- A check that waits for a setting that you have not written. Examples are a
  tool that needs a network grant, plpgsql_check with no schema order, and Java
  code with no build file and no `java_build_command`. Such a check gives status
  4 instead, unless you set `unconfigured_checks = "exit-0"`. See
  [Checks that wait for a setting](configuration.md#checks-that-wait-for-a-setting).

A higher concern wins. A new high finding gives 1 even when a check did not
complete. A check that did not complete gives 3 even when another check waits.

In `forepass mutate` and `forepass fuzz`, a check that your settings leave off
counts as not complete. Each of those commands names the one check that you
asked for. So `forepass mutate` on Java code with no build grant exits with status 3.

A check whose settings are wrong still counts, such as a target build that names
`java_build_command` and no `java_build_image`.

The option `--force-success` always exits with status 0.

ForePass never copies a tool's own error text or output into a report. A tool
can quote your code or its settings there. A finding's message is the one
exception, as the section "The agent brief" describes. A report names the tool, the step
that failed, the exit status, and what to do next. Where a strict pattern
matches, it also names a plain value, such as a Maven goal, a Gradle task, or a
file and line.

## What the run did not examine

A clean run says only that its checks found nothing. `not-tested.md` says what
those checks did not look at, in four parts:

- "Categories that no check examined" names each of the 19 categories that no
  check of the run can report. A table then shows, for each category, the
  checks that ran and the files that they read. It names the files by
  language, such as Python, or by what they are, such as Docker Compose files
  or templates. A check that ran does not cover each defect of its category.
- "Files that no check read" counts the files of the scope that no check read
  by their language. An example is a Rust file, since no check reads Rust. A
  file with no language counts by its suffix. The section counts them by kind
  too. When the scope leaves paths out, it says that it counts none of them.
- "Assets that the run did not examine" names the running service, the cloud
  account, the built package, and AI exploration. Their commands are planned.
- "The race-detection limit" says whether Infer's RacerD read Java code for
  data races. RacerD checks a class that takes a lock or carries
  `@ThreadSafe`. No tool at level L1 detects a data race in another language.

A check counts only when it ran. A check that ran but could not read some
files counts "in part", and those files count as unread. A check counts for a
category only when it read a file for that category. For example, Opengrep's
AI rules are Java rules, so on a target with no Java, AI-specific security
counts as not examined.

Most tools pick their files by suffix. So a script that only its first line
names, such as a Python script with no suffix, counts as unread. ShellCheck
is the exception, since it reads a script by its first line. A secret scanner
reads every file, so it says nothing about a language. It still counts for
code security. A check that picks files by their content,
such as the Cloud Run check, reads no file by its language.

## The agent brief

`agent-brief.md` groups the findings by rule, since one rule has one fix. Each
group has a fix and a list of items. Each rule that ForePass writes has its own
fix, such as the rules of Compose, Cloud Run, the templates, and Maven builds.
A secret has one fix, whichever tool found it. A rule of another tool gets the
fix of its category, and its page gives the detail. A rule with no category
names its tool and rule.

A group links its rule's own page when ForePass knows it. Bandit, Ruff, PMD,
and KICS give the page in their output, and ForePass keeps it only on the
tool's own documentation host. For ShellCheck, hadolint, Error Prone, Infer,
and the .NET code analysis rules, ForePass builds the address from the rule
code. NullAway has no page of its own, so it gets no link. When two tools find
one issue, the link is that of the rule that names the group.

Each item gives the file, the line, the tools, and the tool's message. Two
issues at one line are two items, and each message tells them apart. Here is
an item:

```text
- inj.py:3 (new) [bandit]: `subprocess call with shell=True identified, security issue. (confidence: high)`
```

The message comes from the tool and the target, so the brief shows it as data.
It is one line of at most 200 characters, in a code span. A value with the
shape of a key or a token is masked. `findings.sarif` keeps the whole message.

In `findings.sarif`, a result of Bandit, Ruff, PMD, or KICS can carry its
rule's page in the property `forepass/help_uri`. ForePass keeps that page only
on the tool's own documentation host.

## Categories

ForePass gives each finding the category of its rule, from the 19 categories of
the taxonomy in `specs/research/01-taxonomy.md`. `summary.md` and `report.html`
show the count of findings for each category and level. `findings.sarif`
carries the category of each result in the property `forepass/category`. A
SpotBugs result also names its taxonomy row, such as `T01-04`, in the property
`forepass/row`, when a row holds its defect.

| Number | Category |
|---|---|
| 1 | code security |
| 2 | supply chain and system security |
| 3 | AI-specific security |
| 4 | concurrency correctness |
| 5 | contracts and interfaces |
| 6 | maintainability |
| 7 | architecture conformance |
| 8 | performance and resource use |
| 9 | data handling and privacy |
| 10 | test and documentation quality |
| 11 | input handling |
| 12 | guide conformance |
| 13 | live exposure |
| 14 | cloud posture |
| 15 | identity posture |
| 16 | resilience and cloud design patterns |
| 17 | data integrity |
| 18 | accessibility |
| 19 | logic correctness |

A finding gets its category from its tool and its rule:

- The secrets runners and Bandit check code security, so each of their rules is category 1.
- A suppression comment, `forepass.suppression-comment`, and a tool's ignore file in the target, `forepass.suppression-file`, are category 12.
- The ESLint security rules are category 1.
- For the .NET analyzers, the security rules are category 1. The performance rules and the dispose rules are category 8. Most Roslynator rules are category 6, its performance rules are category 8, and its logic rules are category 19.
- An Opengrep rule takes the category of its rule pack. The ForePass rules and the security packs are category 1.
- The Go rules of the vendored Opengrep pack `dgryski-semgrep-go` span several categories, so each rule has its own. A likely logic mistake, such as `^` used as a power, is category 19. A resource that the code never releases is category 8. A deprecated API is category 6. A finding in category 6 or 8 is reported as a note, so it never fails a run.

A rule that the map does not name is uncategorized, and the table counts it
under "uncategorized". Each bundled Opengrep rule has a category, and a test
fails when a rule pack update adds a rule that the map does not name.

## The run record

ForePass writes `run.json` last. It holds no finding text, so no secret that a
runner reported can reach it.

The JSON Schema `src/tool/forepass/schemas/forepass-run.schema.json` defines
the record. ForePass checks each record against it before it writes the file.
So a job that reads `run.json` can rely on the schema. A record that the schema
does not allow stops the run with an error that names the fault, since that is
a defect of ForePass.

| Field | Content |
|---|---|
| `schema` | The record format, `forepass-run/1` |
| `run_id` | The name of the run folder |
| `track` | The command that made the run: `code`, `mutate`, or `fuzz` |
| `slice` | For a code run on a slice, the `paths` of the slice. A code run of the whole target has no `slice`. For a mutate or fuzz run, the `modules` and `classes` of its slice. An empty list covers all |
| `started_at` | The start time of the run, in Coordinated Universal Time |
| `forepass_version` | The ForePass version that made the run |
| `inline_suppressions` | The inline suppression mode of the run: `always`, `forepass`, or `never` |
| `finding_level` | The lowest level of a new finding that fails the run: `high`, `medium`, or `low`. `summary.md` names a level below `high` too |
| `config_files` | Each configuration file that the run read, widest first. Each entry has a `layer`, `global`, `per-target`, or `per-folder`, and a `path`. A global path is absolute. The others are relative to the target root |
| `unread_settings` | Each setting that a configuration file set and that no command reads yet, such as `budget`. Such a setting changed nothing |
| `note_categories` | The categories whose findings were notes, from the setting of the same name. The default is `["6", "8"]` |
| `scope.exclude_paths` | The prefixes of the setting `exclude_paths` that the run omitted |
| `files` | The counts of the files in the scope of a code run: `languages`, `kinds`, and `no_language` by suffix. `corrected` counts the files that the setting `file_kinds` changed. It holds no file name. A mutate or fuzz run has `null` |
| `coverage` | What the run did not examine: `unexamined_categories`, and for each category its `checks` and the files they `read`. `races_checked` says whether Infer's RacerD read Java code. `unread_files` counts the files that no check read. `unread_languages`, `unread_no_language`, and `unread_kinds` count them by language, by suffix, and by kind. A mutate or fuzz run has `null` for the counts of files |
| `scope.exclude_patterns` | The patterns of the setting `exclude_patterns` |
| `scope.forepass_ignore_files` | Each `.forepassignore` file in the target, relative to its root |
| `scope.pattern_paths` | How many files and folders the patterns of those files and that setting omitted. A folder whose files all match counts once |
| `scope.ignored_files` | `skipped` when the run omitted the files that git ignores. `scanned` when the setting `scan_ignored_files` is true. `unknown` when git could not run, so the run scanned them |
| `scope.ignored_paths` | How many ignored files and folders the run omitted |
| `scope.findings_out_of_scope` | How many findings the tools reported in a path out of the scope, which the run omitted |
| `scope.findings_outside_slice` | How many findings the tools reported outside the slice of a code run, which the run omitted |
| `scope.unmasked_paths` | How many paths out of the scope were past the most that a container can hide, 256. The tools that scan in a container read them, and the run still omitted their findings |
| `scope.excluded` | Each path prefix out of the scope, from each source. A later comparison reads it to tell a finding that the run omitted from a fixed one |
| `suppressed` | Each finding that a suppression removed: its `fingerprint`, `rule`, `tool`, `path`, `origin`, and, for an entry, the index of its `entry`. It holds no message text |
| `suppression_entries` | Each `[[suppressions]]` entry of the run, with its fields and the `source` file that holds it |
| `target.path` | The resolved path of the target folder |
| `target.git` | The commit and the branch of the target's repository, or null when the target is in no Git repository. The branch is null for a detached head. The commit is null for a branch with no commit yet |
| `target.identity` | Which target the run examined, for the choice of a baseline. `kind` is `git` for a repository with an `origin` remote, with `remote` and the target's `path` in the repository. Otherwise `kind` is `folder`, with the resolved `path` |
| `baseline` | The baseline that the run compared with. `how` is `automatic`, with its `run_id`. It is `explicit` for `--baseline`, or `store` for the setting `baseline_store`. Then `path` names a local file, or `location` names a Git ref, an HTTPS address with no query, or a bucket. Null when the run had no baseline |
| `finished` | True. ForePass writes `run.json` last, in one step, so a folder with no whole `run.json` holds a run that did not finish |
| `tools` | Each pinned tool from `tools.lock`: its identifier, version, digest, license class, and source |
| `images` | Each image that the run started a container from: its reference, its image ID, and `started_by`. That lists who started it: `scope` for the scope stage, which runs git, or a runner's tool. A self-built image also names `build_context`, the hash of the folder that it was built from. An image that ForePass runs in the test VM is listed too. The images that a target's own tests pull through the VM's mirrors are not, and PIT's and Jazzer's notes name each one with its digest. The pins of `tools.lock` stay under `tools` |
| `packages` | The packages that the run installed. The list is empty today, because no runner installs a package |
| `models` | The language models that the run used. The list is empty today, because no runner uses a model |
| `runners` | Each runner: its status (`RAN`, `SKIPPED`, or `FAILED`), and `complete`, which is false when its check did not complete. A runner that your settings leave off has `optional`. It also has `declined` when you disabled it, or `awaits_setting` when it waits for a setting. One with nothing to check has `no_input`. `unchecked_paths` and `unchecked_units` list what it did not read |
| `outputs` | A sha256 hash of each other file in the run folder, by its path in the folder |

ForePass reads the Git data for `target.git` as files, and it runs no Git
command for it. To find the files that git ignores, ForePass runs git in a
container, offline, with the target mounted read-only. It changes nothing in
the target.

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

## Compare two runs

ForePass compares each run with a baseline. The baseline is the run that
`--baseline` names, or the latest earlier run of the same target in the same
output folder. Several targets can share one output folder, and each target
compares only with its own runs. `run.json` names the baseline that the run
chose.

The same target means the same `origin` remote and the same path in the
repository. So two clones of one repository share their history, whether the
remote uses ssh or https. A folder in no Git repository, or one with no `origin`
remote, is the same target only at the same resolved path. The command and the
slice must match too.

The automatic baseline is always a finished run named before the current run.
Two runs in the same second take the suffixes `-2`, `-3`, and so on, and the
suffix sorts as a number. So run 10 of a second comes after run 9. A folder
whose run stopped has no whole `run.json`, so it is never the baseline. An
explicit `--baseline` may name the run of any target, such as another checkout.

`--baseline` takes a run identifier, a run folder, or a `findings.sarif` file.
A run identifier, such as `run-20261229T100000Z`, names a run of the output
folder. Each of the three gives the same comparison. A value that names no
findings file, or a file that is not a whole SARIF log, stops the run before it
writes anything. The error names the value. A SARIF log with no runs is valid,
and every finding is then new.

ForePass reads a baseline as it reads a tool's output: as untrusted. The
automatic baseline and the files that `forepass diff` compares get the same
checks. So does the `unchecked.sarif` file beside each of them. A file fails
if it is a link, larger than 512 MiB, or not UTF-8 JSON. It also fails if it
nests deeper than 200 levels, or if a field that the comparison reads has the
wrong type or size.

Such a file stops the run, and the error names the file. Use `--baseline` to name another run,
or move the broken run out of the output folder. A `run.json` that ForePass
cannot read only makes its run no baseline.

### Where the baseline lives

`--baseline` and the setting `baseline_store` take one of these locations:

| Location | What it names |
|---|---|
| `run-20261229T100000Z` | A run of the output folder |
| A folder or a file | A run folder, or a `findings.sarif` file |
| `git:<ref>:<path>` | A run folder, or a file that ends with `.sarif`, in a ref of the target's own repository |
| `https://<host>/<path>` | A findings file at a public or pre-signed address |
| `s3://<bucket>/<path>` | A run folder, or a file that ends with `.sarif`, in a private S3 bucket |
| `gs://<bucket>/<path>` | A run folder, or a file that ends with `.sarif`, in a private GCS bucket |

The run takes `--baseline` first, then `baseline_store`, then the latest
earlier run of the output folder. `run.json` names the one that it used, with
`how` set to `explicit`, `store`, or `automatic`. Set `baseline_store` when a
job keeps its baseline outside the output folder:

```toml
baseline_store = "git:forepass-history:runs/latest"
```

ForePass reads a Git ref with `git cat-file`, in the pinned git image, with
the network off and the target mounted read-only. It fetches no ref, so your
job fetches the ref first, such as with `git fetch origin forepass-history`. A
ref that the repository does not hold stops the run, and the error says so.

An HTTPS address needs the grant `baseline = "https"` under `[network]`.
ForePass reads it with its own fetcher, which reaches only that address's host
and follows a redirect only to the same host. A pre-signed address holds a
signature in its query. So `run.json`, each report, and each message show the
address with no query. ForePass never writes to the store.

A bucket needs the grant `baseline = "s3"` or `baseline = "gcs"`. ForePass
reads it with the cloud's own command-line tool, in a pinned image, with your
credentials. See [A baseline in an S3 bucket](baseline-aws-cli.md) and
[A baseline in a GCS bucket](baseline-google-cloud-cli.md).

`forepass diff` compares two finished runs with no new scan:

```bash
forepass diff <PREVIOUS> <CURRENT>
forepass diff <PREVIOUS> <CURRENT> --out <FOLDER>
```

Each argument is a run folder or a `findings.sarif` file. The command loads no
tool. It writes `diff.md` and `diff.sarif` to a new folder. The default folder
is `diff-<PREVIOUS>-to-<CURRENT>` beside the current run. The command refuses a
folder that exists and a folder inside a run folder, so it never changes an
earlier output. It exits with status 0 when it writes the diff, and with status
1 when an input is missing or the folder is refused.

The comparison matches findings by their ForePass fingerprint. Each finding
gets one of four states:

| State in `diff.md` | State in SARIF | Meaning |
|---|---|---|
| new | `new` | The finding is only in the current run |
| updated | `updated` | The finding is in both runs, and its level, line, or message changed |
| unchanged | `unchanged` | The finding is in both runs, with no change |
| fixed | `absent` | The finding is only in the earlier run |

A finding of the earlier run is not fixed when the current run did not look
for it. This happens when its tool was skipped or failed. It also happens when
the tool could not check one part. A fuzz test that did not start is one
example. A PIT module that ran out of time is another.

The scan's `diff.md` and `forepass diff` use one comparison, so the same two
runs give the same `diff.md`. Each reads what the runs recorded in their
`run.json`. An earlier finding is not fixed in either one when the current run:

- suppressed it, by a suppression entry or a ForePass comment. `diff.md` lists
  it under "Suppressed since the baseline".
- omitted it, since its path is out of the current run's scope, such as after
  you add the path to `exclude_paths`. `diff.md` lists it under "Out of the
  scope since the baseline".

`diff.md`, `summary.md`, and `report.html` count a fixed issue once, as they
count a new one, even when two tools reported it. `diff.md` lists each tool's
result, and `diff.sarif` holds each one. A new accepted risk counts once for
each register entry, even when its acceptance covers a second tool's result.

A new suppression entry can hide a finding. So `summary.md` and `diff.md` name
each entry that the baseline did not have, with its source file and what it
covers. They name it even when it matches nothing, and they count the
findings that it removed. A run with no baseline names each of its entries.

A run from before 29 December 2026 recorded none of this. Then `diff.md` says
what the comparison cannot prove. When the current run has no such record, a
finding that it suppressed or omitted shows as fixed. When the baseline has
no record of its entries, `diff.md` lists each entry of the current run.

A code run on a slice looked only at its slice. So `forepass diff` compares
only the paths that both runs covered, from the `slice` of each `run.json`. A
finding in a path that only one run covered is neither new nor fixed. `diff.md`
counts such findings under "Outside a slice".

`summary.md`, `diff.md`, and `report.html` count such findings as "not
checked", apart from the fixed ones. The run keeps them in `unchecked.sarif`,
and the next run compares against them. So a finding that comes back after a
skipped run is existing, and not new. `forepass diff` reads `unchecked.sarif`
beside each `findings.sarif` in the same way.

A tool that a setting disables, such as `infer = false`, does not run. So its
earlier findings stay "not checked" in each run until it runs again. A tool
that finds nothing to check did look, so its earlier findings count as fixed.
ShellCheck in a target with no shell script left is one example. A finding
of a rule that a setting omits, such as one in `spotbugs_skip`, counts as
fixed, since the tool ran.

A run from before 23 December 2026 does not name the part of a tool that found
each finding. So the first run after an upgrade can still count a Jazzer, PIT,
or JaCoCo finding as fixed when that part did not run.

`diff.md` names the level, rule, file, line, and tool of each finding. For an
updated finding, it names the parts that changed. It never prints a message,
because a message can hold the secret that a finding is about. `diff.sarif`
holds each finding with its state in the field `baselineState`, so a tool can
read the change without parsing prose. `findings.sarif` in each run carries the
same field.

A finding that moves to another line keeps its fingerprint and shows as
updated. The fingerprint does not hold the line number:

- A secret finding holds a hash of the secret, from the tool, or from ForePass
  for gitleaks and TruffleHog.
- A code finding holds a hash of the flagged source line, with its whitespace
  collapsed. A new indent keeps the fingerprint. An edit of the flagged line
  itself gives a new fingerprint, so the finding shows as fixed and new.

Two findings of one rule can have the same key in one file, such as two identical lines or one secret in two places. Each finding keeps a fingerprint. The second one, in
line order, gets an occurrence number in its key. ForePass cannot always read the flagged line, such as in a file over 8 MB. Then the fingerprint holds the message and the line, and a move shows as fixed and new.

