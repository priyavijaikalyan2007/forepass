<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 6a660afa-3058-4767-9bc6-e6d26b288a0a
Created: 2026
-->

<!-- AGENT: Research step 4 output. Records one Coyote test, one TLA+ model, and one fuzz harness, each run on a copy of knobby/apps, with the effort and the results. The experiment files are in specs/research/04-experiments/. The noise run is the second part of this step and is not done yet. -->

# ForePass research step 4: verification and fuzz tests

- Status: Draft 1. Part 1 is answered. Part 2, noise, is complete and is for review by the owner
- Date: 9 December 2026
- Research step: 4 of 8, as `specs/design-brief.md` defines it in the section "Research plan"
- Inputs: the design brief, Draft 3, and `specs/research/03-tool-survey.md`, Draft 1
- Target: a copy of `knobby/apps` at commit `37d949d3`, made with `git archive`. ForePass changed no file in `knobby/apps`
- Next step: research step 5, `05-knowledge-layer.md`. It starts after the owner accepts this document

## Summary

The brief asks for one Coyote test, one TLA+ model, and one fuzz harness on real code, with the effort for each. All three ran. Two found defects in Knobby, and one confirmed correct code.

| Experiment | Target in Knobby | Result | Agent time |
|---|---|---|---|
| Coyote test | `SessionRefreshLock`, an async lock for each session | No defect in 3,000 schedules. A broken copy failed within 12 to 19 schedules | 7 minutes |
| TLA+ model | The ordered drain of `PendingJobTableQueue` | A 7-step trace breaks the "strict `created_at` order" of the Knobby spec. No production drainer uses this path today | 5 minutes |
| Fuzz harness | The query language parser, `QueryText.Parse` | Two inputs make the parser throw instead of returning an error. The first harness was wrong and reported 55 false crashes | 25 minutes, with a 10-minute run |

The agent times cover writing, running, and fixing mistakes. They do not include the review that a person must do. Each result needs that review before it reaches a report.

Five results change the design or earlier research:

1. Coyote works on .NET 10, but its newest package is from March 2024. The step 3 survey called it "Active", which is wrong.
2. A model derived from code and comments found a real ordering gap in minutes. This supports the approach that the brief credits to Specula.
3. A fuzz harness can be wrong. ForePass must replay each crash on a build without instrumentation, group crashes by stack, and show the harness property to a person.
4. A tool process must not run as process 1 in its container. A crashed .NET process hung there until it was killed.
5. The seven-day rule of the brief rejected TLA+ v1.8.0 and the newest .NET SDK image. The rule works as intended.

## Method

Each experiment followed the same steps:

1. Choose code that is small, important, and in the scope of the method.
2. Write the test, model, or harness in `specs/research/04-experiments/`. Reference Knobby code from the read-only copy. Do not change it.
3. Run it in a container, as the owner required on 9 December 2026.
4. Check that a failure is real before calling it a defect.
5. Record the time from the shell clock.

The containers ran with these settings:

- a user that is not root, set with `--user`
- `--cap-drop=ALL` and `--security-opt no-new-privileges`
- a read-only root file system, with `/tmp` and one work folder writable
- `--init`, after the hang described in "Problems in the runs". The fuzz runs used it, and the Coyote script now uses it too
- network access only in the setup phase, to restore NuGet packages

The owner approved these images and files on 9 December 2026:

| Item | Version | Digest or checksum | Used for |
|---|---|---|---|
| `mcr.microsoft.com/dotnet/sdk` | 10.0.403 | `sha256:212fe4cb74627d5adf9817a4088906ae3edff1bd853bb27565d4b46731efe61e` | Coyote and the fuzz build |
| `aflplusplus/aflplusplus` | `latest` of 15 November 2026 | `sha256:4616a24e6e6d78ee6610c1b05f8719536925e246df0f3a112e0f405e3b97c825` | AFL++ |
| `eclipse-temurin` | 21-jre | `sha256:deee19a121792ea973a52def16ed7c845f981a594df0d6a2720023b0d1ea256b` | TLC |
| `tla2tools.jar` | v1.7.4 | SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`, 2,274,532 bytes | TLC |
| Microsoft.Coyote, Microsoft.Coyote.Test, Microsoft.Coyote.CLI | 1.7.11 | NuGet | Coyote |
| SharpFuzz, SharpFuzz.CommandLine | 2.3.0 | NuGet | Fuzz |
| `pgvector/pgvector`, the local copy of `pg17` | Built 1 October 2026 | `sha256:ac08538c6f8b9904c33c8224c5e5706dbe760aca29db1d096972b4052c22a75d` | The check of K3 on PostgreSQL |

The owner also approved a download of the .NET runtime with Microsoft's install script. The run did not use it. It copied the runtime from the approved SDK image instead.

The container engine on this machine is OrbStack, which runs Linux in a virtual machine. An earlier record named Docker Desktop. That was wrong.

## Experiment 1: Coyote test

### Target

`api/Services/Auth/SessionRefreshLock.cs` gives one request at a time the right to refresh the token of a session. Other requests for that session wait. It counts holders and waiters, and removes the entry for a session when the count reaches zero.

The class runs inside one process, with `SemaphoreSlim`, `lock`, and `Interlocked`. Coyote can control all three. Coyote cannot control PostgreSQL or Redis, so the distributed lock and the job queue were out of scope for this method.

### Test

`coyote/SessionRefreshLockTests.cs` states three properties:

| Test | Property |
|---|---|
| `MutualExclusionAndCleanup` | At most one holder for a session at a time. No entry remains after all holders release |
| `CancelledWaiterLeavesNoEntry` | A cancelled waiter leaves no entry and does not break mutual exclusion |
| `ArrivalDuringReleaseUsesLiveEntry` | A caller that arrives during a release never gets a disposed semaphore |

Coyote ran each test for 1,000 schedules.

### Result

All three tests passed. Each test took about one second.

A passing test proves little unless it can fail. The agent made a broken copy of the class, which counts a waiter only after its wait ends. Coyote found the defect in the first two tests, after 12 and 19 schedules. Its message was "2 holders share one session lock". The third test did not find it, because it checks only for disposed entries.

### Problems

- The step 3 survey recorded Coyote v1.7.11 as released on 30 October 2026. NuGet shows that v1.7.11 was published on 18 March 2024. The GitHub releases of 30 October 2026 are uploads of old versions. The package targets .NET 8 at most. Support for .NET 10 is merged but not released.
- Coyote 1.7.11 ran on .NET 10 with `DOTNET_ROLL_FORWARD=Major`. No .NET 8 project was needed.
- Coyote reported an "uncontrolled invocation" of `Task.WhenAll`. .NET 9 added an overload of `Task.WhenAll` that takes a `ReadOnlySpan`, and C# picks it for `Task.WhenAll(a, b, c)`. Coyote 1.7.11 does not control it. An array avoids it. A test writer cannot know this without the warning.
- The Coyote command line sends telemetry by default. The runs had no network, and `COYOTE_CLI_TELEMETRY_OPTOUT=1` now turns it off.

### Effort

The agent spent about 7 minutes, from the approval of the images to the run on the broken copy. The test file has 125 lines. An estimate for a person who knows Coyote is one hour, mostly to choose the properties.

## Experiment 2: TLA+ model

### Target

`api/Jobs/PendingJobTableQueue.cs` runs background jobs from a PostgreSQL table. Its ordered mode serves work that must run in order, such as sealing an audit hash chain. The Knobby spec `specs/background-execution.spec.md` promises "Strict `created_at` order preserved" for this mode.

The ordered drain works in this sequence:

1. Open a transaction and take an advisory lock for the partition.
2. Claim the oldest rows that are pending and not under a lease.
3. Run the work, mark the rows done, and commit.

On failure, the code commits first. The commit keeps the new lease on the rows and releases the lock. Then `FailAsync` clears the lease for each row in a separate statement.

### Model

`tla/OrderedDrain.tla` models one partition, with actions for each step of the code. A header comment maps each action to the code. The model also has actions for a crash before the commit, a crash between the commit and `FailAsync`, and the end of a lease.

The invariant `OrderPreserved` says that a row is done only after every older row is done or dead. The Knobby spec allows dead rows to be skipped.

The model has a switch, `StopAtLeased`. When it is `TRUE`, the claim stops at an older row that is still under a lease. This is one candidate fix, not a recommendation.

### Result

| Configuration | Result |
|---|---|
| Two drainers, 3 jobs, batch size 1 | `OrderPreserved` fails after 7 steps. 75 distinct states |
| One drainer, same jobs | `OrderPreserved` fails after 8 steps |
| Two drainers, with `StopAtLeased` | No error in 12,367 distinct states, at depth 43 |

The trace with two drainers is this:

1. Drainer 2 takes the lock and claims job 1.
2. Job 1 fails. Drainer 2 commits, which leases job 1 and releases the lock.
3. Before drainer 2 clears the lease, drainer 1 takes the lock.
4. Drainer 1 claims the oldest row that has no lease, which is job 2.
5. Job 2 succeeds. Job 2 is done before job 1.

With one drainer, a crash or a timeout between the commit and `FailAsync` leaves job 1 under its lease. The next pass then runs job 2 first. A timeout is possible in a narrow window. The commit must succeed, and then the cancellation token must fire before `FailAsync` completes. If the token fires first, the commit fails and the transaction rolls back, which leaves no lease.

### How much this matters

The owner asked for a check on PostgreSQL. `k3/run.sh` replays the SQL of the ordered drain, in the order of the trace, on the image that Knobby uses locally. The result matched the model:

| Step | Result on PostgreSQL 17 |
|---|---|
| Control: drainer B tries the lock while drainer A's transaction is open | Refused, as designed |
| Drainer A takes the lock, claims job 1, and commits after a failure | Job 1 is leased for 5 minutes |
| Drainer B takes the lock before A calls `FailAsync` | The lock is free, because A's commit released it |
| Drainer B claims and completes | Job 2 is done, and job 1 is still leased and not done |

The replay runs the SQL statements, not Knobby's C# code. The C# code issues these statements in this order, as the section "Target" describes. The table copies the columns of `sql/migrations/20260815_0001_path_repair_jobs.sql`, without the foreign key to `tenants`.

No production drainer uses this path today. `AuditChainSealingDrainer` declares ordered mode, but it calls its own sealer, not `PendingJobTableQueue`. Only `OrderedDrainTests` uses the ordered path. The gap is latent, and it reaches production when a new ordered queue uses this class.

### Effort

The agent spent about 5 minutes on the model and the first two runs. This includes reading the queue class and the Knobby spec. Each TLC run took under a second. The model has 164 lines. The spec, the code comments, and the integration tests stated the protocol clearly, so the model came from them directly. An estimate for a person who knows TLA+ is half a day, mostly to confirm the mapping to the code.

## Experiment 3: Fuzz harness

### Target

`querylanguage/Parsing/QueryText.cs` parses the text that users type into search. It uses an ANTLR grammar. The method should return errors for bad text. It should never throw.

### Harness

`fuzz/Program.cs` reads bytes from AFL++, decodes them as UTF-8, and parses the text. It skips text over the length limit, as the API does. An exception counts as a crash. The seeds are the 25 queries in `querylanguage/Corpus/compatibility.json`.

SharpFuzz instruments `Knobby.QueryLanguage.dll`, which includes the generated parser. AFL++ ran at about 20,600 inputs each second.

### Result

| Run | Length | Inputs | Crashes saved | Distinct defects |
|---|---|---|---|---|
| First harness | 60 seconds | Not recorded | 56 | 1. The other 55 came from the harness |
| Second harness | 10 minutes | 12,360,597 | 31 | 2 |

The two defects are these:

| Defect | Smallest input | Where | Cause |
|---|---|---|---|
| A number too large for `decimal` throws `OverflowException` | `size > 99999999999999999999999999999` | `Parsing/TreeBuilder.cs`, line 159 | `decimal.Parse` with no check. `QueryText.Parse` catches only `ParseCanceledException` |
| A lexer error before a character outside the Basic Multilingual Plane throws `ArgumentException` | `?😀` | `Antlr4.Runtime.Lexer.GetErrorDisplay`, called from `QueryText.cs`, line 50 | The ANTLR C# runtime splits a surrogate pair when it formats the error. A search of the ANTLR issues found no report |

The coverage was low, at 1.46 percent of the AFL++ map. The lexer rejects most mutated inputs early, so the run tested little of the grammar. A dictionary of the grammar's keywords, given with `afl-fuzz -x`, would raise coverage. Two defects in 10 minutes is therefore not the total.

`SearchService.Query.cs` calls the parser, so both inputs reach search. This step did not test what the API returns to the user.

The second defect is in Knobby's dependency, ANTLR 4.13.1, which is the newest release. Knobby reads text with `AntlrInputStream`, which works in UTF-16 code units. ANTLR also offers `CharStreams.fromString`, which works in code points. It may avoid the defect, but this step did not test it.

### The harness mistake

The first harness also checked that the standard spelling is stable. It printed each parsed query, parsed the result, and printed again. Of its 56 crashes, 55 came from this check.

`StandardPrinter.Print` expects a query after binding, and its exceptions say so. Binding needs a catalog of the keys of a tenant, which the harness did not have. The fix was to remove the check. A correct version needs a test catalog.

This mistake matters for ForePass. An agent writes the harness, and the harness can be wrong in a way that looks like a defect.

### Problems in the runs

- A replay of a crash on the instrumented build failed with `AccessViolationException` every time. The instrumented code expects AFL++ to set up shared memory. ForePass must keep a second build without instrumentation for replay.
- A replay that crashed then hung. The .NET process ran as process 1 in the container, which ignores the abort signal. `--init` fixed this.
- The AFL++ image has no `curl`. The run copied the .NET runtime from the approved SDK image instead of downloading one.

### Effort

The agent spent about 25 minutes, of which the 10-minute run was the largest part. The harness has 62 lines. The mistakes cost about 10 minutes. An estimate for a person is two hours, mostly to triage crashes and choose properties that are true.

## Findings for the owner of Knobby

ForePass reports and does not fix. These are for the owner to weigh.

| # | Finding | Severity proposed | Evidence |
|---|---|---|---|
| K1 | The query parser throws on a number too large for `decimal` | Low. The parser should return a literate error | `fuzz/`, input `size > 99999999999999999999999999999` |
| K2 | The query parser throws on `?` followed by an emoji, from a defect in the ANTLR C# runtime | Low. The same | `fuzz/`, input `?😀` |
| K3 | The ordered drain of `PendingJobTableQueue` can process a newer row before an older one after a failure | Informational today, because no production queue uses the path. High for any future audit chain that uses it | `tla/OrderedDrain.tla`, both configurations without the fix. Confirmed on PostgreSQL 17 by `k3/run.sh` |

## Effects on ForePass

| # | Effect | Where it goes |
|---|---|---|
| E1 | Run each tool with `--init`, so a crashed process ends | Draft 4, section "Rules for the tool supply chain" |
| E2 | Replay each fuzz crash on a build without instrumentation, and group crashes by the top frames of the stack | Draft 4, section "Fuzz tests" |
| E3 | A "proposed verification" or "proposed fuzz target" finding names the property in plain words, so a person can judge it before a run | Draft 4, sections "Fuzz tests" and "Position on formal methods" |
| E4 | A Coyote test or a fuzz harness is checked against a broken copy of the code once, to prove it can fail | Draft 4, section "Fuzz tests". This is mutation testing on one function |
| E5 | Coyote's row in the survey changes from "Active" to "Slow", with the NuGet date of 18 March 2024 | `03-tool-survey.md`, after the owner agrees |
| E6 | Set the telemetry opt-out variable of each tool that has one | `tools.lock` entries |
| E7 | A TLA+ model derived from code and comments is practical for a protocol with clear comments. The brief's figure of 8.6 percent applies to models written from prose | Draft 4, section "Position on formal methods" |

## Part 2: noise

Noise is the share of findings that are wrong. This part runs the selected tools on read-only copies of `knobby/apps`, at commit `37d949d3`, and `theme`, at commit `90bb7f42`. The agent then reads each finding, or a sample, and sorts it.

A finding is "true" when its claim about the code is correct. A true finding can still be minor or a matter of taste. A finding is "false" when its claim is wrong, such as a placeholder reported as a password.

The work has two halves. The first half covers the tools that ship as container images, which the owner approved on 9 December 2026. The second half covers the npm and NuGet packages, which wait for the owner's approval of a list. The script is `noise/run-images.sh`. Each scan ran as a user that is not root, with no network. Only the download of the advisory databases had network access.

### Results for the tools in images

| Tool | Findings in Knobby | Findings in theme | Read | True | False | Notes |
|---|---|---|---|---|---|---|
| gitleaks | 9 | 2 | 11 | 1 | 10 | 8 are placeholders or project names in Markdown. 2 are fake keys in tests. The true one is a test HMAC key in `appsettings.test.json` |
| TruffleHog, no verification | 19 | 1 | 20 | 0 | 20 | Example connection strings in documents, and a local test password. With verification, none was verified |
| OSV-Scanner | 2 | 10 | 12 | 11 | 1 | The false one is MailKit `4.*`, which resolves past the fixed version. Most true ones are development dependencies |
| Grype | 0 | 0 | 0 | 0 | 0 | 0 because Grype does not read `.csproj` and skips npm development dependencies by default. It missed all 11 true OSV findings |
| Checkov | 5 | 0 | 5 | 5 | 0 | 4 workflows without a `permissions` block. 1 missing Docker `HEALTHCHECK`, which Cloud Run ignores |
| hadolint | 4 | none | 4 | 4 | 0 | All matters of style or taste |
| ShellCheck | 29 | 13 | 16, one per rule code | 12 | 4 | All 4 false findings are at level "info". The true ones include a broken shebang, `#/bin/bash`, and unquoted `$@` |
| zizmor | 19 | 16 | 35 | 35 | 0 | Actions not pinned to a commit, checkout that keeps credentials, and one unpinned image |
| actionlint | 0 | 0 | 0 | 0 | 0 | No errors in 8 workflows |

The tools took 22 seconds on Knobby and 28 seconds on theme. The Grype database is 3.6 GB, and the OSV databases for npm and NuGet are 217 MB.

### TruffleHog with verification

The owner allowed TruffleHog to use the network on 9 December 2026. Verification tries each credential against its service. Of the 20 findings, none was verified, 19 ended as "unknown", and 1 as "unverified". The "unknown" results came from hosts that do not exist, refused connections, or strings with no host.

A filter that keeps only verified secrets would remove all 20 false findings here. It would also hide a real credential for a host that the scanner cannot reach, such as an internal database.

Verification also contacts hosts that the target names. For one example connection string in a document, TruffleHog logged in to a real Supabase pooler with the example credentials and got "tenant/user not found". Network access for a tool therefore reaches hosts that the target chooses, not hosts that ForePass chooses. A list of allowed domains cannot contain this.

### What the noise says

- Secret scanners are the noisiest tools. 30 of 31 findings were false, because both repositories hold many Markdown documents with example credentials. TruffleHog's verification confirmed none of them, but it contacts hosts that the target names.
- Workflow and supply chain tools are precise. zizmor, Checkov, and OSV-Scanner had 1 false finding in 52.
- ShellCheck's level is a good filter. Its errors and warnings were all true in the sample.
- Grype is not suited to scanning source. OSV-Scanner reads the manifests that the targets have. Grype stays for container images, which is its design.

The patterns above come from two sample repositories. A different target can have a different mix. The rules that follow from them must hold for any target, and part 2 states them in general terms.

### Results for the tools in packages

The owner approved the packages on 9 December 2026. The tools were installed with `npm install --ignore-scripts` in the Node image. TypeScript 7.0.2 was replaced by 6.0.3, because typescript-eslint 8.74.0 supports only TypeScript below 6.1.

Each target's own dependencies were installed in a separate container, into a separate copy: `npm ci --ignore-scripts` where a lock file exists, and `dotnet restore` for the C# solution. Only those installs had network access. The scans ran without it. The script is `noise/run-packages.sh`, with ForePass's own configurations beside it.

The C# build loaded the analyzers through `CustomBeforeMicrosoftCommonProps` and `noise/forepass.analyzers.props`, with no change to the target's files. It finished with 0 errors and wrote one SARIF log for each project. This confirms the method of step 3 on a real target.

| Tool | Knobby | theme | Read | True | False | Notes |
|---|---|---|---|---|---|---|
| ESLint, security plugins | 603 | 2,870 | 19 outside vendored code | 0 | 18 | 1 is unclear. `detect-object-injection` alone gave 2,621 findings, mostly array indexes such as `tabs[i]`. 686 findings in theme came from vendored libraries, and 203 sit in files that the agent's count did not sort, because of a fault in its path handling. 45 more were notices caused by ForePass's own setting `noInlineConfig` |
| jscpd | 16.3 percent of lines | 25.3 percent of lines | 0 | | | Not sorted. The count includes Markdown and vendored files |
| dependency-cruiser, cycles only | 33 | 1 | 5 | 5 | 0 | Real import cycles |
| knip | 517 | 400 | 6 | 5 | 1 | Unused exports and types were right. The 281 unused files in theme are mostly SCSS that a build script compiles, which knip cannot see |
| markdownlint-cli2 | 55,330 | 43,088 | 0 | | | A taste check, off by default. Line length alone gave 55,045 |
| Squawk | 1,567 | none | 5 | 5 | 0 | Each claim was right, but it applied to migrations that already ran, a schema baseline, and fix scripts |
| html-validate | 245 | 841 | 6 outside style rules | 5 | 1 | Icon-only links without text, and buttons without `type`. 590 findings are style rules, a matter of taste |
| .NET analyzers and Roslynator | 7,550 | none | 6 security findings | 0 | 5 | 1 needs review: raw SQL composed in `RelationshipWalk.cs`. 3,553 are naming rules and 3,419 are performance rules |

The package tools took 15 seconds on Knobby, plus 25 seconds for the build, and 24 seconds on theme. The installs took about 2 minutes.

### What the second half says

- A few rules make most of the noise. `detect-object-injection` gave 75 percent of the ESLint findings. Three .NET rules, CA1707, CA1848, and CA1873, gave 87 percent of the .NET findings. Line length gave 56 percent of the Markdown findings. The default rule list matters more than the choice of tool, and ForePass should choose it by measured noise.
- Vendored code must be found by its content, not only by folder names. Minified files have very long lines, which a check can detect in any target.
- The kind of file changes what a finding means. Test files, documents, build scripts, and vendored code need their own treatment.
- Some rules apply only to new changes. A migration that already ran cannot be made safer. Migration rules should run on migrations that changed since the last run.
- ForePass's own settings can make noise. `noInlineConfig` turned the target's suppression comments into 45 notices.
- Tools lag behind new language releases. typescript-eslint did not support TypeScript 7. The upgrade script must check these version constraints.
- A restored package folder must keep the same path between the install and the scan, or the build fails.

### Owner decision on suppressions

On 9 December 2026 the owner decided that ForePass honors a suppression comment in the target, such as `eslint-disable` or `#pragma warning disable`, only when the comment gives a reason. The report lists each suppression without a reason. This matches the decision of step 1 that an intentional case needs a suppression with a reason.

### Two corrections to step 3

- The Opengrep rule set `opengrep/opengrep-rules` is archived, and its last commit was on 26 January 2025. Its license is LGPL-2.1 with the "Commons Clause" condition, which the Open Source Initiative does not approve. The Opengrep engine is active, but it has no maintained open rule set. ForePass must write its own Opengrep rules. Step 3 recorded Opengrep as covering "most pattern and data-flow rows", which holds only for rules that ForePass writes.
- Grype covers container images only, not the dependency manifests in source.

## Questions for the owner

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Do you accept the three results and the effort figures? | Yes |
| Q2 | Should step 4 confirm finding K3 with an integration test against PostgreSQL? It needs the `postgres:17` image | No, not in step 4. It is a Knobby task, if you want it |
| Q3 | Do you accept effects E1 to E7 for Draft 4 and the survey? | Yes |
| Q4 | Should ForePass report a defect in a dependency, such as K2, against the target or against the dependency? | Against the target, with the dependency named, because the target is what fails |

## Owner answers on 9 December 2026

| # | Answer |
|---|---|
| Q1 | Yes. The three results and the effort figures stand |
| Q2 | Yes. Confirm K3 against PostgreSQL with the image that Knobby uses locally, `pgvector/pgvector:pg17`. Done on 9 December 2026. The database behaved as the model predicted |
| Q3 | Yes. Effects E1 to E7 go to Draft 4 and the survey |
| Q4 | Yes. ForePass reports a defect in a dependency against the target, and names the dependency |

The owner also asked for a look at four tools, and proposed "codebase understanding" as a third category. The status record holds the facts for research step 5.

## Sources

- Coyote packages on NuGet: https://www.nuget.org/packages/Microsoft.Coyote.Test
- The Coyote repository, issues 524, 534, and 539 on .NET 10 and 11: https://github.com/microsoft/coyote
- TLA+ tools, release v1.7.4: https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4
- SharpFuzz: https://github.com/Metalnem/sharpfuzz
- AFL++ container image: https://hub.docker.com/r/aflplusplus/aflplusplus
- ANTLR 4 C# runtime: https://github.com/antlr/antlr4
