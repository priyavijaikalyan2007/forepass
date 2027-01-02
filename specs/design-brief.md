<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d65640b9-228a-4f23-a668-faac6e3219cb
Created: 2026
-->

<!-- AGENT: Design brief for ForePass. States the problem, scope, architecture, rules, decisions, research plan, and build order. Read before any design or implementation task. -->

# ForePass design brief

- Status: Draft 5, for review. This draft folds in research steps 1 to 9 and the review comments of 12 December 2026
- Date: 12 December 2026. Amended from 16 to 22 December 2026, as the section "Amendments to Draft 5" lists
- Owner: Outcrop Inc (Priya and Vijai Kalyan)
- Repository: https://github.com/priyavijaikalyan2007/forepass
- Readers: engineers, the coding agents that implement this repository, and teams evaluating ForePass
- Writing rules: `instructions/LANGUAGE.md` governs all text, code comments, and report output
- Progress record: `specs/forepass.status.md`

ForePass is the product name. The command and the repository have the name `forepass`.

## Changes from Draft 4

Draft 5 folds in the five review comments of 12 December 2026 and records one new open question. The table groups each change by the section it affects. The brief history of Drafts 3 and 4 lives in `specs/forepass.status.md` and in commit `a0798c4`.

| # | Section | Change |
|---|---|---|
| 1 | Command-line interface, Run comparison | New command `forepass diff`. The option `--baseline` now takes a baseline store location or a run identifier |
| 2 | Configuration | Configuration is hierarchical: a global file at the tool location, a per-target file, and optional per-folder overrides. The global file can only tighten, and it cannot grant a permission |
| 3 | Configuration, Report outputs | A suppression list drops known-noise findings in later runs, separate from the accepted-risk register. A new suppression of any kind appears in `summary.md` and in the diff |
| 4 | Report outputs, Run comparison | New outputs: a self-contained `report.html` and a `diff.md`. The file `findings.sarif` carries the SARIF baseline state of each finding |
| 5 | Tool license policy, AI exploration | A licensed user can run a class C tool as an optional runner when it emits SARIF, and, for a tool that sends code off the machine, when the target configuration permits the provider. CodeQL stays import-only under D12 |
| 6 | Report outputs, Decisions | ForePass runs no language model in its own code. The per-tool passthrough stays the only model use, and it is off by default. Report prose is templated and follows `instructions/LANGUAGE.md` |
| 7 | Language tiers, Selected tools | The deferred tier-2 Java survey in `03-tool-survey.md` names SpotBugs with Find Security Bugs, OWASP Dependency-Check, PMD, and Checkstyle as candidates |
| 8 | Decisions | Add decisions D23 to D28 for the choices of 12 December 2026. Record open decision O9, the machine-integrity question |
| 9 | Research plan | A proposed step 10 covers host and environment integrity, if the scope is accepted |

## Amendments to Draft 5

These changes of 16 to 31 December 2026 change Draft 5. Decisions D26, D29 to D38, D41 to D44, D46, and D47 record changes 1 to 19, and D48 records change 21. Change 20 corrects a fact from research step 8 and needs no decision.

| # | Section | Change |
|---|---|---|
| 1 | Configuration, Report outputs | The setting `inline_suppressions` decides which suppression comments in the target ForePass honors: `always`, the default, `forepass`, or `never`. Each suppression comment is a finding in every mode. This change replaces the decision of 9 December 2026 that ForePass honors a comment only when it gives a reason |
| 2 | Configuration | The accepted-risk register lives in its own file, `forepass-risks.toml`, beside `forepass.toml` |
| 3 | Configuration | People edit TOML files. Outputs and data exchange use JSON. A JSON Schema defines each structure once. A local TOML file and a JSON document from a backend service then load into the same model |
| 4 | Issue categories, Selected tools | Category 19, "Logic correctness", holds likely logic defects that a code pattern shows. It is a universal check |
| 5 | Report outputs | A finding in the maintainability category (6) or the performance and resource category (8) is a note, so it never fails a run. The .NET runner applied this to Roslynator and the performance rules. Each runner now applies it by category, so the .NET dispose rules and the Opengrep rules follow it too. The setting `note_categories` can keep the tool's level for either category |
| 6 | Configuration | A run skips the files that the target's `.gitignore` files exclude. A tracked file is always scanned. The setting `scan_ignored_files` scans the ignored files too. The setting `exclude_paths` takes path prefixes relative to the target root |
| 7 | Configuration, Report outputs | ForePass applies no tool's ignore or settings file from the target, such as `.gitleaksignore`, `.semgrepignore`, or `.bandit`. Each such file is a finding of category 12 |
| 8 | Configuration | The global file is `config/global.toml` beside `tools.lock`, and the option `--global-config` names another file in its place. The per-target file is `forepass.toml` at the target root. Each per-folder file is a `forepass.toml` in a folder below the root, and it acts only on its own folder. The rule settings join the configuration with the first rule that reads them. The target decides its own budget, inline suppression mode, and note categories. A global floor on the minimum tool age and a global ceiling on the request rate hold for every target. This replaces the part of amendment 2 that says the global file can only tighten |
| 9 | Configuration, Report outputs | ForePass honors the settings in a target's tool settings file that describe the target or add checks, such as the Python version, the labels of self-hosted runners, trusted registries, or a custom secret rule. It still drops each setting that hides a finding, such as an ignored rule. A file that holds such a setting is a note in category 12. This refines amendment 7 |
| 10 | Configuration, Report outputs | A `.forepassignore` file in any folder of the target, and the setting `exclude_patterns`, list the paths that a run leaves out, in the syntax of `.gitignore`. A pattern leaves out a tracked file too. The reports name each such file and count the paths it leaves out |
| 11 | Selected tools, Configuration | plpgsql_check runs the target's SQL in a throwaway PostgreSQL database in a hardened, offline container. The setting `postgres_image` names the base image, and the user builds plpgsql_check onto it. The setting `sql_schema_order` or `sql_schema_command` tells ForePass how to build the schema. Without one, the runner skips |
| 12 | Language tiers, Selected tools, Research plan | Java moves from tier 2 to tier 1, with Maven and what the sample identity provider builds on Keycloak: its extensions, its FreeMarker themes, its Java properties files, its service registrations, and its Cloud Run service file. Apache Velocity templates join too, at the user's request, because they are common in Java projects. A new research step 11 surveys the tools. This replaces the tier 2 place that Java took on 9 December 2026 |
| 13 | Selected tools, Configuration | Java tools that read compiled code get it from the target's own build command when its settings name one. Else they get it from ForePass's own build, when the grant `[network] maven = "resolve"` is set. Since 24 December 2026, the grant `[network] gradle = "resolve"` does the same for a Gradle build. Without either, only the source tools run. Decision D42 records it |
| 14 | Command-line interface, Mutation testing | Mutation testing runs in its own command, `forepass mutate`, and PIT runs there by default. A run can cover a slice of the target, by module or by class, and each slice keeps its own runs and baseline |
| 15 | Command-line interface, Fuzz tests | Coverage-guided fuzz tests run in their own command, `forepass fuzz`, and not in the profile `deep` of the code track. Jazzer runs there by default, for 5 minutes on each fuzz test. A run can cover a slice, and the corpus and the failing inputs stay between runs |
| 16 | Selected tools, Configuration | osv-scanner downloads the OSV database only with the grant `[network] osv = "download"` in the target's file. The container with the network reads only seed files that ForePass writes, one package per ecosystem, so nothing of the target leaves the machine. The scan runs with no network. For Maven, it also reads the coordinates that the Java build resolved. Decision D46 records it |
| 17 | Selected tools, Configuration | Dependency-Check downloads the NVD data only with the grant `[network] nvd = "download"` in the target's file. The user chose on 24 December 2026 the Dependency-Check project's mirror as the default source. The value `nvd-feeds` chooses the NVD's own feeds, and `nvd-api` the NVD API. The API key comes only from the environment, by name, as the edge credentials do. The container with the network gets only the data folder. The refresh runs on a copy, and only a refresh that finishes replaces the data. The scan runs with no network. A finding is a warning unless the CISA catalog lists its CVE. The setting `dependency_check_level = "score"` adds an error at a CVSS score of 7.0. Decision D46 covers it |
| 18 | Selected tools, Configuration | ForePass's own Java build also builds a Gradle build, with the grant `[network] gradle = "resolve"` in the target's file. The user chose on 24 December 2026 a grant of its own, since Gradle runs the target's build scripts with the network. The user also chose that the build runs the exact Gradle release of the target's wrapper, and never the wrapper. ForePass downloads it from services.gradle.org and checks Gradle's SHA-256 and PGP signature on each run, and the seven-day rule holds. The user first chose that each toolchain compiles on the image's JDK 21. On 24 December 2026 the user added Temurin 25 to each Java image, for #476. A release of 22 to 25 compiles and runs on JDK 25. A newer release does not compile, and the report names it. A task that asks for a newer JDK, but sets a release of 25 or older, runs on JDK 25 and is named. The user also chose for #475 that a Gradle build gets a new git repository of one commit, and never the target's history |
| 19 | Command-line interface, Mutation testing | New command `forepass init` creates ForePass's test VM, a Lima VM with no shared folder, per decision D47. The setting `test_vm = true` runs PIT's tests there, so a test may start its own containers. The grant `[network] testcontainers = "pull"` lets the VM download their images through read-only mirrors. The user chose on 26 December 2026 rootless Podman, the mirrors, and netavark with aardvark-dns |
| 20 | Selected tools, Concurrency correctness, Report outputs | Infer's RacerD detects data races in Java, as research step 8 records since #459. The race-detection limit applies outside Java. `not-tested.md` says whether RacerD read the Java code of a run (#517) |
| 21 | Selected tools, Configuration | ForePass keeps an unverified TruffleHog finding whose secret holds a word of TruffleHog's word lists, per decision D48. The setting `trufflehog_word_filter` takes `keep`, the default, or `drop` |

## Summary

Coding agents write code faster than a person can review it. The result is a steady flow of common defects: repeated code, missing security attributes, injection flaws, and weak cloud settings. External penetration testers and compliance auditors then spend paid time on defects that a free scanner can find.

This brief describes ForePass, a tool that examines four kinds of target. The targets are a code folder, a live URL, a cloud account, and a built package. Each run produces a report that a coding agent can act on in the target repository. ForePass writes only to one output folder, and it never changes any other file in the target.

The name states the purpose. ForePass is the pass that runs before the expert pass.

The expected value is measurable. When an external tester runs the usual automated scanners on the first day, the scanners find nothing new. The tester then spends the paid time on tenant isolation, business logic, and chained attacks.

The main risks are tool noise, false confidence from clean scans, compromise of the scanners, compromise of the ForePass packages, and loss of source code to a model provider. The sections on production safety, the tool supply chain, package publishing, and AI exploration state the controls.

The decisions of this brief were confirmed through the reviews of 10 November, 9 December, 10 December, and 12 December 2026. The next action is a review of this draft. After Draft 5 is accepted, implementation begins with the Python skeleton and the first runner.

## Terms

This brief uses each term below with one meaning.

| Term | Meaning |
|---|---|
| Target | The thing that a run examines: a code folder, a live URL, a cloud account, or a built package |
| User | The person or team that runs ForePass on a target. The user owns the target configuration, the accepted-risk register, and the output folder |
| Track | One of the four kinds of analysis: code track, live track, cloud track, artifact track |
| Map pre-pass | The stage that builds a static map of the target before the checks run |
| Link stage | The stage that places each finding in its function and component after the checks run |
| Runner | A thin adapter that starts one tool and converts the tool output to SARIF |
| SARIF | Static Analysis Results Interchange Format, a standard JSON format for findings |
| Finding | One reported defect, with a rule, a location, a severity, and a stable fingerprint |
| Lead | A possible defect that an AI model reported and that no repeatable proof confirms yet |
| Proof | A repeatable record that shows a defect: a failing test, or a request and its response |
| Fingerprint | A stable identifier that lets two runs recognize the same finding |
| Baseline | The findings of an earlier run, used to label each finding as new, existing, changed, or fixed |
| Normalizer | The component that merges runner output, removes duplicates, and compares against the baseline |
| Baseline store | The place that holds an earlier run's results: a local path, an object-store location, or a Git reference |
| Run diff | A mechanical comparison of two runs that reports each new, existing, changed, and fixed finding |
| Target configuration | The file that states a target's profiles, environments, tenancy model, rule settings, and other per-target facts |
| Suppression | A ForePass configuration entry that drops a known-noise finding from later runs, by rule, tool, and path. It differs from the accepted-risk register, which records a real finding the user chose not to fix |
| Universal check | A guide rule that a tool can check without judgment, such as a required marker |
| Taste check | A guide rule that needs judgment, such as "explain intent in a comment". Taste checks are off by default |
| Fixture corpus | A set of code that proves each rule. Each rule has a defective case it must report and a clean case it must not report |
| Tool lock file | The file `tools.lock`, which records the exact version, checksum, and license class of each tool |
| Custom analyzer | An analysis tool that ForePass builds and maintains, such as a Roslyn analyzer or a Maven plugin |
| ForePass package | A library that ForePass publishes for a target to reference, such as a custom analyzer or a fuzz support library |
| Fuzz harness | A small program that feeds generated input to one function and reports each failure |
| Mutation test | A test run that changes the target code in small ways and checks that a test fails for each change |
| Discovery run | A run that looks for forgotten hosts of a target, off by default, limited to listed domains and public sources |
| Agent brief | A report file written for a coding agent, with findings grouped by the fix that removes them |
| Accepted-risk register | The list of findings that the user decided not to fix, each with a reason and a review date |
| Pre-engagement pack | A bundle of evidence that the user gives to an external tester before a paid test starts |
| Instructions template | The repository `priyavijaikalyan2007/instructions`, which supplies guides and layout rules |

## Problem

The first example target is a multi-tenant web application with its own identity provider. Coding agents build it, and it deploys continuously to Google Cloud Platform (GCP). Amazon Web Services (AWS) and Microsoft Azure are planned.

Three facts create the problem. First, agents produce defects of known types at high volume. Second, a team often cannot answer basic questions about production. One such question is whether the Swagger endpoint in production requires authentication. Third, enterprise customers require evidence of security before they buy.

Paid experts can answer these questions, but that use of their time has a poor return. When experts report many basic defects, the difficult defects receive less attention and are harder to see in the report.

ForePass is itself a tool. A team uses it on its own repositories and services. The sample application is the first example target, not the only target.

## Goal and success test

The goal is to remove low-effort and medium-effort defects before a paid expert examines the system. The user continues to pay for external penetration tests and compliance audits.

The success test has three parts:

1. The automated first pass of an external tester reports no finding that ForePass missed.
2. Each finding from a paid test becomes a new rule and a new fixture case within one release.
3. The run history shows continuous scans and the time that the user took to close each finding.

## Scope

ForePass does the following:

- Runs analysis tools against a code folder, a live URL, a cloud account, and a built package
- Runs fuzz tests, mutation tests, and AI exploration against targets that permit them
- Imports findings that GitHub already produces for the target repository
- Publishes packages that a target can reference for analysis in each build
- Produces reports in SARIF, in Markdown, and in a self-contained HTML file
- Compares a run against an earlier run and reports the change
- Keeps a run history for each target
- Checks and upgrades its own tools in a controlled way

ForePass does not do the following:

- It does not fix, refactor, or commit to the target repository. It writes only to one output folder.
- It does not replace an external penetration test or a compliance audit.
- It does not detect volumetric denial-of-service attacks. It detects the application weaknesses that make such attacks cheap.

A clean ForePass run does not prove that a target is secure. ForePass finds only the defects that its tools can detect.

## Solution overview

ForePass has four tracks. Each track has its own runners and its own access needs. All four tracks send findings to one normalizer, so one report can compare the code against production.

A map pre-pass runs before the checks. It builds a static map of the target: a graph of calls, imports, and inheritance, the marker index where markers exist, and the entry points. It writes the map to `.forepass/history/<run>/map/`. The outlier checks and the architecture checks read the map.

A link stage runs after the checks. It places each finding in its function and component, and it records the callers, the dependents, the reachability from entry points, and the test coverage. Reachability has three values: reachable through extracted edges, reachable only through inferred edges, and not found. Reachability lowers a finding's priority, but it never hides a finding, because the graph misses dependency injection, reflection, and dynamic dispatch.

```mermaid
flowchart LR
    A[Code folder] --> MAP[Map pre-pass]
    MAP --> R1[Code track runners]
    B[Live URL] --> R2[Live track runners]
    C[Cloud account] --> R3[Cloud track runners]
    D[Built package] --> R4[Artifact track runners]
    A --> X[AI exploration]
    B --> X
    GH[GitHub findings] --> N
    R1 --> N[Normalizer]
    R2 --> N
    R3 --> N
    R4 --> N
    X -->|proof confirmed| N
    X -->|no proof| L[leads.md]
    BL[(Baseline and run history)] <--> N
    N --> LINK[Link stage]
    LINK --> S[findings.sarif]
    LINK --> M[summary.md]
    LINK --> G[agent-brief.md]
    LINK --> DF[diff.md]
    LINK --> H[report.html]
    LINK --> P[Pre-engagement pack]
```

The code track reads source files. Network access is a per-tool setting, and the default is none. The live track sends requests to a deployed service from the outside, as an attacker does. The cloud track reads cloud settings through the provider interfaces and needs read-only credentials. The artifact track checks a built package, such as an Apple application or a container image.

The cloud listing of public services runs before the live phases. It finds addresses that passive discovery cannot see. The user confirms each address before the live track uses it. The scope can name several repositories of one system.

AI exploration is a mode, not a fifth track. It examines a code folder or a live URL with a language model that plans its own tests. The section "AI exploration" states its rules.

The combined report is the reason to keep the tracks in one repository. An example of a combined finding is: "The code declares an authorization attribute, but production serves the endpoint without a token."

## Command-line interface

The command is `forepass`. A Python package supplies the entry point. The root operation scripts, such as `run.sh`, start it. A shell script contains no analysis logic.

| Command | Purpose |
|---|---|
| `forepass code <FOLDER>` | Run the code track against a folder |
| `forepass mutate <FOLDER> [--module <FOLDER>] [--classes <GLOB>]` | Run mutation tests against a folder, or a slice of it |
| `forepass fuzz <FOLDER> [--module <FOLDER>] [--classes <GLOB>]` | Run coverage-guided fuzz tests against a folder, or a slice of it |
| `forepass live <URL> --profile read-only` | Run the live track against a deployed service. Planned |
| `forepass cloud gcp:<PROJECT_OR_ORG>` | Run the cloud track against a cloud account |
| `forepass artifact <PACKAGE>` | Run the artifact track against a built package |
| `forepass explore <TARGET> --provider <NAME> --model <ID>` | Run AI exploration against a code folder or a staging URL |
| `forepass tools upgrade` | Propose new tool versions, test them, and update `tools.lock` |
| `forepass tools check` | Compare `tools.lock` against advisory sources and report required upgrades |
| `forepass pack <TARGET>` | Build the pre-engagement pack from the latest runs |
| `forepass diff <PREVIOUS> <CURRENT>` | Compare two runs and report each new, existing, changed, and fixed finding |
| `forepass init [--cpus N] [--memory GIB] [--disk GIB] [--replace]` | Create ForePass's test VM, where a target's tests may start their own containers |

Common options are `--out <DIR>` and `--baseline <LOCATION>`. The live track adds `--profile` (#516). The option `--out` writes reports outside the target. The option `--baseline` names a baseline store location or an earlier run identifier. By default, ForePass writes to one history folder inside the target, `.forepass/history`, and it commits nothing. ForePass checks before each write that the path is inside the output folder.

Two options set the exit status. The option `--force-fail-on-findings --finding-level <LEVEL>` fails a run on each new finding at the given level or above. The default level is high. The option `--force-success` always reports a pass. The documentation states the meaning of each exit status.

The code track has four profiles:

| Profile | When it runs | What it adds |
|---|---|---|
| `quick` | On each commit | Pattern rules and repeated-code checks |
| `full` | Each night | All static runners and the import of GitHub findings |
| `runtime` | When the target can start | Runtime probes against a local instance |
| `deep` | Each week, or on request | Property-based tests with a time limit. Coverage-guided fuzz tests run in `forepass fuzz`, per decision D44 |

The live track has two profiles. The profile `read-only` sends read-only requests at a limited rate. The profile `read-write` permits active attack payloads and API fuzz tests. The target configuration states which profiles each environment permits. Without a statement, only `read-only` is permitted. The user can permit `read-write` against production for named test tenants that the target configuration allows.

The option `--enable-github-codeql` imports code scanning alerts when the target has them. ForePass never runs CodeQL itself.

The command writes results to stdout and diagnostics to stderr, as `instructions/tools/TOOLS.md` requires.

## Configuration

ForePass reads configuration from three layers. A global file at the tool location sets defaults for a machine or a continuous integration runner. A per-target file states the facts of one target. Optional per-folder files override settings for a path inside a target. A later layer overrides an earlier one. ForePass reads each file and never guesses a value that a file can state.

The layers obey a strict safety rule. The global file sets defaults for settings that grant no access, and the per-target file replaces them. The exception is the seven-day rule: a global floor holds for every target. The global file may not grant a permission. Only the per-target file may name a profile, a permitted hosted provider, a network setting, install consent, or a test tenant. A per-folder file may narrow the excluded paths and the suppressions, for its own folder only. This rule stops one global file from widening access to every target.

The per-target configuration has these sections:

- The output folder. The default is `.forepass/history` inside the target.
- The baseline store: where an earlier run's results live, and the reason ForePass may read them. A remote location needs network access, which is off by default.
- The environments, such as production and staging, and the host of each one.
- The profiles that each environment permits. Without a statement, only `read-only` is permitted.
- The tenancy model and the synthetic test tenants, with the marker that excludes them from product analytics.
- The query-parameter allow-list for the live track.
- The rule settings: the taste checks to turn on and the per-rule settings.
- The scan scope: `exclude_paths`, the path prefixes to leave out, `exclude_patterns`, the patterns to leave out, and `scan_ignored_files`, which scans the files that git ignores. By default, a run skips them. A `.forepassignore` file in any folder of the target lists patterns too.
- The suppression list: each entry names a rule, a tool, an optional version, an optional error text, and the paths it covers. A suppression drops a known-noise finding from later runs. It does not change a tool.
- The inline suppression mode, `inline_suppressions`. The value `always`, the default, honors the suppression comments of each tool, such as `# nosec` or `#pragma warning disable`. The value `forepass` honors only ForePass comments, and each one needs a reason. The value `never` honors no comment. The target's file replaces the global mode. The option `--allow-inline-suppressions` sets the mode for one run, and it may set only a stricter mode. A tool that cannot turn off its own comments limits the stricter modes, and the report and the documentation name each such limit.
- The OpenAPI source: a path or a URL, or an instruction to fetch the specification from a running target.
- The migration folders, so migration rules run only on migration files.
- The network setting for each tool, with the reason the tool needs the network. The default is none.
- The language-model setting for each tool that can use one, with the provider, the model, and the key. The default is off.
- The edge-gate credential for each host that needs one, by kind and by environment variable, never by value.
- The permitted hosted providers for AI exploration, for each target.
- The class C tools that the user is licensed to run, and the provider that each one may use.

The accepted-risk register lives in its own file, `forepass-risks.toml`, beside `forepass.toml`. Each entry names the fingerprint of a finding, a reason, and a review date. A separate file is easy to review, to give to an external tester, and to keep in step with an optional backend.

People edit the configuration, the tool lock, and the register as TOML files. Python reads TOML with no added library, and TOML allows comments. ForePass writes its outputs as JSON, and it exchanges data as JSON. A JSON Schema defines each structure once. A local TOML file and a JSON document from a backend service then load into the same model and pass the same checks. YAML appears only where a tool requires it, such as an Opengrep rule.

ForePass detects languages and file kinds from the file system alone, and it records the result in the report. ForePass does not read a target's prose documents, and it does not read a target's `PROJECT_PROFILE.md`. The target configuration corrects any detection that is wrong.

## Repository layout

The forepass repository is a copy of the instructions template. The template supplies the guides for code style, comments, logging, security, and tests. It also sets the folder layout.

The repository was initialized at commit `8147e30` (10 November 2026). `PROJECT.md` states the project facts. `PROJECT_PROFILE.md` enables one component, `tool`, with the source path `src/` and the state "planned". The folder `src/` is empty. The root operation scripts (`build.sh`, `test.sh`, `clean.sh`, `run.sh`, `package.sh`) are placeholders.

| Path | Content |
|---|---|
| `src/tool/forepass/` | The Python package: entry point, runners, normalizer, report writers |
| `src/` (other paths) | One folder for each ForePass package. The folder convention in `instructions/REPO.md` sets each path |
| `scripts/` | Repository tools from the template |
| `specs/` | This brief, the status record, and the research documents |
| `playbooks/forepass/` | Operator procedures, such as how to add a target |
| `docs/forepass/` | User documentation |
| `instructions/` | The guides from the instructions template |
| `PROJECT_PROFILE.md` | Components, languages, and paths, which select the guides that apply |

The profile has one component for all languages. When the first ForePass package starts, add one component for each package. A separate component gives each package its own languages, paths, and delivery channel.

The instructions template has two roles in this project. First, ForePass obeys the template as a repository. Second, ForePass checks whether a target repository obeys the universal checks that its profile selects. Each rule pack for guide conformance records the template commit that it targets. Taste checks are off by default, and the target configuration turns on the ones a target wants.

## Issue categories

The taxonomy has 19 categories. Research step 1 defined them in `01-taxonomy.md`, with 203 known issues. The user added category 19 on 16 December 2026, and the taxonomy had 204 known issues. Categories 1 to 12 and 16 to 19 apply to the code track. Categories 13 to 15 apply to the live track and the cloud track. The code track reports to them for a service file only, and category 18 also uses the live track.

Later rows raised the count to 235:

- On 17 December 2026, rows T02-15 and T02-16 for shell script and Dockerfile defects, and T06-09 for deprecated calls. Also T19-02, for syntax newer than the declared language version.
- The same day, rows T02-17, T08-13, and T16-11, for the runtime posture of Compose services, so it had 211.
- On 19 December 2026, rows T13-15, T15-08, and T15-09, for Cloud Run service files, so it had 214.
- The same day, rows T02-18 and T19-03 for services files and Keycloak providers, and T02-19, T02-20, and T19-04. The last three are for Keycloak versions and Dependabot coverage, so it had 219.
- On 20 December 2026, rows T02-21 and T02-22, for Maven downloads without transport security and for build extensions, so it had 221.
- On 21 December 2026, rows T01-37 to T01-41, T06-10 to T06-16, and T08-14, so that each SpotBugs bug pattern has a row. A recount found 220 rows before them, not 221, so it had 234.
- The same day, row T06-17, for a malformed documentation comment that Error Prone's Javadoc checks find, so it now has 235.

| # | Category | Examples |
|---|---|---|
| 1 | Code security | SQL injection, inner HTML injection, missing authorization, secrets in code |
| 2 | Supply chain and system security | Vulnerable dependencies, unsafe Dockerfiles, unsafe configuration |
| 3 | AI-specific security | Prompt injection, an agent that can reach tools it must not reach |
| 4 | Concurrency correctness | Data races, defects in optimistic concurrency control, thread pool exhaustion |
| 5 | Contracts and interfaces | REST design, API versioning, JSON and Protobuf serialization, schema migrations |
| 6 | Maintainability | Repeated code with small variations, complexity, dead code, excess code |
| 7 | Architecture conformance | Layer violations, forbidden dependencies, drift from the stated design |
| 8 | Performance and resource use | Unbounded queries, repeated queries in a loop, missing limits |
| 9 | Data handling and privacy | Personal data in logs, data that leaves its trust boundary |
| 10 | Test and documentation quality | Tests that assert nothing, documents that contradict the code |
| 11 | Input handling | A parser that fails on unusual input, weak validation, a lossy conversion |
| 12 | Guide conformance | Code that breaks a universal check in the instructions template, such as a missing marker |
| 13 | Live exposure | Open Swagger or debug endpoints, weak transport settings, forgotten hosts, an origin that a caller can reach without the edge gate |
| 14 | Cloud posture | Permissive roles, shared service accounts, public storage, an ingress setting that exposes the origin |
| 15 | Identity posture | Multi-factor authentication policy, administrator accounts, key age |
| 16 | Resilience and cloud design patterns | A missing retry with backoff, a missing timeout, a missing idempotency key, a missing circuit breaker |
| 17 | Data integrity | A missing foreign key, a missing unique constraint, an unsafe migration, a check the database does not enforce |
| 18 | Accessibility | Missing text alternatives, poor contrast, a control without a name, a page a screen reader cannot use |
| 19 | Logic correctness | `^` used as a power, a comparison that is always true, a nil check after the use, a sort comparison that is not a strict order |

Many guide rules need judgment, for example "explain intent in a comment". Research step 1 sorted the 212 guide rules into 59 universal checks and 153 taste checks. A universal check is one a tool can check without judgment. A taste check needs judgment, and it is off by default.

## Detection methods

Each category needs one or more detection methods. Research step 1 assigned a method to each issue.

| Method | What it does | Typical tool type |
|---|---|---|
| Pattern match | Finds a known code shape | Rule-based static analyzer |
| Data-flow analysis | Follows untrusted input to a dangerous operation | Taint analyzer |
| Outlier check | Finds the member of a group that differs from the other members | Custom rule on the map |
| Metric threshold | Compares a measure, such as complexity, against a limit | Metrics tool |
| Clone detection | Finds repeated code, exact or near-miss | Clone detector |
| Advisory lookup | Compares a component against a vulnerability or license database | Dependency scanner |
| File presence check | Checks that a required file is present or absent | Custom rule |
| Prose lint | Checks a document for broken links, style, or a claim the code contradicts | Document linter |
| Specification lint | Checks an API specification against design rules | OpenAPI or Protobuf linter |
| Specification comparison | Compares two versions of a specification for breaking changes | Specification comparison tool |
| Change analysis | Compares the files in a range of commits for a forbidden change, such as an edit to an applied migration | Commit comparison |
| Regenerate and compare | Runs the target's generator in a copy and compares the output with the committed file | Generator with a diff |
| Database consistency query | Runs the target's own read-only invariant queries against a copy | SQL on a database copy |
| Runtime probe | Sends requests to a running service | Dynamic scanner |
| Fuzz test | Feeds generated input to a function and keeps the input that reaches new code | Coverage-guided fuzzer |
| Property-based test | Checks that a stated rule holds for many generated inputs | Property test library |
| API fuzz test | Generates requests from an API specification and checks each response | Specification-based fuzzer |
| Mutation test | Changes the code in small ways and checks that a test fails for each change | Mutation tool |
| Systematic test | Controls thread schedules to explore interleavings | Concurrency test tool |
| Model check | Explores all states of a written design model | TLA+ and its checker |
| Configuration query | Reads deployed settings and compares them with a benchmark | Cloud posture scanner |
| AI exploration | A language model plans and runs tests, then reports leads | Agent framework with a model provider |
| Finding import | Reads findings that another service already produced | GitHub interfaces |

The outlier check is the method for "inconsistent" defects. An example is one controller without the authorization attribute that nine sibling controllers have. No surveyed tool provides this check. It is custom work and the main original value of ForePass.

ForePass chooses the default rules of each tool by measured noise. It leaves out or demotes noisy rules, such as the Opengrep rule `security/detect-object-injection`. Naming rules and Markdown style are taste checks, so they are off by default.

ForePass treats file kinds as separate. It detects vendored and minified files by content, such as very long lines, as well as by folder name. It treats tests, documents, build scripts, and vendored code as separate kinds. It runs migration rules only on the migrations that changed since the last run.

Several categories use an OpenAPI specification. No sample repository commits one. ForePass fetches the specification from a running target, or it reads a path or a URL from the target configuration.

## Language tiers

The tiers set the order of work. A tier is complete when each applicable category has a runner for each language in the tier. Tiers apply to each language, not to each repository.

| Tier | Languages and artifacts |
|---|---|
| 1 | C#, TypeScript, JavaScript, Python, Java, SQL (PostgreSQL), Dockerfiles and base images, shell scripts, Markdown documents, GitHub Actions workflows, and the dependency manifests and lock files of each ecosystem, Maven's `pom.xml` among them. With Java: Keycloak extensions and themes, FreeMarker and Velocity templates, Java properties files, `META-INF/services` registrations, and Cloud Run service files |
| 2 | HTML, CSS, SCSS |
| 3 | Go, Swift, Rust |

Apple targets need Swift, which is tier 3. Java is in tier 1 since 18 December 2026, per decision D41. The sample identity provider is Java on Keycloak, and it decides who can sign in. New problems with Java, and with Keycloak above all, showed that the universal security checks alone are not enough. The identity provider holds Java 21 built with Maven, the Keycloak extensions that it adds (an authenticator, a client registration policy, a protocol mapper, a realm resource, and token handoff signing), a FreeMarker login theme with its message files, and a Cloud Run service file. Keycloak is a framework, as ASP.NET is for C#, so the checks of its extension points and its themes belong to the survey too. Apache Velocity templates are common in Java projects, so the survey covers them as well, though the sample identity provider has none. Research step 11 surveys the tools for each category. The candidates of the earlier tier 2 survey in `03-tool-survey.md` are SpotBugs with Find Security Bugs, OWASP Dependency-Check, PMD, and Checkstyle. CSS stays in tier 2. The artifact track runs on its own, on macOS. Kotlin with Gradle joins when Android leaves its hold, in issue #2.

## Tool license policy

ForePass sorts each tool into one of three license classes. The file `tools.lock` records the class of each tool.

| Class | Definition | Rule |
|---|---|---|
| A | Open source under a license that the Open Source Initiative approves | Default. The core of ForePass runs with class A tools only |
| B | Free to use, but proprietary or source-available | Optional runner. The target configuration must enable it |
| C | Paid product or paid service | Optional. ForePass imports its findings. A licensed user can also run it. ForePass never depends on it |

The policy has one purpose. A license change by one vendor must not stop ForePass. The Semgrep license change of late 2024 is an example of that risk.

A class C tool runs only when three conditions hold. The user states in the target configuration that the user is licensed to run it. The tool emits SARIF or another parseable format. For a tool that sends code off the machine, the target configuration permits that provider, under the same list that governs AI exploration. A class C run is off by default. The findings of a class C tool enter as findings, like an imported GitHub alert, not as leads that need a proof under D13. CodeQL stays import-only under D12, because its license covers private code only through a paid GitHub product, which ForePass does not run.

Research step 3 confirmed that SonarQube Community Build is class A. Its license is LGPL-3.0, which the Open Source Initiative approves. SonarQube Cloud and the paid editions stay class C. ForePass can use Community Build as an optional runner for the category "Maintainability". Its security value in the free edition is low, because taint analysis needs a paid edition. Opengrep provides taint analysis in class A.

## GitHub findings

The search on 10 November 2026 gave these facts about GitHub:

- Dependabot alerts, security updates, and version updates are free on each GitHub plan, for public and private repositories.
- CodeQL code scanning is free for public repositories only. For a private repository, CodeQL needs the product GitHub Code Security.
- GitHub Code Security is an addition to the Team plan or the Enterprise plan. Its listed price is 30 United States dollars for each active committer each month.

ForePass therefore imports findings and does not run CodeQL itself. When a target repository has Dependabot alerts or code scanning alerts, ForePass reads them through the GitHub interfaces. The normalizer merges them with the other findings. This design keeps CodeQL in class C: useful when present, never required.

The forepass repository is public, so CodeQL is free for ForePass itself. A private repository, such as the source of the sample application, needs the paid product. Whoever owns the target decides whether to buy it. The option `--enable-github-codeql` imports code scanning alerts when the target has them.

## Selected tools

Research step 3 surveyed the tools, and research step 8 built the coverage matrix. The file `03-tool-survey.md` and the file `tools.lock` are the authority for each tool, its version, its license class, and its state. The table below lists the selected class A tools for each category. Each tool is pinned in `tools.lock`.

| # | Category | Selected tools |
|---|---|---|
| 1 | Code security | Opengrep for all tier 1 languages. .NET analyzers, Roslynator, and Security Code Scan for C#. Bandit and Ruff for Python. ESLint with typescript-eslint, eslint-plugin-security, and eslint-plugin-no-unsanitized for JavaScript and TypeScript. gitleaks, TruffleHog, and detect-secrets for secrets. actionlint for script injection and passwords in GitHub Actions workflows |
| 2 | Supply chain and system | osv-scanner, pip-audit, Syft, retire.js, ScanCode, Checkov, hadolint, zizmor, actionlint, ShellCheck, OpenSSF Scorecard, and GuardDog. Grype for image vulnerabilities, in the artifact track |
| 3 | AI-specific security | garak and promptfoo for prompt-injection probes. assay for Model Context Protocol tool calls. Strix for AI exploration |
| 4 | Concurrency correctness | Coyote for a written systematic test on .NET. TLA+ for a model check. Infer's RacerD for data races in Java. Data races outside Java have no tool at level L1 |
| 5 | Contracts and interfaces | vacuum and Spectral for OpenAPI lint. oasdiff for OpenAPI comparison. buf for Protobuf |
| 6 | Maintainability | jscpd and PMD CPD for clones. knip for JavaScript and TypeScript. vulture for Python. The template metrics tool for complexity. SonarQube Community Build is optional |
| 7 | Architecture conformance | dependency-cruiser for JavaScript and TypeScript. import-linter for Python. ArchUnit and jdeps for Java. graphify and the marker index for all. The outlier check is a custom analyzer |
| 8 | Performance and resource use | k6 for load. Opengrep rules and the .NET analyzers for the code rows. The query-in-loop check is a custom analyzer on the map |
| 9 | Data handling and privacy | Opengrep data-flow rules. The authorization matrix and the outlier checks are custom analyzers |
| 10 | Test and documentation quality | StrykerJS, Stryker.NET, mutmut, and PIT for mutation. lychee, markdownlint-cli2, and Vale for documents |
| 11 | Input handling | SharpFuzz for .NET, Atheris for Python, Jazzer.js for Node.js, and Jazzer for Java. Hypothesis, fast-check, and FsCheck for property tests. Schemathesis and RESTler for API fuzz tests |
| 12 | Guide conformance | The marker index for the universal checks. Rule packs for the taste checks |
| 13 | Live exposure | ZAP, Nuclei, testssl.sh, k6, and subfinder |
| 14 | Cloud posture | Prowler and Steampipe. Cloud Custodian is optional, in dry run only |
| 15 | Identity posture | Prowler and Steampipe |
| 16 | Resilience and cloud design patterns | Opengrep rules for the code rows. Steampipe queries for the cloud rows. This category is mostly custom |
| 17 | Data integrity | Squawk for unsafe migrations. The framework's own drift check. The database consistency query runs the target's invariant queries on a copy |
| 18 | Accessibility | axe-core, Lighthouse, Pa11y, and IBM Equal Access Checker against the running pages. html-validate for HTML, eslint-plugin-jsx-a11y for JSX, and Stylelint for CSS. Static template rules for plain DOM code. The FreeMarker and Velocity template checks, for an image without alternative text and a form field without a label |
| 19 | Logic correctness | Opengrep with the vendored pack `dgryski-semgrep-go` for Go. ESLint core and typescript-eslint rules for JavaScript and TypeScript. The .NET analyzers and Roslynator for C#. Ruff for Python. ShellCheck for shell scripts. actionlint for GitHub Actions workflows. hadolint for Dockerfiles. Docker Compose `config` and a ForePass port check for Compose files, dclint for their image tags, and KICS for the runtime posture of their services. SQLFluff for SQL. plpgsql_check for the body of each PL/pgSQL function, in a throwaway database that the target's schema builds. Jinja, Nunjucks, Handlebars, ejs-lint, and djLint for template files, and the .NET build for Razor files |

A clean accessibility run is weak evidence, like a clean AI exploration run. The live engines check only the pages a run reaches.

For AI exploration, Strix is the working framework. Research step 7 ran it and it found real findings. Shannon and ARTEX are tracked as follow-up work, in issues #4 and #5. A framework needs only a target endpoint. Its model settings come from environment variables or options.

Four facts from the research set the tool choice:

- Opengrep is the default static analyzer, not Semgrep Community Edition. Opengrep is a fork from January 2025 that keeps cross-function taint analysis and fingerprints free.
- Prowler has fewer checks for GCP than for AWS. One count lists 79 checks for GCP and 576 for AWS. ForePass writes the missing GCP checks from the Center for Internet Security GCP benchmark. It writes them as Steampipe queries or Prowler custom checks, and offers them to the Prowler project.
- Grype and Syft cover images. Trivy stays out of the core.
- Lean stays out of scope. The section "Position on formal methods" gives the reason.

The excluded tools are:

| Tool | Reason to exclude |
|---|---|
| Trivy | A malicious release, v0.69.4, appeared in March 2026. Grype and Syft cover its rows |
| Infer# | Inactive since 2023. It builds on the .NET 6 software development kit, which reached end of support in 2024 |
| CAI | Named in surveys, but inactive |
| ScoutSuite | A recent review describes the project as inactive |
| PentAGI | Its compose file runs the main service as root and mounts the Docker socket, which is root on the host |
| archify | Not used in the knowledge layer. The archify diagram skill is a candidate for the later visual report |
| Lean | Out of scope. It fits algorithms with a stable mathematical statement, which application code rarely has |

## Custom analyzers

Where no existing tool detects an issue, ForePass can contain its own analyzer. Examples are a Roslyn analyzer for C#, a Maven plugin for Java, and a Java annotation with its processor.

For each coverage gap, use the lowest level in this list that closes the gap:

1. Use an existing tool with its standard rules.
2. Write a rule for an existing tool, such as an Opengrep rule or a Spectral rule.
3. Build a custom analyzer.

A custom analyzer costs more than a rule. It needs a build, tests, a release, and maintenance for each new language version. Level 3 is therefore correct only when a rule cannot express the check. An outlier check that needs type information is one such case.

Research step 8 found 11 gaps. Category 19 added gap G12 on 16 December 2026, and decision D41 added gap G13, for Java and Keycloak, on 18 December 2026. The same day, logic rules began to run for C#, TypeScript, JavaScript, and Python. On 17 December 2026, shell, SQL, PL/pgSQL, Dockerfiles, and CI workflows followed. The main custom work is the outlier check and the authorization matrix, which run on the map. The other custom work is the architecture drift check, the performance shapes, the marker checks, and the GCP checks that Prowler lacks.

## ForePass packages

ForePass delivers each custom analyzer and each fuzz support library as a ForePass package. A target references the package from a package registry, such as NuGet or Maven Central. This method is the standard way to deliver a Roslyn analyzer or a Maven plugin.

The package design has two parts that work together:

- The package runs in each build of the target and in the editor. A coding agent sees a defect in the same session that created it.
- The ForePass run does not depend on the package reference in the target. The ForePass run uses its own version of each analyzer, and it is the authority.

ForePass writes nothing to the target outside the output folder. The agent brief contains a "proposed package reference", and the coding agent in the target repository adds it.

A target can weaken the check. An agent can remove the reference, select an old version, or add a suppression. Each ForePass scan therefore checks three conditions and reports a finding when one fails:

1. The target references each ForePass package that its languages need.
2. The version of each reference is equal to or later than the minimum version.
3. The target contains no new suppression of a ForePass rule.

When the target and the ForePass run use different versions of one analyzer, the report states both versions.

Three rules apply to the content of each package:

1. Make each analyzer a development dependency only, and each fuzz support library a test dependency only. No ForePass code then appears in the product binary of the target.
2. Keep the fuzz support library thin. It supplies a marker for fuzz targets, base classes for a harness, and adapters for existing fuzz tools. It does not contain a fuzzer.
3. Where a fuzz tool already supplies a marker, use that marker. Jazzer supplies `@FuzzTest` for JUnit, and its own harness method `fuzzerTestOneInput`. ForePass finds Java fuzz tests by these two markers (#461).

The package names use the domain outcrop.us, which Outcrop Inc owns:

| Registry | Proposed name | State on 10 November 2026 |
|---|---|---|
| Maven Central | Group identifier `us.outcrop.forepass`, under the namespace `us.outcrop` | Sonatype verifies the namespace through a DNS TXT record on outcrop.us |
| NuGet | `Outcrop.ForePass.*` | Free to publish. A request to reserve the prefix follows the first release |
| npm | `@outcrop/forepass-*` | Not checked. Another publisher can own the scope `@outcrop` |
| PyPI | `outcrop-forepass` | Not checked |

The namespace `us.outcrop` covers each later project of Outcrop Inc. A separate subdomain is not necessary for Maven Central. The subdomain forepass.outcrop.us is useful for the documentation site and for the project URL in package metadata.

NuGet can refuse a request to reserve `Outcrop.*`, because NuGet advises against a reservation of a common word. The narrower prefix `Outcrop.ForePass.*` has a better chance.

The order of package work is:

1. Publish to a private feed first, such as GitHub Packages. Rules change often in the early period.
2. Start with NuGet, because C# is in tier 1.
3. Add npm, PyPI, and Maven Central packages when a tier 1 gap needs them.
4. Move to the public registries when the rule identifiers are stable.

## Rules for publishing packages

A package on a public registry is a supply chain risk for each repository that references it. A person who takes a publish credential can put harmful code into each target. The Trivy incident in March 2026 followed that pattern.

ForePass obeys these rules for package publishing:

1. Own each registry account as Outcrop Inc, with a role mailbox at outcrop.us. Do not publish from a personal account.
2. Enable multi-factor authentication on each registry account.
3. Publish only from the release pipeline. Use short-lived credentials, and do not store a long-lived publish key.
4. Sign each package where the registry supports a signature.
5. Protect the registrar account for outcrop.us with multi-factor authentication and a registrar lock.
6. Reserve the four package names before the first public statement about ForePass.
7. Do not change a published version. Publish a new version for each change.

> CAUTION: Protect the DNS records of outcrop.us. A person who controls those records can claim the Maven Central namespace and publish harmful packages under it.

## Fuzz tests

A fuzz test feeds generated input to code and reports each crash, hang, or broken rule. It finds defects in input handling that pattern rules miss. Examples are a parser that fails on a rare character, a validator that accepts a malformed value, and a conversion that loses data.

ForePass uses three kinds of fuzz test:

| Kind | Target | When it runs | Candidate tools |
|---|---|---|---|
| Coverage-guided fuzz test | One function, through a fuzz harness | `forepass fuzz`, per decision D44 | SharpFuzz, Atheris, Jazzer.js, Jazzer |
| Property-based test | One function, with a stated rule | Code track, profile `deep` | Hypothesis, fast-check, FsCheck |
| API fuzz test | A running service, from its OpenAPI specification | Code track profile `runtime`, live track profile `read-write` | Schemathesis, RESTler |

The API fuzz test needs no code in the target, because the OpenAPI specification supplies the inputs. ForePass can therefore run it without help.

The other two kinds need a fuzz harness or a property for each function. That code belongs to the target repository, as a test. The target references the ForePass fuzz support library, and the coding agent writes each harness with it.

ForePass reports a "proposed fuzz target" finding that names a function and the reason. The reason can be that the function parses, validates, deserializes, or converts untrusted input. The finding states the property in plain words, so a person can judge it before a run. ForePass finds each existing harness by its marker and runs it.

Five rules apply to fuzz tests:

1. Set a time limit for each harness. A fuzz test has no natural end.
2. Store each failing input as a file in the run output. The file is the proof.
3. Keep the set of useful inputs between runs, so that each run starts from the earlier progress.
4. Replay each crash on a build without instrumentation, and group the crashes by their stack. This step removes false crashes and duplicates.
5. Check each harness once against a broken copy of the code. A harness that finds no defect in broken code is not a valid harness.

Jazzer for Java follows rules 1 to 3 (#461). It replays each failing input on its own before it reports it, and groups the failures by Jazzer's deduplication token, which hashes the stack. The replay runs under Jazzer, since a bug detector finding needs Jazzer's hooks. Rule 5 is not yet built (#322).

> CAUTION: Do not run an API fuzz test against a production host, unless the target configuration names the test tenants that own the data. Generated requests can create, change, or delete data.

## Mutation testing

Mutation testing checks the strength of a test suite. It changes the target code in small ways, such as a changed operator or a removed line. It runs the test suite for each change. A change that no test catches shows a weak test.

Mutation testing is a separate category of run. It works on a copy of the target outside the target folder. It runs the target's own clean, build, and test commands. The expected use is a weekly run in continuous integration, because a full mutation run is slow.

The candidate tools are StrykerJS for JavaScript and TypeScript, Stryker.NET for C#, mutmut for Python, and PIT for Java.

The command `forepass mutate` runs it, per decision D43. PIT runs for Java today. It builds with ForePass's own Maven build, which compiles the tests on a copy of the target. A target whose settings name its own build command is not yet covered (#468). With the setting `test_vm = true`, PIT runs the tests in ForePass's test VM, where a test may start its own containers, per decision D47.

## AI exploration

AI exploration uses a language model that plans tests, runs them, and reports what it found. Its purpose is to reach defect classes that fixed rules detect poorly, such as broken tenant isolation and abuse of business logic.

The provider and the model are configuration. The user can select a hosted model or a local model for each run.

```
forepass explore <TARGET> --provider <NAME> --model <ID> --budget <LIMIT>
```

Strix is the working framework. Research step 7 ran Strix against a staging copy of the sample application and it found real findings. Strix has an Apache 2.0 license, it runs in Docker, and it accepts hosted providers and local models. Shannon and ARTEX are candidates that are not yet usable, tracked in issues #4 and #5. A framework needs only a target endpoint.

Three facts limit the choice of model:

- Claude Mythos 5 is not available through the public Anthropic interface. Anthropic limits access to organizations that it approves through its Project Glasswing program.
- The generally available models have safeguards that can refuse some offensive security tasks. Research step 7 measured the cost and the behavior of two providers, Kimi K3.1 Pro and GLM-5.4.
- GLM and Kimi are products of Zhipu AI and Moonshot AI, which are companies in China. A hosted call sends the prompt content to that provider. Enterprise customers can ask where source code was sent.

ForePass obeys these rules for AI exploration:

1. Record a lead as a finding only after a proof confirms it. Write each lead without a proof to `leads.md`.
2. Run the agent in an isolated full virtual machine that has its own kernel. The host is a Linux machine with the kernel-based virtual machine, or a Mac on Apple silicon with Apple's Virtualization framework. The user creates the virtual machine, or ForePass creates it with the user's consent. Root inside a container is acceptable only when the container has no privileges on the host.
3. Give the agent test accounts only. Do not give it production credentials or cloud credentials.
4. Set a limit on tokens, cost, and time for each run. Stop the run at the limit. The default cost limit is 2.50 United States dollars for each run, and the target configuration can change it.
5. A local model is permitted by default. For each target, the user lists the hosted providers that can receive its source code. Refuse a hosted provider that the list does not contain.
6. Record the provider, the model, and the model version in `run.json`.
7. Convert each confirmed finding into a rule and a fixture case, when a rule can express it.

> CAUTION: Do not run AI exploration against a production host, unless the target configuration names the test tenants. An agent that runs its own tests can change or delete data.

AI exploration is not repeatable in the way that a rule is. Two runs with the same model can report different leads. For that reason, a clean exploration run is weak evidence, and the report must not present it as a pass. The proof requirement in rule 1 is the control against false leads.

Two vendor products perform a similar task and are class C. OpenAI publishes a Codex Security command-line tool. A licensed user can run it as an optional class C runner, under the rules in the section "Tool license policy". Because it sends the target's code to OpenAI, it needs the same permitted-provider entry that a hosted exploration run needs. Claude Security runs as a service inside Claude Enterprise, so ForePass imports its findings until a runnable form exists.

## Artifact track

The code track and the live track check source and a running service. The artifact track checks a built package. A built package can fail in ways the source cannot show. The track covers two kinds of package: an Apple application and a container image.

For an Apple package, the track checks a built package for macOS, iOS, and iPadOS. It runs on macOS and uses the Apple toolchain. Research step 9 defined 11 checks in `09-apple-artifact-track.md`:

- The signature is present, uses a Developer ID, and seals the resources.
- A notarization ticket is stapled, and Gatekeeper accepts the package.
- The hardened runtime is on, and library validation is on.
- The entitlements are least-privilege, with no dangerous exception.
- Each privileged component, such as a helper, a daemon, an XPC service, or a system extension, is declared and signed.
- The package carries no embedded secret.
- The track records a component list of the bundle.
- The privacy manifest is present and complete.
- The export-compliance declaration is present.
- The release has SLSA provenance.
- The optional runtime checks observe network and file access in a macOS virtual machine and the Simulator. They are off by default.

The Apple toolchain is the authoritative tool for a signature and a notarization ticket. The tools are `codesign`, `spctl`, `stapler`, `otool`, and `plutil`. They are macOS-only and Apple-proprietary, so they are not class A. This track accepts that as an exception, because no class A tool reads a signature or a notarization ticket, and the tools ship with Xcode.

For a container image, the track checks the built image, not the Dockerfile source. Grype scans the image for vulnerable packages. Syft builds the image's component list. TruffleHog and gitleaks scan the image layers for secrets. The Dockerfile source linting, with hadolint and Checkov, stays in the code track. The built image is a built artifact, so its checks belong to the artifact track.

The track checks the target's release provenance in two ways. First, it reads the release workflow statically. Second, it verifies the shipped files, with `slsa-verifier`, `cosign verify-attestation`, or `gh attestation verify`.

## Position on formal methods

TLA+ and Lean verify a written model of a design. They do not verify the code. A person or an agent must write the model, and that work belongs to the target repository.

Research step 4 ran a TLA+ model that was derived from code with clear comments. The model found a real gap in the ordered-drain logic of the sample application in minutes. An earlier study from June 2026 measured 8.6 percent semantic correctness. That figure applies to models written from prose, not to models derived from code. A model derived from code is more reliable.

This brief assigns each concurrency concern to the least costly method that detects it:

| Concern | Method | Formal |
|---|---|---|
| Data races | Infer's RacerD for Java. No tool at level L1 in any other language. ForePass records the gap | No |
| Interleaving defects in optimistic concurrency control | Systematic test (Coyote, .NET only) | No |
| Design of a concurrency or workflow protocol | Model check (TLA+) | Yes |
| Thread pool exhaustion | Rules for blocking calls on asynchronous code, plus load tests | No |
| Data leakage | Data-flow analysis | No |
| Performance | Query rules, profiles, benchmarks | No |

Data races have no automatic detector at level L1 outside Java. For Java, Infer's RacerD detects races across methods since #459. Infer#, the only static race analyzer for .NET, is excluded for being inactive since 2023. Coyote runs a written systematic test of one named path, which is a different method. ForePass records the race-detection limit in `not-tested.md`, and says whether RacerD read the Java code.

everystate is a candidate model checker that needs no Java. TLC, the standard TLA+ checker, needs Java. everystate belongs to verification, not to the map pre-pass. Research step 5 compared everystate with TLC on the model from step 4.

Lean is out of scope for now. Lean fits algorithms that have a stable mathematical statement, and application code rarely has one.

A systematic test or a model must be written for each target. ForePass therefore reports a "proposed verification" finding that names the code path and the property to verify. The coding agent in the target repository writes the test or the model.

## Repository knowledge layer

The repository knowledge layer is the map pre-pass and the link stage. The map pre-pass builds a static map of the target before the checks. The link stage places each finding in that map after the checks. The outlier check and the architecture rules depend on the map.

The map pre-pass uses two tools:

- graphify parses the code and writes a graph of calls, imports, and inheritance. By default graphify runs code only, with `GRAPHIFY_BACKEND=none` and no provider keys in its container. The user may turn on its language-model backend in the target configuration.
- The marker index in the instructions template writes semantic markers to a SQLite file. Each repository from the template already contains it.

ForePass detects entry points itself from framework knowledge, and it adds `@entrypoint` markers where they exist. The link stage records reachability from each entry point.

ponytail and archify are not part of ForePass. ponytail reduces the amount of code that an agent writes, so it belongs to the coding team that owns the target. archify is not used in the knowledge layer. The archify diagram skill is a candidate for the later visual report.

## Rules for production safety

> CAUTION: Use only the profile `read-only` against a production host, unless the target configuration names the test tenants. Active scan payloads can change or corrupt data.

> CAUTION: Limit the request rate of each live runner. An unlimited scan can slow or stop the production service.

The live track obeys these rules against production:

1. Send only read-only HTTP methods unless a test account owns the data.
2. Use an approved list of Nuclei templates. Do not run the full template library.
3. Use synthetic test tenants for the authorization matrix. Mark them so that product analytics exclude them.
4. Record each request batch in the run history, with the time and the source address.
5. Do not run fuzz tests or AI exploration against a production host, unless the target configuration names the test tenants.

The authorization matrix is a custom runner. It calls each operation in the OpenAPI specification without a token, with a cross-tenant token, and once for each role that the target defines. It reports each response that returns data the caller must not see.

Some hosts sit behind an edge gate, such as Cloudflare Access. The target configuration names the edge credential for each such host, by kind and by environment variable, never by value. ForePass gives the credential only to the containers that contact that host, through a file on a temporary file system. No record holds the value. The credential passes the edge gate only, and it does not change the profile. ForePass compares a protected path through the edge and at the origin. The comparison finds an origin that accepts traffic that did not pass the gate. The cloud track reads the ingress setting for the same purpose.

Discovery of forgotten hosts is a separate category of run. It is off by default. It looks only at the domains that the target configuration lists and at public sources. The user confirms each host it finds before the live track uses it.

## Rules for the tool supply chain

A repository that runs many scanners is itself a target. On 19 March 2026, attackers put credential-stealing code into official releases of the Trivy scanner. They also changed 75 of the 76 version tags of its GitHub Action.

ForePass obeys these rules:

1. Record the exact version, the checksum or image digest, and the license class of each tool in `tools.lock`.
2. Run each tool in a container. No container runs as root. Each runs as a user that is not root, with no added privileges and a read-only root file system. Each also runs with an init process, so that a crashed tool ends. Set each tool's telemetry opt-out.
3. Network access is a per-tool setting that the user controls in the target configuration. The default is none. The setting lists why the tool needs the network. TruffleHog verification is the example: it contacts the hosts that the target names.
4. Give no runner access to secrets that the runner does not need.
5. Use short-lived, read-only cloud credentials through workload identity federation. Do not store a key.
6. Pass a tool's language-model capability through only when the user turns it on for that tool. The setting names the provider, the model, and the key. Only that tool's container receives the key and the network access. The default is off. The report names each tool that used a language model.
7. Install Python tools with `--only-binary=:all:` and `--uploaded-prior-to`, so the seven-day rule covers every dependency and no build script runs.

Tool upgrades are never automatic. A separate script that the user runs, such as `upgrade.sh`, proposes changes to `tools.lock`. It shows the evidence for each tool: the digest, the signature or attestation, the release age, the license, the maintainers, and the archive state of the repository. It runs the fixture corpus, and it writes nothing until the user confirms. A scan never upgrades a tool, and it never adopts a tool release that is less than seven days old.

The command `forepass tools check` reads structured advisory sources. The sources are OSV.dev, the GitHub Advisory Database, the National Vulnerability Database, and the Known Exploited Vulnerabilities catalog of the United States Cybersecurity and Infrastructure Security Agency. It also watches the tools themselves: archived or inactive repositories, license changes, maintainer changes, and tags that move to a new commit. ForePass checks each image digest and file checksum before each run, not only at install. It treats tool output as untrusted data, so it validates each SARIF file and escapes all text in the reports. The command never starts an automated action.

ForePass runs its own cloud checks as Steampipe queries that live in the ForePass repository. It runs them from a ForePass-built image with recorded digests. A setting that a plugin lacks is read from the provider's interface. Cloud Custodian is optional. When it runs, it runs in dry run only, in pull mode, with no actions, and against a read-only account. The documentation explains how to create a read-only account.

Dependency installation is optional and runs only inside a container. ForePass infers a command from the lock file where it can, such as `npm ci --ignore-scripts` or `dotnet restore`. The user can give a different command or turn it off. An install script or a build runs code from the target, so each needs the user's consent. The report lists the tools that could not run without installation.

## Report outputs

Each run writes these files to the output folder:

| File | Reader | Content |
|---|---|---|
| `findings.sarif` | Tools | All findings in one SARIF file, with fingerprints and the baseline state of each finding |
| `summary.md` | People | Counts by category and severity, the new, existing, changed, and fixed findings, and the active suppressions with the count they removed |
| `agent-brief.md` | Coding agents | Findings grouped by fix, each with file, line, rule, the tool's message, and a suggested remedy (#514) |
| `leads.md` | People | Leads from AI exploration that no proof confirms |
| `not-tested.md` | People and testers | The categories, languages, and assets that the run did not examine |
| `diff.md` | People | The change from the baseline: each new, existing, changed, and fixed finding |
| `report.html` | People | A self-contained HTML view of the run, with navigation. Where a map exists, it embeds the map as SVG |
| `run.json` | Tools and auditors | Time, tool versions, package versions, model versions, target identity, and a hash of the outputs |

The agent brief also contains three kinds of proposal: a proposed verification, a proposed fuzz target, and a proposed package reference.

ForePass reports RSA and elliptic-curve cryptography as an informational inventory. The inventory names each use of a cryptographic algorithm that a future quantum computer could break. The inventory never fails a run.

Four rules keep the reports useful. First, a suppression comment in the target code is itself a finding, because an agent can hide a defect that way. The mode `inline_suppressions` decides which comments ForePass honors, and the report lists each comment in every mode. A comment without a reason is a warning, and a comment with a reason is a note. A reason follows the syntax of the tool or language, such as the text after `--` in an ESLint comment. Second, a new suppression of any kind appears in `summary.md` and in the diff. This covers three kinds: a suppression comment in the code, a ForePass suppression entry in any configuration layer, and an accepted-risk entry. No layer can hide a finding in silence. Third, the accepted-risk register is strict. Each entry needs a reason and a review date. Fourth, the run history is append-only, so an auditor can trust the dates.

ForePass writes report prose from templates. It runs no language model to write a report. Text that a tool produced, including a model-driven tool, is quoted as evidence and attributed to the tool, never rewritten as ForePass prose. Supply-chain rule 6 names each tool that used a model. An explore-mode lead is such text, and the report marks it as a lead, never as proven prose. All text that ForePass writes follows `instructions/LANGUAGE.md`, and a fixture prose-lint test over example reports enforces the rule.

## Run comparison

ForePass labels each finding as new, existing, changed, or fixed against a baseline.

An earlier finding is not fixed when the run did not look for it. Its runner, or the part of the runner that found it, did not run. Such a finding is not checked. The run counts it and keeps it in `unchecked.sarif`, and the next run compares against it.

The command `forepass diff <PREVIOUS> <CURRENT>` performs the same comparison over two finished runs, with no new scan. It reads the SARIF of each run, matches findings by fingerprint, and writes `diff.md`. The SARIF baseline-state field carries the machine-readable result as new, unchanged, updated, and absent, so a continuous integration job can read it without parsing prose.

The baseline often lives outside the current run. The baseline store names its location: a local path, an object-store location such as an S3 or GCS bucket, or a Git reference. A remote location needs network access, which is off by default and states its reason in the configuration. ForePass reads the baseline and writes the diff to the output folder. It never writes to the baseline store, and it never pushes to a repository. The continuous integration job that the user owns publishes the results where the user wants them.

## Work with external testers

The pre-engagement pack contains the latest clean scan evidence, the accepted-risk register, the API specification, the results of the authorization matrix, and the architecture view. The pack also contains `not-tested.md` and `leads.md`.

The pack directs the tester to the defect classes that automated tools detect poorly:

- Tenant isolation, which means that one customer cannot reach the data of another customer
- Abuse of business logic, such as a workflow step that a caller can skip or repeat
- Flaws in the authorization design, as opposed to a missing attribute
- Chained defects, where several low-severity findings combine into one serious defect
- Trust boundaries of AI features, such as the resources that an injected prompt can reach

AI exploration examines the same classes at lower cost and lower reliability. Its leads give the tester a place to start. They do not replace the tester.

After each paid test, the user converts each finding into a rule and a fixture case. This step prevents payment for the same class of defect twice.

## Machine and environment integrity

This section records an open question from the review of 12 December 2026. The question is whether ForePass should secure the machine and the environment that it runs on, not only the product that it examines. The concern is a developer workstation, a build machine, or a runtime host that carries a back door. The chain runs from storage to deployment to runtime. Open decision O9 holds the scope question.

One limit shapes any answer. A tool that runs on a compromised host cannot fully trust its own result. The host can tamper with ForePass, its tools, and its reports. The tool-lock digests catch a changed tool binary, but a changed kernel defeats a check in user space. The honest root of trust is the hardware. Examples are a Trusted Platform Module with measured boot, Secure Boot state, the Apple Secure Enclave, and a cloud shielded virtual machine with integrity monitoring. ForePass can raise the cost of a back door and report known signs of one. It cannot promise a clean host.

Part of this chain is already in the brief. The artifact track checks release provenance with SLSA. The cloud track checks production posture. The tool supply-chain rules stop a container from running as root on the host. What is new is the integrity of the developer and build machine, and of the runtime host itself.

A fair answer needs a survey of the defensive tools, which would be research step 10, tracked in issue #6. Candidate directions are host introspection with osquery, and boot and firmware integrity through the platform's attestation. A further direction imports findings from an endpoint detection product as a class C source. The work stays defensive and examines only the user's own machines.

## Assumptions, risks, and unknowns

Assumptions:

- API checks need a specification. If the target has no OpenAPI or Protobuf file, the run must first generate one from the code or fetch it from a running target.
- Runtime checks, fuzz tests, mutation tests, and AI exploration need a target that can start. The target configuration must state the build and start commands.
- The user can create synthetic test tenants in production and a staging environment that matches production.
- The ForePass run can load an analyzer without a package reference in the target. Research step 3 confirmed the C# path. ForePass builds a copy of the target with an MSBuild property that imports a props file from outside the target. The Maven path is confirmed when the work reaches Java.

Risks:

- Clean scans can cause false confidence. The file `not-tested.md` is the control.
- Tool noise can cause readers to ignore the report. The strict accepted-risk register and the noise-based default rules are the controls.
- A gap between the scan scope and the tester scope leaves basic defects for the tester. Discovery of the attack surface in the live track is the control.
- AI exploration can send source code to a provider that a customer does not accept. The provider list for each target is the control.
- AI exploration can report false leads. The proof requirement is the control.
- A stolen publish credential can put harmful code into each target. The rules for publishing packages are the control.
- A change to the instructions template can break the guide-conformance rules. The recorded template commit is the control.
- A compromised host can tamper with ForePass and its reports. This risk is open, in the section "Machine and environment integrity" and in open decision O9.

Unknowns:

- Whether Prowler covers Google Workspace policies for multi-factor authentication. That policy is not a GCP project setting.
- Whether Atheris supports current Python. Research step 8 kept this as gap G11, with a fallback to Hypothesis property tests.
- The rate of false positives for each tool on agent-written code in tier 1 languages.
- Whether the npm scope `@outcrop` and the PyPI name `outcrop-forepass` are free.
- The rules of AWS and Azure for tests against the account of the tester. GCP requires no advance notice.

## Decisions

Decisions already made:

| # | Decision |
|---|---|
| D7 | The product has the name ForePass. The repository and the command have the name `forepass` |
| D8 | The repository uses the instructions template for layout and rules |
| D9 | ForePass can contain custom analyzers |
| D10 | The user continues to pay for external tests and audits |
| D15 | ForePass delivers analyzers and fuzz support as packages. The ForePass run stays independent of them |
| D16 | Package names use the domain outcrop.us, which Outcrop Inc owns |

These decisions were confirmed on 10 November 2026, in a review of each item:

| # | Decision | Reason |
|---|---|---|
| D1 | Run each tool in a container that `tools.lock` identifies by digest | Supply chain control and repeatable runs |
| D2 | Write the normalizer and the runners in Python | The template supports Python tools, and SARIF merge logic is hard to maintain in shell script |
| D3 | Use Opengrep as the default static analyzer | Free taint analysis and fingerprints |
| D4 | Use garak as the default prompt-injection probe. Make promptfoo optional | Vendor independence |
| D5 | Keep the three tracks in one repository with one normalizer | Combined findings across code and production |
| D6 | Exclude Lean and ScoutSuite for now | See the related sections |
| D11 | The core runs with class A tools only. Class B and class C tools are optional | A vendor license change must not stop ForePass |
| D12 | Import GitHub findings. Do not run CodeQL inside ForePass | CodeQL on private code is a paid product |
| D13 | Record an AI lead as a finding only after a proof confirms it | AI exploration is not repeatable |

This proposed decision changed on 10 November 2026:

| # | Decision | Reason |
|---|---|---|
| D14 | By default, do not run fuzz tests or AI exploration against production. The user can permit these runs against production, but only against named test tenants that the target configuration allows | Risk of data change. A named test tenant limits the data at risk |

These decisions were made on 9 and 10 December 2026:

| # | Decision | Reason |
|---|---|---|
| D17 | Implement ForePass in Python | ForePass orchestrates tools and handles SARIF. Python fits that work, and the template supports it |
| D18 | The target configuration lets the user select the tools for a run | The user controls which tools run on the user's own code |
| D19 | The isolated virtual machine is the boundary for AI exploration. Each tool runs with the least privilege it needs inside the machine. Shannon may run with `seccomp=unconfined`, the only such exception | Contain the exploration at the machine boundary, and let each tool run with only what it needs |
| D20 | The AI exploration cost limit defaults to 2.50 United States dollars for each run, and the target configuration can change it | Control the cost of each run |
| D21 | Mutation testing runs on a copy of the target outside the target folder | Mutation testing changes code, so it must not touch the target |
| D22 | The artifact track checks built packages. For Apple targets, the Apple toolchain is an exception to the class A rule | No class A tool reads a signature or a notarization ticket, and the tools ship with Xcode |

These decisions were made on 12 December 2026, in a review of the brief:

| # | Decision | Reason |
|---|---|---|
| D23 | A licensed user can run a class C tool as an optional runner, off by default, when it emits SARIF and, for a tool that sends code off the machine, when the target configuration permits the provider | A user who already has the tool can use it, within the source-exposure control. CodeQL stays import-only under D12 |
| D24 | The command `forepass diff` compares two runs. A baseline store names where an earlier run lives, which extends O1 with an object-store location and a Git reference. Reading a remote baseline is network access, off by default. ForePass writes the diff locally and never pushes | A repeated run needs a mechanical change report, and the earlier run often lives elsewhere |
| D25 | ForePass writes a self-contained HTML report with navigation, and it embeds the map as SVG where a map exists | A single file is easy to open in a browser and to move |
| D26 | Configuration is hierarchical: a global file, `config/global.toml` beside `tools.lock` or the file that `--global-config` names, a per-target `forepass.toml`, and optional per-folder `forepass.toml` files. The global file suggests defaults, and the target's files replace them, including the budget, the inline suppression mode, and the note categories. The minimum tool age and the request rate take the strictest value of any layer. Only the per-target file grants a permission. A per-folder file acts only on its own folder | Flexibility for continuous integration, without a global file that can widen access to every target |
| D27 | ForePass keeps its own suppression list, separate from the accepted-risk register. A new suppression of any kind appears in `summary.md` and in the diff | Noise control without a silent way to hide a finding |
| D28 | ForePass runs no language model in its own code. A tool may use one only through the per-tool passthrough, which is off by default, including `forepass explore`, which passes the named model to the exploration framework. Report prose is templated and follows `instructions/LANGUAGE.md` | ForePass stays a static orchestrator, and its output stays plain and testable |
| D29 | The setting `inline_suppressions` has three modes: `always`, the default, `forepass`, and `never`. Each suppression comment is a finding in every mode | ForePass respects what the user wrote, and a team that wants stricter control chooses it. When the right behavior is unclear, the user decides through a setting |
| D30 | People edit TOML. Outputs and data exchange use JSON. A JSON Schema defines each structure once | No added library for the configuration, comments where people need them, and one model for local files and an optional backend |
| D31 | The accepted-risk register lives in its own file, `forepass-risks.toml` | The register is easy to review, to give to a tester, and to keep in step with a backend |
| D32 | Category 19, "Logic correctness", holds likely logic defects that a code pattern shows, such as `^` used as a power | A logic defect is a correctness defect. No other category fit the Go rules of `dgryski-semgrep-go`, and the tier 1 tools have such rules too |
| D33 | A finding in category 6 or 8 is a note by default, whatever the severity that its rule pack sets. The setting `note_categories` can leave either category out, so its findings keep the tool's level. The setting names no other category | A rule pack can mark a deprecated call as an error. A maintainability or a performance finding is worth fixing, but it does not block a release by default. A team that wants such findings to block a release chooses it |
| D34 | A run skips the files that git ignores, unless the setting `scan_ignored_files` is true. git runs in a pinned image, offline, on a read-only mount | The user wrote `.gitignore`, so ForePass respects it by default. An ignored file can still hold a real secret, such as `.env`, so the user can scan it. Host git would run commands that the target's git config names |
| D35 | ForePass applies no tool's ignore or settings file from the target. Each such file is a note in category 12 | Such a file hides a finding with no trace in the code. The user narrows a run through `forepass.toml`, `.gitignore`, a suppression comment, or the accepted-risk register, and each one shows in the report |
| D36 | ForePass honors the settings of a target's tool settings file that describe the target or add checks, and drops the settings that hide a finding. It reads YAML with `yaml.safe_load` and TOML with `tomllib`, and keeps only values of the expected types. A file that drops a hiding setting is a note in category 12. This refines D35 | A setting such as the minimum Python version or a trusted registry is part of the target's intent, and dropping it misses defects or reports false ones. A setting that hides a finding still leaves no trace in the report, so D35 holds for it. Decided on 17 December 2026 |
| D37 | ForePass applies a `.forepassignore` file from the target, and the setting `exclude_patterns`, in the syntax of `.gitignore`. git matches the patterns in the pinned image, offline. The reports name each file and count the paths it leaves out. This refines D35 | A repository can hold code that it does not own, such as a copied library or generated code, and a prefix list cannot name a pattern. Unlike a tool's ignore file, the file is a statement to ForePass, and every report shows its effect. Decided on 17 December 2026 |
| D38 | plpgsql_check runs the target's SQL, and the setting `sql_schema_command`, only in a throwaway database in a container with no network, a read-only root, no capabilities, and the target mounted read only. ForePass never pulls the PostgreSQL image, and the user names it. ForePass does not guess the order of the schema files. `sql_schema_order` and `sql_schema_command` are permissions, so only the per-target file may set them | It is the first runner that runs the target's code. The SQL can already run a program through `COPY FROM PROGRAM`, so the container is the boundary. The image matches the user's database, so an extension such as pgvector is present. A guessed order would report the errors of a wrong order as defects. Decided on 17 December 2026 |
| D39 | A KICS Compose query that finds an unsafe setting that is present keeps the KICS severity. A query that finds a setting that is absent is a note, and so is the privileged port query, which also reports a container port below 1024. The Docker Compose runner reports a service without a resource limit the same way. The setting `compose_hardening = "required"` keeps the KICS severity for both, and makes a missing limit a warning when `note_categories` leaves out 8 | An absent setting, such as a health check or `cap_drop`, is advice for every service, so as a failure it would fail nearly every Compose file. A present setting, such as `privileged: true`, is a choice that a reviewer must see. A team that requires hardening can say so. ForePass chose the default on 17 December 2026 and reported it to the user |
| D40 | When tools of different origin check the same issue, ForePass runs each check. The merged view of a run counts a finding once when the rules of `categories.SAME_ISSUE_RULES` report it at one file and one line, and names each tool. ForePass leaves out only a tool that is a fork of another, or a rule that reimplements another tool, since they do the same thing | If one tool stops reporting an issue, such as after an update, another still does. Each tool also finds cases that the other misses, such as Compose with override files and dclint in a project that Compose rejected. The user decided this on 17 December 2026 |
| D41 | Java is a tier 1 language, with Maven and with the Keycloak extensions, FreeMarker templates, Java properties files, service registrations, and Cloud Run service files of the sample identity provider. Velocity templates are in scope too. Each applicable category needs a runner for them | New problems with Java, and with Keycloak above all, showed that the universal security checks alone are not enough. The identity provider decides who can sign in. Velocity is common in Java projects. The user decided on 18 December 2026, and added Velocity the same day |
| D42 | ForePass gets compiled Java code in this order. First, the target's own build command and image, when the target's settings name them. ForePass runs that command in a container under the rules of D38. Second, ForePass's own build in its pinned JDK image, when the grant `[network] maven = "resolve"` is set, or `[network] gradle = "resolve"` for a Gradle build. Third, no build: only the source tools run, and the report names the setting that enables the others. Error Prone and NullAway always run in ForePass's own javac pass, with the classpath of the build | The target knows best how it builds, as with `sql_schema_command` for PL/pgSQL. ForePass's own build covers a target that names no command. Error Prone and NullAway must run inside javac, so a finished build alone cannot feed them. The user decided on 18 December 2026 |
| D43 | Mutation testing runs in its own command, `forepass mutate`, where each mutation tool runs by default. A run can cover a slice of the target: some modules, some classes, or both. Each slice keeps its own runs, under `mutate/<slice>/` in the output folder, and compares only with the last run of the same slice | A mutation run reruns the tests for each change of the code, so it takes far longer than the code track. On one public library, PIT was not done after an hour. Slices let a large target be tested one part at a time. The user decided this on 22 December 2026 |
| D44 | Coverage-guided fuzz tests run in their own command, `forepass fuzz`, where each fuzz tool runs by default. Jazzer runs each fuzz test for the setting `fuzz_minutes`, 5 minutes by default. A run can cover a slice, as in D43. The corpus and the failing inputs of each fuzz test stay in `fuzz/state/` under the output folder, and each run replays the stored inputs first. The Jazzer container alone may run programs from its `/tmp` | A fuzz test has no natural end, so a run with many fuzz tests takes long. The rule of D43 for slow tools applies. Jazzer unpacks its native driver into `/tmp` and loads it, so it cannot start under a `/tmp` that forbids programs. The user decided each of these on 22 December 2026 |
| D45 | An earlier finding is fixed only when the run looked for it. A runner names what it could not check. That is a unit, such as a fuzz test or a PIT module. It is also a file it could not parse, or the folder of a module that did not compile. An earlier finding of a runner that did not run, or in what it could not check, is not checked. The run counts it apart from the fixed ones, and keeps it in `unchecked.sarif` for the next run. | A finding that a run did not look for is neither fixed nor present. Counting it as fixed hid a stalled tool, and the next run then labeled the same finding as new. A disabled tool's findings carry forward until it runs again. A runner that skips because the target has nothing for it to check did look, so its earlier findings are fixed. |
| D46 | A tool that needs advisory data downloads it only with a grant in the target's file, such as `[network] osv = "download"`. The container with the network reads only seed files that ForePass writes, or only the tool's own data folder, and never the target. The scan then runs with no network, against the downloaded data, which stays in the output folder for later runs. | The advisory data changes each day, so a pinned copy goes stale. A grant keeps network use opt-in. The seed files keep the target's names and versions off the network, so the grant gives away nothing of the target. |
| D47 | A test that starts its own containers runs in ForePass's test VM, never on the user's engine. `forepass init` creates the VM, and a scan never creates or deletes it. The tests run as one VM user in rootless Podman, under firewall rules that let them reach only the VM's loopback. A probe before each run must find every route out closed. Images come only through read-only mirrors, with the grant `[network] testcontainers = "pull"`. | The socket of a container engine lets a container start another one with the user's files. A separate VM with no shared folder keeps that power away from the user's machine and network. |
| D48 | ForePass keeps an unverified TruffleHog finding whose secret holds a word of TruffleHog's word lists. It passes `--results=verified,unknown,unverified,filtered_unverified`. The setting `trufflehog_word_filter` takes `keep`, the default, or `drop`, which lets TruffleHog drop such findings. The fixture corpus scans its draws with the same flags | With no network, each finding is unverified, and the word lists hold words such as `api` and `webhook`. So TruffleHog alone never reports a real Discord webhook URL. A network grant does not help a secret that fails its check, such as a revoked key. The user chose the setting on 31 December 2026 (#532) |
| D49 | Each rule of each tool runs, as a compiler runs with its warnings on. A rule that is off by default runs. A rule whose default severity is Hidden runs as a note, and a setting can drop such notes. Style and naming rules are taste, so they stay off by default. A rule that its own release marks as disabled or obsolete stays off | A tool's authors built each rule for a reason, so keeping one off needs a recorded reason. The user decided this on 1 January 2027 (#545) |
| D50 | A .NET analyzer that throws counts as a gap in the scan only when ForePass reports one of its rules. A failure of another analyzer gets a note that says the scan lost no finding of its own. An analyzer assembly that does not run counts only when it loads from a folder of the image, or when its message names no path. A source generator that fails leaves its project not checked in full | An analyzer whose rules ForePass never reports loses no finding when it fails. A generator can drop code that the analyzers read. The user decided this on 2 January 2027 (#550) |

These open decisions were closed on 10 November 2026:

| # | Question | Decision |
|---|---|---|
| O1 | Where does the run history live? | The user selects one of three locations: a named folder in the target repository, a separate repository, or a separate folder that is not a repository. The default is `.forepass/history` in the target repository. ForePass writes only to that folder and does not commit |
| O2 | When does a run exit with a failure code? | By default, a run fails on each new finding of high severity or above. The option `--force-fail-on-findings --finding-level <LEVEL>` changes the threshold, for example to `medium`. The option `--force-success` always reports a pass |
| O4 | Does ForePass emit "proposed verification" and "proposed fuzz target" findings? | Yes, both kinds. A proposal reports a missing test: a risky function that has no fuzz harness, or a concurrency path that has no systematic test or model. A proposal goes in `agent-brief.md` and never fails a run |
| O5 | Which model providers can receive the source code of each target? | A local model can receive source code by default. The user lists each permitted hosted provider for each target. ForePass refuses a hosted provider that the list does not contain |
| O6 | Does the user buy GitHub Code Security for private repositories? | This is not a ForePass decision. Whoever owns the target decides. ForePass never runs CodeQL. The option `--enable-github-codeql` imports code scanning alerts when the target has them |
| O8 | Where does the first package release go? | A private feed on GitHub Packages |

This open decision was closed on 11 December 2026, with the result of research step 5:

| # | Question | Decision |
|---|---|---|
| O3 | Which knowledge layer does the map pre-pass use? | graphify for the graph, and the marker index for the markers. archify is not used. Research step 5 supplied the data |

This open decision is new on 12 December 2026:

| # | Question | Decision |
|---|---|---|
| O9 | Should ForePass secure the machine and the environment it runs on, from storage to deployment to runtime, and can it do so honestly when a compromised host can tamper with ForePass itself? | Open. The section "Machine and environment integrity" states the scope question and the trust-root limit. A proposed research step 10 would survey the defensive tools. The user decides the scope. O9 does not block the build order. It blocks only research step 10, which is tracked in issue #6 |

Open decision O7 is closed. Decision D15 answers it. Open decision O9 is the one open decision.

## Research plan

Each step produced one document in `specs/research/`. Each step was accepted before the next step started.

1. Build the taxonomy. Output: `01-taxonomy.md`. Accepted 9 December 2026.
2. Confirm the language tiers. Output: `02-languages.md`. Accepted 9 December 2026.
3. Survey the tools for each category and tier 1 language. Output: `03-tool-survey.md`. Accepted 9 December 2026.
4. Test the costly methods on real code. Output: `04-verification-and-fuzz.md`. Accepted 9 December 2026.
5. Study the map pre-pass and compare the knowledge layer candidates. Output: `05-knowledge-layer.md`. Accepted 9 December 2026.
6. Study the live track and the cloud track on the sample application's deployment. Output: `06-live-and-cloud.md`. Accepted 10 December 2026.
7. Test AI exploration on a staging copy with two providers. Output: `07-ai-exploration.md`. The plan was approved on 10 December 2026, and Strix is the working framework.
8. Build the coverage matrix of the 18 categories, and name the lowest level for each gap. Output: `08-coverage-and-gaps.md`. Accepted on 11 December 2026.
9. Build the artifact track for built packages on macOS, iOS, and iPadOS. The sample is `rapid`. Linux, Android with ChromeOS, and Windows are on hold, in issues #1, #2, and #3. Output: `09-apple-artifact-track.md`. Accepted 11 December 2026.

11. Survey the tools for Java, Maven, Keycloak, FreeMarker, Velocity, and the other files of the sample identity provider, for each category, per decision D41. Output: `11-java-and-keycloak.md`. Added 18 December 2026.

A proposed step 10 would survey host and environment integrity, if the review accepts the scope in open decision O9. It would cover the developer machine, the build machine, and the runtime host, and it would stay defensive. It is tracked in issue #6.

## Build order after the research

1. Complete the open items in `SETUP.md`, which include the TODO entries in `PROJECT.md` and the root operation scripts.
2. Create the skeleton: the `forepass` entry point, the runner interface, the `tools.lock` format, the configuration hierarchy, and the output layout.
3. Build the first runner from start to finish, with TruffleHog for secrets.
4. Build the normalizer, the report files, the HTML report, and `forepass diff`.
5. Build the fixture corpus in C#, TypeScript, and Python. Each rule has a defective case and a clean case.
6. Add the other code track runners that need no custom rules, and the import of GitHub findings.
7. Build the map pre-pass and the link stage.
8. Build `forepass tools upgrade` and `forepass tools check`.
9. Write the custom rule packs and the custom analyzers for the gaps from research step 8.
10. Build the profile `deep`: the API fuzz test first, then the harness runner. Add mutation testing.
11. Build the live track with the profile `read-only`, and the edge-gate handling.
12. Build the cloud track for GCP, with the ForePass-built Steampipe image.
13. Build the artifact track for Apple packages and container images.
14. Build `forepass explore`, with the isolated virtual machine.
15. Reserve the four package names and verify the Maven Central namespace.
16. Build the first ForePass packages for C#: the custom analyzers and the fuzz support library. Publish them to the private feed.
17. Build `forepass pack` and the automated schedule.

## Instructions for implementing agents

These instructions apply to each coding agent that works in the forepass repository.

1. Read `AGENTS.md`, this brief, and `specs/forepass.status.md` before you change a file.
2. Use the terms in the section "Terms" with the stated meaning.
3. Do not write to a target repository outside the output folder. Check before each write that the path is inside the output folder.
4. Do not add a tool without an entry in `tools.lock` that states its license class.
5. Do not use a version tag such as `latest` for a tool or a container image.
6. Do not make the core depend on a class B tool or a class C tool.
7. For each new rule, add a defective fixture case that the rule detects and a clean fixture case that it does not report.
8. For each new runner, emit SARIF and include a fingerprint for each finding.
9. Do not record an AI lead as a finding without a proof.
10. Do not publish a package from a local machine.
11. If a decision in the section "Decisions" is open, stop and ask for a decision.
12. After each work session, update `specs/forepass.status.md`.
13. State what a change does not cover in the pull request description.

## Sources

The searches on 10 November 2026 used these sources:

- Opengrep and Semgrep: https://appsecsanta.com/opengrep-vs-semgrep
- jscpd version 5: https://glama.ai/mcp/servers/jn6e5lqs1t and https://libraries.io/cargo/jscpd
- Spectral: https://speakeasy.com/blog/why-we-built-our-own-openapi-linter
- vacuum: https://openapi.tools/tools/vacuum
- oasdiff: https://github.com/tufin/oasdiff/blob/v1.10.16/BREAKING-CHANGES.md
- garak and promptfoo: https://appsecsanta.com/ai-security-tools/promptfoo-alternatives
- assay: https://docs.rs/assay-cli/2.12.0
- Trivy compromise: https://www.wiz.io/fr-fr/blog/trivy-compromised-teampcp-supply-chain-attack
- graphify: https://dev.co/ai/rag/graphify
- ponytail: https://ai.miraheze.org/wiki/Ponytail
- context-engineering-kit: https://claudemarketplaces.com/plugins/neolabhq-context-engineering-kit
- vsdd: https://gist.github.com/dollspace-gay/d8d3bc3ecf4188df049d7a4726bb2a00
- archify: https://github.com/tt-a1i/archify and https://github.com/Aryan1718/Archify
- Coyote: https://microsoft.github.io/coyote
- Infer#: https://github.com/microsoft/infersharp
- TLA+ generation study: https://arxiv.org/pdf/2606.05792
- SharpFuzz: https://docsearch.algolia.com/mcp/docs/repo/metalnem/sharpfuzz
- Atheris and Jazzer: https://www.sourceforge.net/software/product/Jazzer/alternatives
- Strix: https://appsecsanta.com/strix and https://www.everydev.ai/tools/strix/llms.txt
- AI exploration frameworks: https://strobes.co/blog/open-source-agentic-pentesting-tools
- Claude Mythos access: https://www.itechguides.com/what-is-claude-mythos-and-why-anthropic-wont-let-anyone-use-it/
- Claude Security: https://pasqualepillitteri.it/en/news/12235/claude-security-mythos-5-scans
- Codex Security: https://flaviocopes.com/codex-security-cli.md
- SonarQube editions: https://appsecsanta.com/sonarqube
- GitHub Code Security: https://github.blog/changelog/2025-03-25-introducing-github-secret-protection-and-github-code-security/ and https://toolradar.com/tools/github/pricing
- Dependabot price: https://toolradar.com/tools/dependabot/pricing
- Maven Central namespace: https://central.sonatype.org/register/namespace/ and https://central.sonatype.org/publish/requirements/coordinates/
- NuGet prefix reservation: https://learn.microsoft.com/nuget/nuget-org/id-prefix-reservation
- ZAP baseline scan: https://tessl.io/registry/testland/zap-baseline
- Nuclei: https://tessl.io/registry/testland/nuclei-dast
- Prowler: https://dev.co/security/open-source/prowler and https://www.sourcepulse.org/projects/1254821
- Steampipe: https://enna-ten.vercel.app/tool/steampipe
- ScoutSuite status: https://osrepos.com/repo/nccgroup-scoutsuite.md

The research documents `specs/research/01-taxonomy.md` through `specs/research/09-apple-artifact-track.md` hold the evidence for the research changes in this brief, with the sources for the searches of December 2026.
