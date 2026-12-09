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

- Status: Draft 3, for review. The section "Decisions" records the owner review of 10 November 2026
- Date: 10 November 2026
- Owner: Outcrop Inc (Priya and Vijai Kalyan)
- Repository: https://github.com/priyavijaikalyan2007/forepass
- Readers: the owner, engineers, and coding agents that implement this repository
- Writing rules: `instructions/LANGUAGE.md` governs all text, code comments, and report output
- Progress record: `specs/forepass.status.md`

ForePass is the product name. The command and the repository have the name `forepass`.

## Changes from Draft 2

| # | Change | Section |
|---|---|---|
| 1 | ForePass publishes its analyzers and fuzz support as packages | ForePass packages |
| 2 | The package names use the domain outcrop.us | ForePass packages |
| 3 | Rules for publishing packages are new | Rules for publishing packages |
| 4 | Open decision O7 is closed. Open decision O8 is new | Decisions |
| 5 | Each open decision has a proposed default | Decisions |
| 6 | The brief records the repository state at commit `cfc11f8` | Repository layout |

## Summary

Coding agents write code faster than a person can review it. The result is a steady flow of common defects: repeated code, missing security attributes, injection flaws, and weak cloud settings. External penetration testers and compliance auditors then spend paid time on defects that a free scanner can find.

This brief describes ForePass, a tool that examines three kinds of target. The targets are a code folder, a live URL, and a cloud account. Each run produces a report that a coding agent can act on in the target repository. ForePass does not change the target.

The name states the purpose. ForePass is the pass that runs before the expert pass.

The expected value is measurable. When an external tester runs the usual automated scanners on the first day, the scanners find nothing new. The tester then spends the paid time on tenant isolation, business logic, and chained attacks.

The main risks are tool noise, false confidence from clean scans, compromise of the scanners, compromise of the ForePass packages, and loss of source code to a model provider. The sections on production safety, the tool supply chain, package publishing, and AI exploration state the controls.

The next action is research step 1 in the section "Research plan". The owner must first confirm the decisions in this brief.

## Terms

This brief uses each term below with one meaning.

| Term | Meaning |
|---|---|
| Target | The thing that a run examines: a code folder, a live URL, or a cloud account |
| Track | One of the three kinds of analysis: code track, live track, cloud track |
| Runner | A thin adapter that starts one tool and converts the tool output to SARIF |
| SARIF | Static Analysis Results Interchange Format, a standard JSON format for findings |
| Finding | One reported defect, with a rule, a location, a severity, and a stable fingerprint |
| Lead | A possible defect that an AI model reported and that no repeatable proof confirms yet |
| Proof | A repeatable record that shows a defect: a failing test, or a request and its response |
| Fingerprint | A stable identifier that lets two runs recognize the same finding |
| Baseline | The findings of an earlier run, used to label each finding as new, existing, or fixed |
| Normalizer | The component that merges runner output, removes duplicates, and compares against the baseline |
| Fixture corpus | A small set of deliberately defective code that proves each rule still detects its defect |
| Tool lock file | The file `tools.lock`, which records the exact version, checksum, and license class of each tool |
| Custom analyzer | An analysis tool that ForePass builds and maintains, such as a Roslyn analyzer or a Maven plugin |
| ForePass package | A library that ForePass publishes for a target to reference, such as a custom analyzer or a fuzz support library |
| Fuzz harness | A small program that feeds generated input to one function and reports each failure |
| Agent brief | A report file written for a coding agent, with findings grouped by the fix that removes them |
| Accepted-risk register | The list of findings that the owner decided not to fix, each with a reason and a review date |
| Pre-engagement pack | A bundle of evidence that the owner gives to an external tester before a paid test starts |
| Instructions template | The repository `priyavijaikalyan2007/instructions`, which supplies guides and layout rules |

## Problem

The owner builds enterprise software as a service with coding agents. One example is knobby.io, which deploys continuously to `prod.knobby.io` on Google Cloud Platform (GCP). Amazon Web Services (AWS) and Microsoft Azure are planned.

Three facts create the problem. First, agents produce defects of known types at high volume. Second, the owner cannot answer basic questions about production. One such question is whether the Swagger endpoint in production requires authentication. Third, enterprise customers require evidence of security before they buy.

Paid experts can answer these questions, but that use of their time has a poor return. When experts report many basic defects, the difficult defects receive less attention and are harder to see in the report.

## Goal and success test

The goal is to remove low-effort and medium-effort defects before a paid expert examines the system. The owner will continue to pay for external penetration tests and compliance audits.

The success test has three parts:

1. The automated first pass of an external tester reports no finding that ForePass missed.
2. Each finding from a paid test becomes a new rule and a new fixture case within one release.
3. The run history shows continuous scans and the time that the owner took to close each finding.

## Scope

ForePass does the following:

- Runs analysis tools against a code folder, a live URL, and a cloud account
- Runs fuzz tests and AI exploration against targets that permit them
- Imports findings that GitHub already produces for the target repository
- Publishes packages that a target can reference for analysis in each build
- Produces reports in SARIF and in Markdown
- Keeps a run history for each target
- Checks and upgrades its own tools in a controlled way

ForePass does not do the following:

- It does not fix, refactor, or commit to the target repository.
- It does not replace an external penetration test or a compliance audit.
- It does not detect volumetric denial-of-service attacks. It detects the application weaknesses that make such attacks cheap.

A clean ForePass run does not prove that a target is secure. ForePass finds only the defects that its tools can detect.

## Solution overview

ForePass has three tracks. Each track has its own runners and its own access needs. All three tracks send findings to one normalizer, so one report can compare the code against production.

```mermaid
flowchart LR
    A[Code folder] --> R1[Code track runners]
    B[Live URL] --> R2[Live track runners]
    C[Cloud account] --> R3[Cloud track runners]
    A --> X[AI exploration]
    B --> X
    GH[GitHub findings] --> N
    R1 --> N[Normalizer]
    R2 --> N
    R3 --> N
    X -->|proof confirmed| N
    X -->|no proof| L[leads.md]
    BL[(Baseline and run history)] <--> N
    N --> S[findings.sarif]
    N --> M[summary.md]
    N --> G[agent-brief.md]
    N --> P[Pre-engagement pack]
```

The code track reads source files and needs no network access during a scan. The live track sends requests to a deployed service from the outside, as an attacker does. The cloud track reads cloud settings through the provider interfaces and needs read-only credentials.

AI exploration is a mode, not a fourth track. It examines a code folder or a live URL with a language model that plans its own tests. The section "AI exploration" states its rules.

The combined report is the reason to keep the tracks in one repository. An example of a combined finding is: "The code declares an authorization attribute, but production serves the endpoint without a token."

## Command-line interface

The command is `forepass`. A Python package supplies the entry point. The root operation scripts, such as `run.sh`, start it. A shell script contains no analysis logic.

| Command | Purpose |
|---|---|
| `forepass code <FOLDER>` | Run the code track against a folder |
| `forepass live <URL> --profile safe` | Run the live track against a deployed service |
| `forepass cloud gcp:<PROJECT_OR_ORG>` | Run the cloud track against a cloud account |
| `forepass explore <TARGET> --provider <NAME> --model <ID>` | Run AI exploration against a code folder or a staging URL |
| `forepass tools upgrade` | Propose new tool versions, test them, and update `tools.lock` |
| `forepass tools check` | Compare `tools.lock` against advisory sources and report required upgrades |
| `forepass pack <TARGET>` | Build the pre-engagement pack from the latest runs |

Common options are `--out <DIR>`, `--baseline <RUN>`, and `--profile`. The option `--out` writes reports outside the target, so a scan never changes the target repository.

The code track has four profiles:

| Profile | When it runs | What it adds |
|---|---|---|
| `quick` | On each commit | Pattern rules and repeated-code checks |
| `full` | Each night | All static runners and the import of GitHub findings |
| `runtime` | When the target can start | Runtime probes against a local instance |
| `deep` | Each week, or on request | Fuzz tests and property-based tests with a time limit |

The live track has two profiles. The profile `safe` sends read-only requests at a limited rate. The profile `staging` permits active attack payloads and API fuzz tests. The command refuses the profile `staging` for a host that the target configuration marks as production.

The command writes results to stdout and diagnostics to stderr, as `instructions/tools/TOOLS.md` requires. The documentation states the meaning of each exit status.

## Repository layout

The forepass repository is a copy of the instructions template. The template supplies the guides for code style, comments, logging, security, and tests. It also sets the folder layout.

At commit `cfc11f8` (10 November 2026), the owner initialized the repository. `PROJECT.md` states the project facts. `PROJECT_PROFILE.md` enables one component, `tool`, with the source path `src/` and the state "planned". The folder `src/` is empty. The root operation scripts (`build.sh`, `test.sh`, `clean.sh`, `run.sh`, `package.sh`) are placeholders.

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

The instructions template has two roles in this project. First, ForePass obeys the template as a repository. Second, ForePass checks whether a target repository obeys the guides that its own profile selects. Each rule pack for guide conformance records the template commit that it targets.

A target repository that uses the template has a `PROJECT_PROFILE.md`. ForePass reads that file to learn the components, languages, and paths of the target. For a target without that file, ForePass detects the languages and asks the owner to confirm the result.

## Issue categories

The research uses 15 categories. Categories 1 to 12 apply to the code track. Categories 13 to 15 apply to the live track and the cloud track.

| # | Category | Examples |
|---|---|---|
| 1 | Code security | SQL injection, inner HTML injection, missing authorization, secrets in code |
| 2 | Supply chain and system security | Vulnerable dependencies, unsafe Docker base images, unsafe configuration |
| 3 | AI-specific security | Prompt injection, an agent that can reach tools it must not reach |
| 4 | Concurrency correctness | Data races, defects in optimistic concurrency control, thread pool exhaustion |
| 5 | Contracts and interfaces | REST design, API versioning, JSON and Protobuf serialization, schema migrations |
| 6 | Maintainability | Repeated code with small variations, complexity, dead code, excess code |
| 7 | Architecture conformance | Layer violations, forbidden dependencies, drift from the stated design |
| 8 | Performance and resource use | Unbounded queries, repeated queries in a loop, missing limits |
| 9 | Data handling and privacy | Personal data in logs, data that leaves its trust boundary |
| 10 | Test and documentation quality | Tests that assert nothing, documents that contradict the code |
| 11 | Input handling | A parser that fails on unusual input, weak validation, a lossy conversion |
| 12 | Guide conformance | Code that breaks a rule in the instructions template, such as a missing marker |
| 13 | Live exposure | Open Swagger or debug endpoints, weak transport settings, forgotten hosts |
| 14 | Cloud posture | Permissive roles, shared service accounts, public storage |
| 15 | Identity posture | Multi-factor authentication policy, administrator accounts, key age |

Many guide rules need judgment, for example "explain intent in a comment". A static rule can check only some guide rules. Research step 1 sorts the guide rules into two groups: rules that a tool can check, and rules that a tool cannot check.

## Detection methods

Each category needs one or more detection methods. The research in step 1 assigns a method to each issue.

| Method | What it does | Typical tool type |
|---|---|---|
| Pattern match | Finds a known code shape | Rule-based static analyzer |
| Data-flow analysis | Follows untrusted input to a dangerous operation | Taint analyzer |
| Outlier check | Finds the member of a group that differs from the other members | Custom rule on a code inventory |
| Specification lint | Checks an API specification against design rules | OpenAPI or Protobuf linter |
| Specification comparison | Compares two versions of a specification for breaking changes | Specification comparison tool |
| Runtime probe | Sends requests to a running service | Dynamic scanner |
| Fuzz test | Feeds generated input to a function and keeps the input that reaches new code | Coverage-guided fuzzer |
| Property-based test | Checks that a stated rule holds for many generated inputs | Property test library |
| API fuzz test | Generates requests from an API specification and checks each response | Specification-based fuzzer |
| Systematic test | Controls thread schedules to explore interleavings | Concurrency test tool |
| Model check | Explores all states of a written design model | TLA+ and its checker |
| Configuration query | Reads deployed settings and compares them with a benchmark | Cloud posture scanner |
| AI exploration | A language model plans and runs tests, then reports leads | Agent framework with a model provider |
| Finding import | Reads findings that another service already produced | GitHub interfaces |

The outlier check is the method for "inconsistent" defects. An example is one controller without the authorization attribute that nine sibling controllers have. No surveyed tool provides this check. It is custom work and the main original value of ForePass.

## Language tiers

The tiers set the order of work. A tier is complete when each applicable category has a runner for each language in the tier.

| Tier | Languages and artifacts |
|---|---|
| 1 | C#, TypeScript, JavaScript, Python, SQL (PostgreSQL), Dockerfiles and base images |
| 2 | HTML, CSS |
| 3 | Java, Go, Swift, Rust |

## Tool license policy

ForePass sorts each tool into one of three license classes. The file `tools.lock` records the class of each tool.

| Class | Definition | Rule |
|---|---|---|
| A | Open source under a license that the Open Source Initiative approves | Default. The core of ForePass runs with class A tools only |
| B | Free to use, but proprietary or source-available | Optional runner. The target configuration must enable it |
| C | Paid product or paid service | Optional. ForePass imports its findings and does not depend on it |

The policy has one purpose. A license change by one vendor must not stop ForePass. The Semgrep license change of late 2024 is an example of that risk.

SonarQube is the main class B candidate. The search on 10 November 2026 gave these facts:

- SonarQube Community Build is free and has no limit on lines of code. Its server has an open source license, and its analyzers have a source-available license.
- Community Build analyzes one branch only. It has no pull request analysis and no taint analysis.
- SonarQube Cloud has a free tier for private code up to 50,000 lines and five users. That tier includes pull request analysis.
- Community Build needs a server and a database.

The recommendation is to treat SonarQube as an optional class B runner for the category "Maintainability". Its security value in the free edition is low, because taint analysis needs a paid edition. Opengrep provides taint analysis in class A. Research step 3 measures how many findings SonarQube reports that the class A tools miss. If that number is low, ForePass omits SonarQube.

The limit to one branch does not harm ForePass. The profile `full` examines the main branch each night, which is the use that Community Build supports.

## GitHub findings

The search on 10 November 2026 gave these facts about GitHub:

- Dependabot alerts, security updates, and version updates are free on each GitHub plan, for public and private repositories.
- CodeQL code scanning is free for public repositories only. For a private repository, CodeQL needs the product GitHub Code Security.
- GitHub Code Security is an addition to the Team plan or the Enterprise plan. Its listed price is 30 United States dollars for each active committer each month.

ForePass therefore imports findings and does not run CodeQL itself. When a target repository has Dependabot alerts or code scanning alerts, ForePass reads them through the GitHub interfaces. The normalizer merges them with the other findings. This design keeps CodeQL in class C: useful when present, never required.

The forepass repository is public, so CodeQL is free for ForePass itself. A private repository such as the knobby.io source needs the paid product. The owner must decide whether to buy it (open decision O6).

## Tool candidates

The table lists the candidate tools. The column "Checked" states whether a web search on 10 November 2026 confirmed the current state of the tool. Research step 3 must confirm each tool marked "No".

| Category | Candidate | Class | Role | Checked |
|---|---|---|---|---|
| 1 | Opengrep | A | Pattern match and data-flow analysis in more than 30 languages | Yes |
| 1 | Roslyn security analyzers, Bandit, eslint-plugin-no-unsanitized | A | Language-specific security rules | No |
| 1, 4 | Infer# | A | Data races, null dereferences, resource leaks, and taint flows in C# | Partly. The found material dates from 2021 |
| 1 | CodeQL through GitHub Code Security | C | Deep data-flow analysis. ForePass imports the alerts | Yes |
| 2 | osv-scanner | A | Vulnerable dependencies in the target | No |
| 2 | Dependabot alerts | C | Vulnerable dependencies. Free on each plan. ForePass imports the alerts | Yes |
| 2 | Checkov | A | Infrastructure-as-code checks before deployment | No |
| 3 | garak | A | Probes a running language model for prompt injection | Yes |
| 3 | promptfoo | A | Same role as garak. OpenAI acquired the company in March 2026 | Yes |
| 3 | assay (the project `Rul1an/assay`) | A and C | Policy checks for Model Context Protocol tool calls, with SARIF output | Partly. The engine is open source and some rule packs are commercial |
| 4 | Coyote | A | Systematic test of concurrent .NET code | Yes |
| 4 | TLA+ | A | Model check of a design, such as optimistic concurrency control | Yes |
| 5 | Spectral or vacuum | A | Specification lint for OpenAPI | Yes |
| 5 | oasdiff | A | Specification comparison for OpenAPI | Yes |
| 5 | buf | A | Lint and comparison for Protobuf | No |
| 6 | jscpd version 5 | A | Exact, renamed, and near-miss repeated code, with SARIF output | Yes |
| 6 | Metrics tool in the instructions template (`scripts/metrics/`) | A | Complexity measures for C#, TypeScript, Python, SQL, CSS, and HTML | Yes. Present in the repository |
| 6 | SonarQube Community Build | B | Large rule set for code quality | Yes |
| 6 | ponytail audit command | A | Possible detector of excess code | Yes. Usefulness as a scanner is not tested |
| 7 | graphify | A | Code knowledge graph for architecture rules and outlier checks | Yes |
| 7 | Marker index in the instructions template (`scripts/repo-index.py`) | A | SQLite index of semantic markers | Yes. Present in the repository |
| 11 | SharpFuzz | A | Coverage-guided fuzz tests for .NET 8 and later | Yes |
| 11 | Atheris | A | Coverage-guided fuzz tests for Python | Partly. One source lists support only to Python 3.10 |
| 11 | Jazzer.js, Jazzer | A | Coverage-guided fuzz tests for Node.js and for Java | Partly. Maintenance state not confirmed |
| 11 | Hypothesis, fast-check, FsCheck | A | Property-based tests for Python, TypeScript, and .NET | No |
| 11, 13 | Schemathesis | A | API fuzz tests from an OpenAPI specification | No |
| 13 | ZAP baseline scan | A | Passive scan that is safe for production | Yes |
| 13 | Nuclei | A | Template-based exposure checks, with SARIF output | Yes |
| 13 | testssl.sh, k6 | A | Transport checks, load tests | No |
| 14, 15 | Prowler | A | Cloud posture checks with mappings to compliance frameworks | Yes |
| 14 | Steampipe | A | SQL queries over cloud interfaces, for custom checks | Yes |
| All | Strix | A | AI exploration with a provider that the user selects | Yes |
| All | CAI, Shannon, PentAGI | A | Alternative frameworks for AI exploration | Partly. Named in surveys, not examined |

Four facts from the search set the tool choice:

- Opengrep is the default static analyzer, not Semgrep Community Edition. Opengrep is a fork from January 2025 that keeps cross-function taint analysis and fingerprints free.
- ScoutSuite is excluded. A recent review describes the project as inactive.
- Prowler has fewer checks for GCP than for AWS. One count lists 79 checks for GCP and 576 for AWS. Custom checks must cover the difference.
- Lean is excluded for now. The section "Position on formal methods" gives the reason.

## Custom analyzers

Where no existing tool detects an issue, ForePass can contain its own analyzer. Examples are a Roslyn analyzer for C#, a Maven plugin for Java, and a Java annotation with its processor.

For each coverage gap, use the lowest level in this list that closes the gap:

1. Use an existing tool with its standard rules.
2. Write a rule for an existing tool, such as an Opengrep rule or a Spectral rule.
3. Build a custom analyzer.

A custom analyzer costs more than a rule. It needs a build, tests, a release, and maintenance for each new language version. Level 3 is therefore correct only when a rule cannot express the check. An outlier check that needs type information is one such case.

## ForePass packages

ForePass delivers each custom analyzer and each fuzz support library as a ForePass package. A target references the package from a package registry, such as NuGet or Maven Central. This method is the standard way to deliver a Roslyn analyzer or a Maven plugin.

The package design has two parts that work together:

- The package runs in each build of the target and in the editor. A coding agent sees a defect in the same session that created it.
- The ForePass run does not depend on the package reference in the target. The ForePass run uses its own version of each analyzer, and it is the authority.

ForePass still writes nothing to the target. The agent brief contains a "proposed package reference", and the coding agent in the target repository adds it.

A target can weaken the check. An agent can remove the reference, select an old version, or add a suppression. Each ForePass scan therefore checks three conditions and reports a finding when one fails:

1. The target references each ForePass package that its languages need.
2. The version of each reference is equal to or later than the minimum version.
3. The target contains no new suppression of a ForePass rule.

When the target and the ForePass run use different versions of one analyzer, the report states both versions.

Three rules apply to the content of each package:

1. Make each analyzer a development dependency only, and each fuzz support library a test dependency only. No ForePass code then appears in the product binary of the target.
2. Keep the fuzz support library thin. It supplies a marker for fuzz targets, base classes for a harness, and adapters for existing fuzz tools. It does not contain a fuzzer.
3. Where a fuzz tool already supplies a marker, use that marker. The owner believes that Jazzer supplies such a marker for JUnit. Research step 3 must confirm it.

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
3. Add npm and PyPI packages when a tier 1 gap needs them.
4. Add Maven Central when the work reaches tier 3.
5. Move to the public registries when the rule identifiers are stable.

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
| Coverage-guided fuzz test | One function, through a fuzz harness | Code track, profile `deep` | SharpFuzz, Atheris, Jazzer.js |
| Property-based test | One function, with a stated rule | Code track, profile `deep` | Hypothesis, fast-check, FsCheck |
| API fuzz test | A running service, from its OpenAPI specification | Code track profile `runtime`, live track profile `staging` | Schemathesis |

The API fuzz test needs no code in the target, because the OpenAPI specification supplies the inputs. ForePass can therefore run it without help.

The other two kinds need a fuzz harness or a property for each function. That code belongs to the target repository, as a test. The target references the ForePass fuzz support library, and the coding agent writes each harness with it.

ForePass reports a "proposed fuzz target" finding that names a function and the reason. The reason can be that the function parses, validates, deserializes, or converts untrusted input. ForePass finds each existing harness by its marker and runs it.

Three rules apply to fuzz tests:

1. Set a time limit for each harness. A fuzz test has no natural end.
2. Store each failing input as a file in the run output. The file is the proof.
3. Keep the set of useful inputs between runs, so that each run starts from the earlier progress.

> CAUTION: Do not run an API fuzz test against a production host. Generated requests can create, change, or delete production data.

## AI exploration

AI exploration uses a language model that plans tests, runs them, and reports what it found. Its purpose is to reach defect classes that fixed rules detect poorly, such as broken tenant isolation and abuse of business logic.

The provider and the model are configuration. The owner can select a hosted model or a local model for each run.

```
forepass explore <TARGET> --provider <NAME> --model <ID> --budget <LIMIT>
```

Strix is the main framework candidate. It has an Apache 2.0 license, it runs in Docker, and it accepts hosted providers and local models. Its documentation states that it confirms each defect with a working proof. CAI, Shannon, and PentAGI are alternatives that research step 3 must examine.

Three facts limit the choice of model:

- Claude Mythos 5 is not available through the public Anthropic interface. Anthropic limits access to organizations that it approves through its Project Glasswing program.
- The generally available models have safeguards that can refuse some offensive security tasks. The refusal rate for each provider is unknown until a trial measures it.
- GLM and Kimi are products of Zhipu AI and Moonshot AI, which are companies in China. A hosted call sends the prompt content to that provider. Enterprise customers can ask where source code was sent.

ForePass obeys these rules for AI exploration:

1. Record a lead as a finding only after a proof confirms it. Write each lead without a proof to `leads.md`.
2. Run the agent in a container that can reach only the target.
3. Give the agent test accounts only. Do not give it production credentials or cloud credentials.
4. Set a limit on tokens, cost, and time for each run. Stop the run at the limit.
5. For each target, state which providers can receive its source code. Refuse a provider that the target configuration does not list.
6. Record the provider, the model, and the model version in `run.json`.
7. Convert each confirmed finding into a rule and a fixture case, when a rule can express it.

> CAUTION: Do not run AI exploration against a production host. An agent that runs its own tests can change or delete production data.

AI exploration is not repeatable in the way that a rule is. Two runs with the same model can report different leads. For that reason, a clean exploration run is weak evidence, and the report must not present it as a pass. The proof requirement in rule 1 is the control against false leads.

Two vendor products perform a similar task and are class C. Claude Security scans a codebase for Claude Enterprise customers. OpenAI publishes a Codex Security command-line tool. ForePass can import their findings in the same way that it imports GitHub findings.

## Position on formal methods

TLA+ and Lean verify a written model of a design. They do not verify the code. A person or an agent must write the model, and that work belongs to the target repository.

Language models do not yet write reliable TLA+ models. One study from June 2026 measured 8.6 percent semantic correctness for models generated from natural language. A second approach, used by the Specula project, derives a model from existing code and is more promising.

This brief therefore assigns each concurrency concern to the least costly method that detects it:

| Concern | Method | Formal |
|---|---|---|
| Data races | Static race detection (Infer#) | No |
| Interleaving defects in optimistic concurrency control | Systematic test (Coyote) | No |
| Design of a concurrency or workflow protocol | Model check (TLA+) | Yes |
| Thread pool exhaustion | Rules for blocking calls on asynchronous code, plus load tests | No |
| Data leakage | Data-flow analysis | No |
| Performance | Query rules, profiles, benchmarks | No |

Lean is out of scope for now. Lean fits algorithms that have a stable mathematical statement, and application code rarely has one.

A systematic test or a model must be written for each target. ForePass therefore reports a "proposed verification" finding that names the code path and the property to verify. The coding agent in the target repository writes the test or the model.

## Repository knowledge layer

A repository knowledge layer is an index of the code structure that tools and agents can query. The outlier check and the architecture rules depend on it.

Three candidates exist:

- The marker index in the instructions template writes semantic markers to a SQLite file. The owner built it, and each repository from the template already contains it.
- graphify parses code on the local machine and writes a graph file, `graph.json`.
- `archify-cli` scans a repository into a `.archify/` folder. A different project with the same name, archify, only draws diagrams.

Three other tools guide the agent that writes or fixes code. They belong in the target repository, not in ForePass:

- ponytail reduces the amount of code that an agent writes.
- context-engineering-kit is a set of agent skills, which includes spec-driven development.
- vsdd is a method that joins specifications, tests, and verification. Its list of properties to verify can feed the "proposed verification" findings.

Research step 5 compares the three candidates. The test is whether each can answer a fixed set of outlier queries.

## Rules for production safety

> CAUTION: Use only the profile `safe` against a production host. Active scan payloads can change or corrupt production data.

> CAUTION: Limit the request rate of each live runner. An unlimited scan can slow or stop the production service.

The live track obeys these rules against production:

1. Send only read-only HTTP methods unless a test account owns the data.
2. Use an approved list of Nuclei templates. Do not run the full template library.
3. Use synthetic test tenants for the authorization matrix. Mark them so that product analytics exclude them.
4. Record each request batch in the run history, with the time and the source address.
5. Do not run fuzz tests or AI exploration against a production host.

The authorization matrix is a custom runner. It calls each operation in the OpenAPI specification three times: without a token, with a low-privilege token, and with a token from a different tenant. It reports each response that returns data the caller must not see.

## Rules for the tool supply chain

A repository that runs many scanners is itself a target. On 19 March 2026, attackers put credential-stealing code into official releases of the Trivy scanner. They also changed 75 of the 76 version tags of its GitHub Action.

ForePass obeys these rules:

1. Record the exact version, the checksum or image digest, and the license class of each tool in `tools.lock`.
2. Run each tool in a container.
3. Give the code track no network access during a scan.
4. Give no runner access to secrets that the runner does not need.
5. Use short-lived, read-only cloud credentials through workload identity federation. Do not store a key.
6. Do not adopt a tool release that is less than seven days old.
7. Before `forepass tools upgrade` writes `tools.lock`, run the fixture corpus. Reject the upgrade if an expected finding is missing.

The command `forepass tools check` reads structured advisory sources only. The sources are OSV.dev, the GitHub Advisory Database, the National Vulnerability Database, and the Known Exploited Vulnerabilities catalog of the United States Cybersecurity and Infrastructure Security Agency. Hacker News can supply an optional section for a person to read. It never starts an automated action.

## Report outputs

Each run writes these files to the output folder:

| File | Reader | Content |
|---|---|---|
| `findings.sarif` | Tools | All findings in one SARIF file, with fingerprints |
| `summary.md` | People | Counts by category and severity, and the new, existing, and fixed findings |
| `agent-brief.md` | Coding agents | Findings grouped by fix, each with file, line, rule, and a suggested remedy |
| `leads.md` | People | Leads from AI exploration that no proof confirms |
| `not-tested.md` | People and testers | The categories, languages, and assets that the run did not examine |
| `run.json` | Tools and auditors | Time, tool versions, package versions, model versions, target identity, and a hash of the outputs |

The agent brief also contains three kinds of proposal: a proposed verification, a proposed fuzz target, and a proposed package reference.

Three rules keep the reports useful. First, a new suppression comment in the target code is itself a finding, because an agent can hide a defect that way. Second, the accepted-risk register is strict. Each entry needs a reason and a review date. Third, the run history is append-only, so an auditor can trust the dates.

## Work with external testers

The pre-engagement pack contains the latest clean scan evidence, the accepted-risk register, the API specification, the results of the authorization matrix, and the architecture view. The pack also contains `not-tested.md` and `leads.md`.

The pack directs the tester to the defect classes that automated tools detect poorly:

- Tenant isolation, which means that one customer cannot reach the data of another customer
- Abuse of business logic, such as a workflow step that a caller can skip or repeat
- Flaws in the authorization design, as opposed to a missing attribute
- Chained defects, where several low-severity findings combine into one serious defect
- Trust boundaries of AI features, such as the resources that an injected prompt can reach

AI exploration examines the same classes at lower cost and lower reliability. Its leads give the tester a place to start. They do not replace the tester.

After each paid test, the owner converts each finding into a rule and a fixture case. This step prevents payment for the same class of defect twice.

## Assumptions, risks, and unknowns

Assumptions:

- API checks need a specification. If the target has no OpenAPI or Protobuf file, the run must first generate one from the code.
- Runtime checks, fuzz tests, and AI exploration need a target that can start. The target configuration must state the build and start commands.
- The owner can create synthetic test tenants in production and a staging environment that matches production.
- The ForePass run can load an analyzer without a package reference in the target. Research step 3 must confirm this for MSBuild and for Maven.

Risks:

- Clean scans can cause false confidence. The file `not-tested.md` is the control.
- Tool noise can cause readers to ignore the report. The strict accepted-risk register is the control.
- A gap between the scan scope and the tester scope leaves basic defects for the tester. Discovery of the attack surface in the live track is the control.
- AI exploration can send source code to a provider that a customer does not accept. The provider list for each target is the control.
- AI exploration can report false leads. The proof requirement is the control.
- A stolen publish credential can put harmful code into each target. The rules for publishing packages are the control.
- A change to the instructions template can break the guide-conformance rules. The recorded template commit is the control.

Unknowns:

- Whether Prowler covers Google Workspace policies for multi-factor authentication. That policy is not a GCP project setting.
- Whether Infer#, Atheris, and Jazzer.js are still maintained.
- The rate of false positives for each tool on agent-written code in tier 1 languages.
- The refusal rate and the cost of each model provider for AI exploration.
- Whether the npm scope `@outcrop` and the PyPI name `outcrop-forepass` are free.
- The rules of AWS and Azure for tests against the account of the tester. GCP requires no advance notice, according to the ScoutSuite documentation.

## Decisions

Decisions that the owner made:

| # | Decision |
|---|---|
| D7 | The product has the name ForePass. The repository and the command have the name `forepass` |
| D8 | The repository uses the instructions template for layout and rules |
| D9 | ForePass can contain custom analyzers |
| D10 | The owner continues to pay for external tests and audits |
| D15 | ForePass delivers analyzers and fuzz support as packages. The ForePass run stays independent of them |
| D16 | Package names use the domain outcrop.us, which Outcrop Inc owns |

The owner confirmed these decisions on 10 November 2026, in a review of each item:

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

The owner changed this proposed decision on 10 November 2026:

| # | Decision | Reason |
|---|---|---|
| D14 | By default, do not run fuzz tests or AI exploration against production. The user can permit these runs against production, but only against named test tenants that the target configuration allows | Risk of data change. A named test tenant limits the data at risk |

The owner closed these open decisions on 10 November 2026:

| # | Question | Decision |
|---|---|---|
| O1 | Where does the run history live? | The user selects one of three locations: a named folder in the target repository, a separate repository, or a separate folder that is not a repository. The default is a folder in the target repository, with a name that the user supplies. ForePass writes only to that folder and does not commit |
| O2 | When does a run exit with a failure code? | By default, a run fails on each new finding of high severity or above. The option `--force-fail-on-findings --finding-level <LEVEL>` changes the threshold, for example to `medium`. The option `--force-success` always reports a pass |
| O4 | Does ForePass emit "proposed verification" and "proposed fuzz target" findings? | Yes, both kinds. A proposal reports a missing test: a risky function that has no fuzz harness, or a concurrency path that has no systematic test or model. A proposal goes in `agent-brief.md` and never fails a run |
| O5 | Which model providers can receive the source code of each target? | A local model can receive source code by default. The owner lists each permitted hosted provider for each target. ForePass refuses a hosted provider that the list does not contain |
| O6 | Does the owner buy GitHub Code Security for private repositories? | This is not a ForePass decision. The owner of each target decides whether to buy it. ForePass never runs CodeQL. An option, such as `--enable-github-codeql`, imports code scanning alerts when the target has them |
| O8 | Where does the first package release go? | A private feed on GitHub Packages |

Open decisions:

| # | Question | Options | State |
|---|---|---|---|
| O3 | Which knowledge layer does the outlier check use? | The marker index, graphify, or `archify-cli` | The owner needs more data. Research step 5 supplies it |

Open decision O7 is closed. Decision D15 answers it.

The decisions on D14, O1, and O5 contradict text elsewhere in this brief. `specs/forepass.status.md` lists each contradiction. Draft 4 of the brief must resolve them.

## Research plan

Each step produces one document in `specs/research/`. Do not start a step before the owner accepts the output of the previous step.

1. Build the taxonomy. Assign each known issue and each checkable guide rule to a category and a detection method. Output: `01-taxonomy.md`.
2. Confirm the language tiers. List the file types and frameworks in each tier. Output: `02-languages.md`.
3. Survey the tools for each category and tier 1 language. Score each tool on license class, maintenance, SARIF output, offline use, and noise. Include the fuzz tools, the AI exploration frameworks, and SonarQube. Confirm how the ForePass run loads an analyzer without a package reference in the target. Output: `03-tool-survey.md`.
4. Test the costly methods on real code. Write one Coyote test, one TLA+ model, and one fuzz harness. Record the effort for each. Output: `04-verification-and-fuzz.md`.
5. Compare the knowledge layer candidates on a fixed set of outlier queries. Output: `05-knowledge-layer.md`.
6. Study the live track and the cloud track on knobby.io, with the profile `safe` and read-only credentials. Output: `06-live-and-cloud.md`.
7. Test AI exploration on a staging copy with two providers. Record the confirmed findings, the false leads, the refusals, and the cost. Output: `07-ai-exploration.md`.
8. Build the coverage matrix of categories against languages. For each gap, name the lowest level that closes it: tool, rule, or custom analyzer. Output: `08-coverage-and-gaps.md`.

## Build order after the research

1. Complete the open items in `SETUP.md`, which include the TODO entries in `PROJECT.md` and the root operation scripts.
2. Create the skeleton: the `forepass` entry point, the `tools.lock` format, the target configuration, and the output layout.
3. Build one runner from start to finish, with Opengrep and its standard rules.
4. Build the normalizer and the six report files.
5. Build the fixture corpus in C#, TypeScript, and Python.
6. Add the other code track runners that need no custom rules, and the import of GitHub findings.
7. Build `forepass tools upgrade` and `forepass tools check`.
8. Write the custom rule packs for the gaps from research step 8.
9. Build the profile `deep`: the API fuzz test first, then the harness runner.
10. Build the live track with the profile `safe`.
11. Build the cloud track for GCP.
12. Build `forepass explore`.
13. Reserve the four package names and verify the Maven Central namespace.
14. Build the first ForePass packages for C#: the custom analyzers and the fuzz support library. Publish them to the private feed.
15. Build `forepass pack` and the automated schedule.

## Instructions for implementing agents

These instructions apply to each coding agent that works in the forepass repository.

1. Read `AGENTS.md`, this brief, and `specs/forepass.status.md` before you change a file.
2. Use the terms in the section "Terms" with the stated meaning.
3. Do not write to a target repository.
4. Do not add a tool without an entry in `tools.lock` that states its license class.
5. Do not use a version tag such as `latest` for a tool or a container image.
6. Do not make the core depend on a class B tool or a class C tool.
7. For each new rule, add a fixture case that the rule detects.
8. For each new runner, emit SARIF and include a fingerprint for each finding.
9. Do not record an AI lead as a finding without a proof.
10. Do not publish a package from a local machine.
11. If a decision in the section "Decisions" is open, stop and ask the owner.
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
