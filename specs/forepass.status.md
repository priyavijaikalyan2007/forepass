<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 9c102fef-ada1-4cac-8326-578f1569b15d
Created: 2026
-->

<!-- AGENT: Progress record for ForePass. States the current phase, the next action, the blocked items, and the session history. Read at the start of each session. Update at the end of each session. -->

# ForePass status

## Current state

- Date of this record: 10 December 2026
- Phase: research. No source code exists. The folder `src/` is empty.
- Design document: `specs/design-brief.md`, Draft 3. The section "Decisions" records the owner review of 10 November 2026
- Research step 7: `specs/research/07-ai-exploration.md`, the plan, approved by the owner on 10 December 2026 with changes. AI exploration runs in a full lab VM, with Kimi K3.1 Pro and GLM-5.4. Phase 0 is in progress
- Research step 6: `specs/research/06-live-and-cloud.md`, Draft 1, accepted by the owner on 10 December 2026, with effects L1 to L15. The experiment files are in `specs/research/06-experiments/`
- Research step 5: `specs/research/05-knowledge-layer.md`, Draft 1, accepted by the owner on 9 December 2026. The files are in `specs/research/05-experiments/`
- Research step 4: `specs/research/04-verification-and-fuzz.md`, Draft 1, accepted by the owner on 9 December 2026. The experiment files are in `specs/research/04-experiments/`
- Research step 3: `specs/research/03-tool-survey.md`, Draft 1, accepted by the owner on 9 December 2026
- Research step 2: `specs/research/02-languages.md`, Draft 1, accepted by the owner on 9 December 2026
- Research step 1: `specs/research/01-taxonomy.md`, Draft 3, accepted by the owner on 9 December 2026. It has 203 known issues in 18 categories, and it sorts 212 guide rules into 59 universal and 153 taste checks
- Repository commit: the work of the sessions of 10 November and 8 December 2026 is committed on `main`. Run `./scripts/repo-index.sh rebuild` after each commit. The command `build` refuses when an index exists

## Next action

Phase 0 of step 7: the lab VM, its isolation, and the staging copy run. The framework images for Strix, Shannon, ARTEX, and PentAGI are in the VM. D1 and D2 are planted and measured, and the staging copy runs the variant image `knobby-io:lab-d2`. The owner runs `./setup-ai-keys.sh`, as themselves and not with sudo, to write the provider keys into the VM. Phase 1: all three frameworks (Strix, Shannon, ARTEX) are installed, contained, and ready. The enterprise test tenants are seeded and D2 is confirmed. Strix runs end-to-end on GLM (found A1). Owner decided: VM is the boundary, per-tool least privilege, Shannon may use seccomp=unconfined (Q21), switch to BaaRai/ARTEX (Q20), tool selection is config. Next: run Shannon with seccomp=unconfined, and set up BaaRai/ARTEX. VM-wide egress lockdown done (Q22). Two blockers: (1) both providers down (Kimi rate-limited, GLM no balance); (2) ARTEX defaults to the jiwoochris fork on arm64 (Q23 resolved); BaaRai is the amd64 option. Providers funded. Strix mutation run confirmed A2 (critical cross-tenant read+write via /api/v1/tenants/{id}), on top of A1 (roster read) — both real, unplanted, confirmed on the clean image, same root cause (Tenants controller authz). Shannon and ARTEX runs next. Defensive mode only.

## Blocked items

| Item | Blocked by |
|---|---|
| All implementation work | The research plan. The brief requires that the research finish first |
| The choice of knowledge layer | Research step 5, which answers open decision O3 |
| Draft 4 of the brief | The owner's approval of each change in the list "Text that Draft 4 must change" below |
| Research step 9, the artifact track | Research steps 6 to 8. The owner added step 9 on 10 December 2026 |

Open decisions O5, O6, and O8 no longer block work. The owner closed them on 10 November 2026.

## Text that Draft 4 must change

The decisions of 10 November 2026 contradict these passages in `specs/design-brief.md`. The owner must approve each change.

| Passage | Section | Decision | Contradiction |
|---|---|---|---|
| "ForePass does not change the target." | Summary | O1, A1 | ForePass writes only its own output, in one folder in the target, without a commit. The default folder is `.forepass/history`. ForePass never changes any other file |
| "a scan never changes the target repository" | Command-line interface | O1 | Same as above. The option `--out` and the history folder need one description |
| "ForePass still writes nothing to the target." | ForePass packages | O1 | Same as above |
| Rule 3, "Do not write to a target repository." | Instructions for implementing agents | O1, A1 | The rule must permit the output folder only. ForePass checks before each write that the path is inside that folder |
| "The documentation states the meaning of each exit status." | Command-line interface | O2 | Add the options `--force-fail-on-findings --finding-level <LEVEL>` and `--force-success` |
| "The command refuses the profile `staging` for a host that the target configuration marks as production." | Command-line interface | D14 | Permit named test tenants in production when the user allows them |
| Two cautions: "Do not run an API fuzz test against a production host" and "Do not run AI exploration against a production host" | Fuzz tests, AI exploration | D14 | Same as above. The cautions must state the test-tenant condition |
| Rule 5, "Do not run fuzz tests or AI exploration against a production host." | Rules for production safety | D14 | Same as above |
| AI exploration rule 5, "Refuse a provider that the target configuration does not list." | AI exploration | O5 | A local model is permitted by default. The list applies to hosted providers |
| "The owner must first confirm the decisions in this brief." | Summary | All | The owner confirmed them on 10 November 2026 |
| The method table | Detection methods | Q1, HD5 of step 1 | Add the five methods: metric threshold, file presence check, prose lint, advisory lookup, and clone detection. Add the database consistency query, which runs the target's own read-only invariant queries. Research step 3 decides whether change analysis and regenerate-and-compare are separate methods |
| No text about accessibility tools | Tool candidates | HD11 of step 1 | Add Lighthouse, axe-core, Pa11y, IBM Equal Access Checker, and the static template rules. A clean accessibility run is weak evidence, like a clean AI exploration run |
| "The owner must decide whether to buy it (open decision O6)." | GitHub findings | O6 | O6 is closed. The target owner decides. Add the option `--enable-github-codeql` |
| "The research uses 15 categories." and the category table | Issue categories | R2, HD10, HD11 of step 1 | Add category 16, "Resilience and cloud design patterns", category 17, "Data integrity", and category 18, "Accessibility" |
| The target configuration, which the brief does not define in detail | Command-line interface, Repository layout | R1, A3, A4, Q3, Q5 of step 1, step 2 | Define its sections. Step 1 needs the output folder, taste checks, rule settings, the query-parameter allow-list, the tenancy model, and the environments. Step 2 adds the migration folders, the OpenAPI source, and corrections to detection |
| "ForePass checks whether a target repository obeys the guides that its own profile selects" and the next paragraph | Repository layout | A2, A3, A4, A5 of step 1, Q5 of step 2 | Taste checks are off by default. ForePass does not read a target's prose documents or its `PROJECT_PROFILE.md`. Detection uses the file system alone and appears in the report. The target configuration corrects it. Remove "asks the owner to confirm the result" |
| The tier table | Language tiers | Q1 to Q4 of step 2 | Tier 1 adds shell scripts, Markdown documents, GitHub Actions workflows, and the dependency manifests of each ecosystem. Tier 2 adds SCSS and Java. Tiers apply to each language, not to each repository |
| The rows that use an OpenAPI specification | Detection methods, Command-line interface | Step 2 | No owner repository commits one. ForePass fetches the specification from a running target, or reads a path or a URL from the target configuration |
| The profiles `safe` and `staging`, at lines 150, 168, 418, 509, 663, and 678 | Command-line interface, Fuzz tests, Rules for production safety, Research plan, Build order | Q5 of step 1 | Rename them `read-only` and `read-write`. The target configuration states which profiles each environment permits. Without a statement, only `read-only` is permitted |
| "Fixture corpus" and the rules for new rules | Glossary, Instructions for implementing agents | History check of step 1 | Each rule needs a clean fixture case that it must not report, as well as a case that it must detect |
| No text about the discovery of forgotten hosts | Live track | Q5 of step 1 | Add discovery as a separate category of run, off by default, limited to listed domains and public sources |
| "Coverage-guided fuzz test" and the other rows of the fuzz table | Fuzz tests, or a new section | Q4 of step 1 | Add mutation testing as a separate category of run. It works on a copy outside the target and runs the target's clean, build, and test commands. The expected use is a weekly CI run |
| "CAI, Shannon, and PentAGI are alternatives" | AI exploration | A6, A7 of step 1 | Add ARTEX as a candidate. A framework needs only a target endpoint. Model settings come from environment variables or options |
| The authorization matrix: "It calls each operation in the OpenAPI specification three times" | Rules for production safety | Comment 10 on step 1 | Add one call for each role that the target defines |
| No text about quantum-vulnerable cryptography | Report outputs, or a new section | R3 of step 1 | ForePass reports RSA and elliptic-curve use as an informational inventory that never fails a run |
| "Custom checks must cover the difference." | Tool candidates | R4 of step 1 | ForePass writes the missing GCP checks from the CIS GCP benchmark and offers them to the Prowler project |
| "SonarQube Community Build" in class B | Tool license policy, Tool candidates | Q2 of step 3 | Its license is LGPL-3.0, so class A. SonarQube Cloud and the paid editions stay class C |
| Infer#, CAI, and "Roslyn security analyzers" as candidates | Tool candidates, AI exploration, Position on formal methods | Q2 of step 3 | Remove Infer# and CAI, which are inactive. Name the .NET analyzers and Roslynator. Data races have no tool at level L1, and step 8 records the gap |
| No image scanner is named | Tool candidates | Q2, Q4 of step 3 | Name Grype and Syft. Trivy stays out of the core |
| "Run each tool in a container." | Rules for the tool supply chain | Owner answer of 9 December 2026 on step 3 | Add: no container runs as root. Each runs as a user that is not root, with no added privileges and a read-only root file system |
| "Run each tool in a container." | Rules for the tool supply chain | E1 and E6 of step 4 | Also run each tool with an init process, so a crashed tool ends. Set each tool's telemetry opt-out |
| The three rules for fuzz tests | Fuzz tests | E2 and E4 of step 4 | Replay each crash on a build without instrumentation, and group crashes by stack. Check each harness once against a broken copy of the code |
| "ForePass reports a 'proposed fuzz target' finding" | Fuzz tests, Position on formal methods | E3 of step 4 | The finding states the property in plain words, so a person can judge it before a run |
| "Language models do not yet write reliable TLA+ models." | Position on formal methods | E7 of step 4 | A model derived from code with clear comments found a real gap in minutes. The 8.6 percent figure applies to models written from prose |
| The pipeline in "Solution overview" | Solution overview, Repository knowledge layer | Owner decision of 9 December 2026 | Add a map pre-pass after detection and before the checks. It builds a static code map: a graph of calls, imports, and inheritance, the marker index where markers exist, and the entry points. It writes to `.forepass/history/<run>/map/` |
| No stage links findings to the code structure | Solution overview, Report outputs | Owner decision of 9 December 2026 | Add a link stage after the checks. It places each finding in its function and component, and records callers, dependents, reachability from entry points, and test coverage. Reachability lowers a finding's priority but never hides it, because the graph misses dependency injection, reflection, and dynamic dispatch |
| "ponytail reduces the amount of code that an agent writes." | Repository knowledge layer | Owner decision of 9 December 2026 | Keep ponytail out of ForePass. It belongs to the coding team that owns the target |
| "`archify-cli` scans a repository into a `.archify/` folder." | Repository knowledge layer | Owner decision of 9 December 2026 | Remove archify from the knowledge layer and from AI exploration. Park the archify diagram skill as a candidate for the later visual report |
| "Model check (TLA+)" with TLC | Position on formal methods | Owner decision of 9 December 2026 | Name everystate as a candidate model checker that needs no Java. It belongs to verification, not to codebase understanding |
| No text about graphify's own LLM backend | Repository knowledge layer | M1 of step 5, and the owner's comment of 10 December 2026 | By default graphify runs code only, with `GRAPHIFY_BACKEND=none` and no provider keys in its container. The user may turn on its LLM backend in the configuration |
| No text about edge gates such as Cloudflare Access | Rules for production safety, target configuration | Owner request of 10 December 2026, on step 6 | The target configuration names an edge credential for each host that needs one, by kind and by environment variable, never by value. ForePass gives it only to the containers that contact that host, through a file on tmpfs. No record holds a value. It passes the edge gate only and does not change the profile. ForePass compares protected paths through the edge and at the origin |
| The research plan has eight steps | Research plan | Owner decisions of 10 December 2026 | Add step 9, the artifact track, after step 8. It checks built packages for macOS, iOS, and iPadOS: signatures and notarization, hardening, entitlements, privileged components such as helpers, daemons, and system extensions, embedded secrets, a component list of the package, SLSA provenance, and optional runtime checks in a macOS VM and the Simulator. The sample is `rapid`. Linux, Android with ChromeOS, and Windows are on hold, in issues #1, #2, and #3 |
| The language tiers of step 2 | Languages | Owner decisions of 10 December 2026 | Apple targets need Swift only. Step 9 reviews the tier of Swift. Kotlin with Gradle joins when Android leaves its hold, in issue #2 |
| No text about SLSA | Rules for the tool supply chain, Issue categories | Owner decision of 10 December 2026 | Check the target's release provenance in two ways: statically, from the release workflow, and on the shipped files, with `slsa-verifier`, `cosign verify-attestation`, or `gh attestation verify` |
| No text about edge gates that the origin can bypass | Issue categories 13 and 14, Detection methods | Owner, 10 December 2026, on step 6 | For each cloud service behind a CDN or an access gate, check whether the origin accepts traffic that did not pass the gate. Read the ingress setting in the cloud track. Compare a protected path through the edge and at the origin in the live track. Add the check to the taxonomy as a known issue |
| "Run the agent in a container that can reach only the target." | AI exploration, rule 2 | Owner decision of 10 December 2026, on step 7 | Run AI exploration in an isolated full VM with its own kernel, on a Linux host with KVM or a Mac on Apple silicon. The user creates the VM, or ForePass creates it with consent. Root inside a container is acceptable only with no privileges on the host, as step 7 defines them |
| No text about cloud tools beyond Prowler | Tool candidates, the cloud track, Rules for production safety | Owner decisions of 10 December 2026, on step 6 | ForePass's own cloud checks are Steampipe queries in the ForePass repository, run from a ForePass-built image with recorded digests. Settings a plugin lacks are read from the provider's API. Cloud Custodian is an option, always with `--dryrun`, no actions, pull mode only, and a read-only account. The documentation explains how to create a read-only account. ScoutSuite is not used |
| No text about the order of the live and cloud tracks | Solution overview | Step 6 | The cloud listing of public services runs before the live phases, because it finds addresses that passive discovery cannot see. The owner confirms each one. The scope can name several repositories of one system |
| No text about tools that can call an LLM | Rules for the tool supply chain, Report outputs | Owner comment of 10 December 2026, on step 5 | ForePass passes a tool's LLM capability through when the user turns it on for that tool. The setting names the provider, the model, and the key. Only that tool's container receives the key and network access. The default is off. The report names each tool that used an LLM |
| No text about reachability | Solution overview, Report outputs | M2 and M3 of step 5 | Reachability has three values: through extracted edges, only through inferred edges, and not found. ForePass detects entry points itself from framework knowledge, and adds `@entrypoint` markers where they exist |
| No text about Python tool installs | Rules for the tool supply chain | M5 of step 5 | Install Python tools with `--only-binary=:all:` and `--uploaded-prior-to`, so the seven-day rule covers every dependency and no build script runs |
| "Compare the knowledge layer candidates on a fixed set of outlier queries." | Research plan, step 5 | Owner decision of 9 December 2026 | Step 5 studies the map pre-pass. It runs graphify and the marker index on copies of `knobby/apps` and `theme`, measures coverage, speed, and accuracy, and tests whether the map links findings K1 to K3 to their components and entry points. It also runs `OrderedDrain.tla` through everystate and compares the result with TLC |
| "Give the code track no network access during a scan." | Rules for the tool supply chain | Owner, 9 December 2026, on step 4 part 2 | Network access is a setting for each tool, which the user controls in the target configuration. The default is none. The setting lists why the tool needs the network. TruffleHog verification is the example: it contacts hosts that the target names |
| "Do not adopt a tool release that is less than seven days old." and the upgrade rule | Rules for the tool supply chain | Owner, 9 December 2026, on step 4 part 2 | Upgrades are never automatic. A separate script that the user runs, such as `upgrade.sh`, proposes changes to `tools.lock`. It shows the evidence for each tool: digest, signature or attestation, release age, license, maintainers, and the archive state of the repository. It runs the fixture corpus, and it writes nothing until the user confirms. A scan never upgrades a tool |
| `forepass tools check` reads advisories | Rules for the tool supply chain | Owner, 9 December 2026, on step 4 part 2 | Also watch the tools themselves: advisories for each pinned tool, archived or inactive repositories, license changes, maintainer changes, and tags that move to a new commit. Check each image digest and file checksum before each run, not only at install. Treat tool output as untrusted data: validate SARIF and escape all text in reports |
| No text about the target's dependencies | Solution overview, Rules for production safety | Owner, 9 December 2026, on step 4 part 2 | Dependency installation is optional and runs only inside a container. ForePass infers a command from the lock file where it can, such as `npm ci --ignore-scripts` or `dotnet restore`. The user can give a different command or turn it off. Install scripts and builds run code from the target, so each needs the user's consent. The report lists the tools that could not run without installation |
| No text about suppression comments in the target | Report outputs | Owner, 9 December 2026, on step 4 part 2 | ForePass honors a suppression comment in the target only when it gives a reason. The report lists each suppression without a reason |
| No text about how default rules are chosen | Detection methods, Tool candidates | Noise results of step 4 part 2 | Choose the default rules of each tool by measured noise. Leave out or demote rules such as `security/detect-object-injection`. Naming rules and Markdown style are taste checks |
| No text about vendored code, file kinds, or changed files | Solution overview, Detection methods | Noise results of step 4 part 2 | Detect vendored and minified files by content, such as very long lines, as well as by folder name. Treat tests, documents, build scripts, and vendored code as separate kinds. Run migration rules only on migrations that changed since the last run |

## Codebase understanding

On 9 December 2026 the owner asked for a look at four tools, and proposed "codebase understanding" as a third category. The owner then decided that codebase understanding is a pre-pass: a static map of the target that ForePass builds before the checks and uses to link findings. A visual, interactive report that shows how a finding's file or component relates to others comes later. The table "Text that Draft 4 must change" records the decisions. The owner also suggested that the marker index of the instructions template could serve that category on its own. Facts read on 9 December 2026:

| Tool | Repository, license | Age and activity | What it does | Static or LLM |
|---|---|---|---|---|
| everystate | `mattzcarey/everystate`, MIT | Created 12 November 2026. 10 releases. v0.4.6 of 1 December 2026 passes the seven-day rule | A TLA+ model checker in Rust, with TLC's input and output formats. It also checks a log of a real system against a model (`everystate conform`). Its agent skill has an LLM write the model from code | The checker is static. The model is written by an LLM or a person |
| graphify | `Graphify-Labs/graphify`, Apache-2.0 | Created April 2026. Releases daily | Parses code with tree-sitter into a graph of calls, imports, and inheritance in `graph.json`. Finds hubs and subsystems, and answers path and query questions. Its source refers to the C# grammar, but this was not tested | Static for code. Documents and media use an LLM if one is configured |
| archify | `tt-a1i/archify`, Apache-2.0 | Created April 2026. v3.3.5 of 6 December 2026 | An agent skill. The LLM writes a typed JSON description of the architecture, and Archify checks it against the source and draws it. "Architecture Diagnosis" reports cycles, coupling, and layer breaks, but not for C# | LLM, with static checks of the LLM's output |
| ponytail | `DietrichGebert/ponytail`, MIT | Active | A prompt that makes a coding agent write less code. `/ponytail-review` and `/ponytail-audit` have an LLM review a change or a repository | LLM. It guides authoring, as the brief already says |

Notes for research step 5:

- The brief names `archify-cli`, which scans a repository into `.archify/`. A search on 9 December 2026 did not find it. The popular archify is the diagram skill above.
- graphify and the marker index fit ForePass's preference for static analysis. archify and ponytail need an LLM, so they fit the AI exploration mode at most.
- everystate could replace the Java TLC runner. Step 5 can run `specs/research/04-experiments/tla/OrderedDrain.tla` through it and compare the result with TLC.
- The marker index reads semantic markers that only repositories from the instructions template have. On another target, it indexes files without markers. It writes to `local/` in the repository, so ForePass needs it to write to `.forepass/history` instead.

## Suggestions for the instructions repository

The owner accepted these suggestions for `~/Work/pvk2007/instructions`. They do not change ForePass. This session did not change that repository.

| # | Suggestion | Source |
|---|---|---|
| 1 | Add a guide for Dockerfiles: pinned base images, a non-root user, no secrets in build arguments, and multi-stage builds | Q7 of step 1, gap 6 |
| 2 | The header generator should take the license from `LICENSE`. It now writes MIT by default | Q8 of step 1, gap 7 |
| 3 | `COPYRIGHT_HEADER.md` names `LICENSE.md`. Repositories made from the template have `LICENSE` | Q8 of step 1 |

## Work that needs no decision

A coding agent can do these tasks now:

1. Complete the TODO entries in `PROJECT.md` that the design brief answers, such as the architecture.
2. Create the files in `agentknowledge/` and `CHANGELOG.md` that `WORKFLOW.md` requires. The folder `agentknowledge/` is empty, so this session did not append to `history.jsonl`.

## Session history

| Date | Session | Result |
|---|---|---|
| 10 November 2026 | Design conversation in the Claude project "codesecqual" | Drafts 1 to 3 of the design brief. The name ForePass. The package design. The domain outcrop.us for package names |
| 10 November 2026 | Decision review and research step 1, in this repository | The owner confirmed or changed each proposed decision and closed O1, O2, O4, O5, O6, and O8. O3 stays open. Draft 1 of `specs/research/01-taxonomy.md`. A link to the brief in `ADDITIONAL.md`. A new `CONVERSATION.md` |
| 8 December 2026 | Owner comments on the taxonomy | Twelve comments answered. Decisions R1 to R4. Draft 2 of `specs/research/01-taxonomy.md`, with 168 known issues in 16 categories |
| 8 December 2026 | Answers to Q1 to Q8 of the taxonomy | The owner answered each question. New rules A1 to A7, such as universal and taste checks, and the output folder `.forepass/history`. The live profiles become `read-only` and `read-write`. Discovery and mutation testing become separate categories of run. A check of four local repository histories found 27 new issues. The owner accepted 24 of them, added five about concurrent edits, and added categories 17 and 18. The brief and the status record now carry the GPL-3.0-or-later header |
| 8 December 2026 | Draft 3 of the taxonomy | Draft 3 applies all answers and decisions. 203 known issues in 18 categories. A column "Set" sorts each guide rule. Five rows moved to category 17 and keep their identifiers. Pushed to GitHub at the owner's request, then committed again |
| 9 December 2026 | Research step 2 | The owner accepted Draft 3 of the taxonomy. Draft 1 of `specs/research/02-languages.md`, from the file types and manifests of eight local repositories. Six questions for the owner |
| 9 December 2026 | Research step 3 | The owner accepted step 2. Draft 1 of `specs/research/03-tool-survey.md`, from the repositories of 81 tools. Noise is not measured yet |
| 9 December 2026 | Answers on research step 3 | The owner answered Q1, Q3, Q4, and Q5. Infer# and git-secrets stay inactive, with evidence. Containers need the owner's check of each image and never run as root |
| 9 December 2026 | Research step 4 | Draft 1 of `specs/research/04-verification-and-fuzz.md`. Coyote, TLA+, and SharpFuzz on a copy of Knobby found K1 to K3. K3 was confirmed on PostgreSQL. The noise run measured the selected tools on two samples. The owner set per-tool network access, a user-run upgrade script, and rules for dependency installs and suppressions. The owner accepted the step |
| 9 December 2026 | Research step 5 | Draft 1 of `specs/research/05-knowledge-layer.md`. graphify mapped both samples and linked K1 and K2 to their endpoints. everystate matched TLC. The owner accepted the step with the proposed answers |
| 10 December 2026 | Plan for research step 6 | The plan in `specs/research/06-live-and-cloud.md` now lists its inputs for any target. The owner approved the plan. The owner's comment on step 5 makes a tool's LLM capability a passthrough that the user turns on |
| 10 December 2026 | Research step 6 | Draft 1 of `specs/research/06-live-and-cloud.md`, with six phases on Knobby's deployment and cloud project. Findings K4 and K5, and the bypass of the edge gate at Keycloak's origin. The owner accepted the step and turned on the Cloud Resource Manager API. A second run of phase 6 added 6 checks and still missed K5. Four Steampipe queries found K5. Cloud Custodian is an option with a dry run that ForePass enforces. Q5 and Q8 are open. Issues #1 to #3 put Linux, Android, and Windows on hold |

The first design conversation took place outside this repository. `CONVERSATION.md` records only that it happened. The section "Decisions" in the design brief records its results.
