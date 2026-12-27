<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 8041ed48-91c2-4f4d-a78f-ca6c0555a11c
Created: 2026
-->

<!-- AGENT: Research step 8 output. The coverage matrix of the 19 categories
against the language tiers, and the gaps. For each gap it names the lowest
level that closes it. Row identifiers such as T04-01 refer to
specs/research/01-taxonomy.md. Tools come from specs/research/03-tool-survey.md
and the runs in steps 4 to 7. -->

# ForePass research step 8: coverage and gaps

## Purpose

This step builds the coverage matrix. It sets, for each of the 19 categories and each language tier, what detects the issues, and where a gap remains. For each gap it names the lowest level that closes it, as research step 1 defined:

| Level | Meaning |
|---|---|
| L1 | A selected tool detects the issue |
| L2 | A new rule for an existing tool detects it, such as an Opengrep rule or a Spectral rule |
| L3 | Only a custom analyzer or a ForePass component detects it |

The matrix draws on the taxonomy of step 1, the tiers of step 2, the tool survey of step 3, and the runs of steps 4 to 7. The taxonomy set a first level for each issue. This step confirms the final level for each gap.

## The language tiers

| Tier | Languages and artifacts |
|---|---|
| 1 | C#, TypeScript, JavaScript, Python, SQL (PostgreSQL), Dockerfiles and base images, shell, CI workflows, Markdown |
| 2 | HTML, CSS, SCSS. Java moved to tier 1 on 18 December 2026, per decision D41, and research step 11 surveys its tools |
| 3 | Go, Swift, Rust |

A tier is complete when each applicable category has a runner for each language in the tier. Tiers apply to each language, not to each repository. The shell, CI workflow, and Markdown additions follow step 2.

## The coverage matrix

Each row names the category, its main detection method, the tools at L1, and the lowest level that the category reaches. A category that reads "L3" has at least one row that only a custom analyzer closes.

| # | Category | Main method | L1 tools | Lowest level and note |
|---|---|---|---|---|
| 1 | Code security | Pattern match, data-flow | Opengrep (all tier 1). C#: .NET analyzers, Roslynator, Security Code Scan. Python: Bandit, Ruff. JS and TS: ESLint with typescript-eslint, eslint-plugin-security, eslint-plugin-no-unsanitized. Secrets: gitleaks, TruffleHog, detect-secrets. CI workflows: actionlint, for script injection and passwords. Imports: CodeQL, GitHub secret scanning | L1 for most rows. L2 for some guide rules |
| 2 | Supply chain and system | Advisory lookup, configuration | osv-scanner, pip-audit, Syft, Grype, retire.js, ScanCode, Checkov, hadolint, KICS for Compose files, dclint, zizmor, actionlint, ShellCheck, OpenSSF Scorecard, GuardDog. Imports: Dependabot | L1. osv-scanner runs, with the grant `osv = "download"` (#472). Dependency-Check runs on the jars of the Java build as a second opinion, with the grant `nvd = "download"` (#458). Trivy stays out of the core after CVE-2026-33634. The license allow-list needs target configuration (G10) |
| 3 | AI-specific security | Runtime probe, AI exploration, custom | garak, promptfoo, assay. AI exploration: Strix. Java code: ForePass's Opengrep pack `forepass-ai-java` | L1 for the probes. Strix is the working exploration engine. Shannon and ARTEX are tracked in issues 4 and 5. For Java, the pack covers T03-01 and T03-03 to T03-10 in LangChain4j, Spring AI, and the OpenAI and Anthropic SDKs. The model file rules also read DJL, ONNX Runtime, and Weka. T03-07 runs with the tenancy model `column` (#473) |
| 4 | Concurrency correctness | Systematic test, model check | Coyote (.NET, systematic test of a written path, proposal P-02), TLA+ (model check) | Gap for T04-01. Data races have no automatic detector outside Java, because Infer#, the only static race analyzer for .NET, is excluded (G1). For Java, Infer's RacerD detects them (#459). Coyote does not scan for races. T08-12 resource leaks keep Opengrep and the .NET analyzers at L1 |
| 5 | Contracts and interfaces | Specification lint and comparison | vacuum, Spectral (OpenAPI), oasdiff (OpenAPI diff), buf (Protobuf) | L1 |
| 6 | Maintainability | Clone detection, complexity | jscpd, PMD CPD, knip (JS and TS), vulture (Python), the template metrics tool. Optional: SonarQube Community Build (class B) | L1. The complexity limits come from the guides, as settings |
| 7 | Architecture conformance | Outlier check, specification comparison | dependency-cruiser (JS and TS), import-linter (Python), ArchUnit and jdeps (Java), graphify (all), the marker index | L3. The outlier check and drift are custom (G2, G3). The graphify SQL grammar is a gap (G8). For Java, ArchUnit and jdeps read the class uses, and ForePass checks T07-01 to T07-03 against the section `[architecture]` (#474) |
| 8 | Performance and resource use | Pattern match, custom | k6 (T08-09). Opengrep rules and .NET analyzers for the code rows. A ForePass check of the resolved Compose project for resource limits (T08-13) | L3. Query-in-loop and unbounded reads are custom. T08-08 needs the database schema (G4) |
| 9 | Data handling and privacy | Data-flow, outlier check | Opengrep data-flow rules | L3. The authorization matrix (T09-10) and the outlier checks are custom (G2) |
| 10 | Test and documentation quality | Mutation test, custom | StrykerJS, Stryker.NET, mutmut, PIT (mutation run). lychee, markdownlint-cli2, Vale. Imports: JaCoCo | L3. Tests that assert nothing and a document that contradicts the code are custom. The JaCoCo import reads Java coverage reports for T10-04, and PIT runs in `forepass mutate` for T10-05 (#460). With `test_vm = true`, PIT runs the tests that start containers in ForePass's test VM (#466) |
| 11 | Input handling | Fuzz test, property test, API fuzz | SharpFuzz (.NET), Atheris (Python), Jazzer.js (Node), Jazzer (Java). Hypothesis, fast-check, FsCheck. Schemathesis, RESTler | L1. Jazzer runs Java fuzz tests in `forepass fuzz` (#461). The other fuzz tools are planned for `forepass fuzz` too, per D44, and property tests for the deep profile. Atheris may lag current Python (G11) |
| 12 | Guide conformance | Pattern match, custom | The marker index. Rule packs for the taste checks | L3. The ForePass core checks T12-01 to T12-03 |
| 13 | Live exposure | Runtime probe | ZAP, Nuclei, testssl.sh, k6, subfinder | L1. The Nuclei template filter is a gap to manage (G9) |
| 14 | Cloud posture | Configuration query | Prowler, Steampipe. Optional: Cloud Custodian in dry run | L2. Prowler lacks many GCP checks, written as custom checks or Steampipe queries (G6) |
| 15 | Identity posture | Configuration query | Prowler, Steampipe | L2. The same GCP gap as category 14 (G6). K5 needs a custom query |
| 16 | Resilience and cloud design patterns | Pattern match, configuration query | Opengrep rules for the code rows, Steampipe queries for T16-05 and T16-08, KICS for Compose health checks and restart policies (T16-11) | L3. This category is new and mostly custom |
| 17 | Data integrity | Database consistency query, change analysis | Squawk, the framework's drift check | L3 for some rows. Five rows moved here from categories 4 and 5 |
| 18 | Accessibility | Runtime probe, pattern match | axe-core, Lighthouse, IBM Equal Access (live). html-validate (HTML), eslint-plugin-jsx-a11y (JSX), Stylelint (CSS) | L2. Plain TypeScript that builds the DOM has no static tool (G7). On by default for a web front end (HD12). The FreeMarker and Velocity template checks cover rows T18-04 and T18-06 in template text (#462) |
| 19 | Logic correctness | Pattern match | Go: Opengrep with `dgryski-semgrep-go`. JavaScript and TypeScript: ESLint core and typescript-eslint rules. C#: the .NET analyzers and Roslynator. Python: Ruff. Shell: ShellCheck. CI workflows: actionlint. Dockerfiles: hadolint. Compose files: Docker Compose `config` and a ForePass port check. SQL: SQLFluff. PL/pgSQL function bodies: plpgsql_check, in a throwaway database. Templates: Jinja, Nunjucks, Handlebars, and ejs-lint, which compile without rendering, and djLint. Razor: the .NET build. For T19-02, Python: Ruff, with the version that each folder declares | L1. plpgsql_check needs the user to name the order of the schema files, or a command that builds the schema (G12). T19-02 runs only for Python so far (#437). The user added this category on 16 December 2026 |

The authorization matrix is a cross-track check. It covers T13-06, T13-07, T13-13, and T09-10. No tool provides it. It is a ForePass component at L3, and it is the main original value, with the outlier check.

## The gaps

| # | Gap | Lowest level | Plan |
|---|---|---|---|
| G1 | Data races, T04-01, have no automatic detector outside Java. Infer#, the only static data-flow race analyzer for .NET, is excluded for being inactive since 2023. For Java, Infer 1.3.0's RacerD detects races across methods since #459. Coyote does not scan for races. It runs a systematic test of one written path, so it is a different method | A written Coyote systematic test for each risky path, .NET only, through proposal P-02. Otherwise L3 or no coverage | ForePass reports a missing Coyote test for an optimistic-concurrency or retry path (T04-08). It does not detect an unknown race across the code. The limit goes in `not-tested.md`. T08-12, resource leaks, is not part of this gap, because Opengrep and the .NET analyzers cover it |
| G2 | The outlier or inconsistency check, 30 known issues, including the authorization matrix | L3 | A custom analyzer on the knowledge layer, decision O3 and graphify. 19 issues need L3. For 11, an Opengrep rule or a cloud query finds first candidates at L2. The main original value |
| G3 | Architecture drift, T07-05: a designed component missing, or an undesigned component present | L3, partly checkable | A custom comparison of the stated design against graphify's graph |
| G4 | Performance rows: a query in a loop, an unbounded read. T08-08 needs the schema | L3 for the custom rows, L2 for the Opengrep rows | Opengrep rules find simple shapes. A graphify query finds the query-in-loop shape |
| G5 | Guide conformance markers, T12-01 to T12-03 | L3 | The ForePass core reads the markers, as the marker index does today |
| G6 | GCP cloud and identity checks that Prowler lacks, including K5 and the `invokerIamDisabled` setting | L2 | Write each as a Prowler custom check or a Steampipe query, from the CIS GCP benchmark, as a separate thread. Offer each to the Prowler project. Read `invokerIamDisabled` from the Cloud Run API, because the plugin has no column |
| G7 | Accessibility of plain TypeScript that builds the DOM | L2, or the live engines | A static rule set for plain DOM code, or rely on axe-core and Lighthouse against the running pages |
| G8 | graphify's SQL grammar limits the architecture and outlier checks on SQL | L2 or L3 | Confirm graphify's SQL coverage, and fall back to a custom query for the SQL rows it misses |
| G9 | Nuclei's template filter, from step 6 | L1, operational | Select templates by tag and severity, and record the selection in the run |
| G10 | A dependency whose license the target does not allow, T02-14 | L2, with target configuration | Without a license allow-list, ForePass reports an informational inventory, decision HD9 |
| G11 | Atheris may support only Python up to 3.10 | L1, with a fallback | Confirm support in step 4's successor. For newer Python, fall back to Hypothesis property tests |
| G12 | Logic correctness, T19-01, has no rules running for the body of a PL/pgSQL function, which SQL parsers read as a string. Added on 16 December 2026. The same day, ESLint, the .NET runner, and a new Ruff runner began to run logic rules for the other tier 1 languages (#425, #426, #427). Go has the vendored Opengrep pack `dgryski-semgrep-go`. A ShellCheck runner closed the shell part on 17 December 2026 (#428), an actionlint runner closed the CI workflow part the same day (#431), a hadolint runner closed the Dockerfile part (#430), and a SQLFluff runner closed the SQL part, except PL/pgSQL bodies (#429). A plpgsql_check runner closed the PL/pgSQL part (#432). It checks a function only when the user sets `sql_schema_order` or `sql_schema_command`, because ForePass does not guess the order of the schema files. A Docker Compose runner closed the Compose part the same day (#439). Template checks closed the template part on 18 December 2026 (#443). Jinja, Nunjucks, Handlebars, and ejs-lint compile each `.j2`, `.jinja`, `.njk`, `.hbs`, and `.ejs` file without rendering it, djLint adds its structure defect rules, and the .NET build already checks Razor files. Swift and Rust, in tier 3, have none either (#444) | L1 | SQLFluff for SQL (#429), plpgsql_check for PL/pgSQL functions (#432), hadolint for Dockerfiles (#430), actionlint for CI workflows (#431), Docker Compose `config` with a ForePass port check for Compose files (#439), and the template checks (#443). `10-logic-tools.md` holds the research and the image that the user chose for each one on 17 December 2026 |
| G13 | Java moved to tier 1 on 18 December 2026, per decision D41. The scope is Maven, Keycloak extensions and themes, FreeMarker and Velocity templates, Java properties files, `META-INF/services` registrations, and Cloud Run service files. Only the tools that already read these files cover them, such as the secret scanners and Opengrep. Most categories have no runner for them (#445). Since then, the Java properties check covers properties files (#456). The Cloud Run check covers service files (#457). The services check covers `META-INF/services` files and Keycloak providers (#452). The Keycloak version and Dependabot coverage checks cover Keycloak versions and the Dependabot file (#453), with twelve package-ecosystem names (#464). The FreeMarker check covers the patterns and message keys of FreeMarker templates (#454). The Velocity check covers macro calls, `#evaluate`, reflection, and unescaped references in Velocity templates (#455). The Maven build check covers moving versions, plugin versions, plain HTTP, TLS and checksum settings, and build extensions (#463). PMD covers logic, resource, concurrency, crypto, dead code, and test defects in Java source (#450). SpotBugs with Find Security Bugs covers logic, concurrency, resource, maintainability, and security defects in the classes of the Java build, in 52 rows (#448). Error Prone with NullAway covers logic, concurrency, null, maintainability, documentation, and test defects in a javac pass over the Java build, in 28 rows (#449). javac's deprecation lint covers deprecated Java calls, one part of #434. ForePass's Opengrep rules cover redirects, token checks, replay guards, logs, and timeouts in Java, and realm resources, authenticators, and mappers in Keycloak extensions (#451). Infer covers data races, deadlocks, null dereferences, and leaks across the methods of the Java build (#459). The JaCoCo import covers the line coverage of each Java module, and PIT in `forepass mutate` covers the lines whose changes no test catches (#460). osv-scanner covers the known vulnerabilities of Maven dependencies, through the versions that the Java build resolved, and of each other ecosystem (#472). Dependency-Check checks the jars of the Java build and of the target against the NVD data, as a second opinion (#458). ForePass's own Java build also builds Gradle builds, so these tools read Gradle projects too (#467). ForePass's Opengrep pack `forepass-ai-java` covers category 3 for Java (#473). ArchUnit and jdeps cover rows T07-01 to T07-03 against the section `[architecture]` (#474). Rows T07-04 to T07-06 need no Java runner, because they are custom checks for every language. Closed on 27 December 2026: each category has its Java runners or belongs to another Epic, such as guide conformance in Epic #55. Clone detection, rows T06-01 and T06-02, has no runner in any language yet. Features #145 and #146 hold it, with PMD CPD and jscpd. Feature #445 stays open for Task #483, which gives the Java tools the classes of Groovy, Scala, and Kotlin code. | L1 for most categories | Research step 11 surveys the tools for each category (#446). The user decides for each one, and each choice ships as a Task under the Epic of its category |

## What ForePass must build

The matrix shows that tools cover most rows at L1, and new rules cover most guide rows at L2. The original ForePass work is at L3:

- The outlier check and the authorization matrix (G2), on the knowledge layer. This is the core value.
- Architecture drift (G3), the performance shapes (G4), and the marker checks (G5).
- The GCP checks that Prowler lacks (G6), as a separate thread offered upstream.

Every category reaches at least L2, with one exception. Data-race detection, T04-01 and gap G1, has no automatic tool outside Java now that Infer# is excluded. For Java, Infer's RacerD detects races. For .NET, a written Coyote systematic test covers a named path. ForePass records the race-detection limit in `not-tested.md`.

## Effects on ForePass

| # | Effect | Where it goes |
|---|---|---|
| F1 | ForePass ships three layers: the selected L1 tools, the L2 rule packs for the guide and taste checks, and the L3 custom analyzers for the outlier check, the authorization matrix, architecture drift, and the performance shapes. The `not-tested.md` report names every category, language, and asset a run did not examine, including the G1 concurrency gap | Draft 4, section "Coverage", and `not-tested.md` |
| F2 | The GCP checks that Prowler lacks are a separate thread of work, written as Prowler custom checks or Steampipe queries from the CIS GCP benchmark, and offered to the Prowler project under its Apache-2.0 license | Draft 4, section "Cloud" |

## Questions for the user

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Accept the coverage matrix and the 11 gaps, with the lowest level named for each? | Yes |
| Q2 | For G1, accept that concurrency defects outside .NET have no tool, and that ForePass records the limit rather than building a custom race detector now? | Yes. A custom race detector is out of scope for the first release |
| Q3 | For G7, build a static accessibility rule set for plain DOM TypeScript, or rely on the live engines? | Rely on the live engines for the first release, and record the static gap |
