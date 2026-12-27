<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: d1adfcfc-68ab-4817-8b84-c4bcd1847f7b
Created: 2026
-->

<!-- AGENT: Research step 3 output. Scores each candidate tool on license class, maintenance, SARIF output, and offline use, and selects tools for each category. Row identifiers such as T02-08 refer to specs/research/01-taxonomy.md. Noise is not measured yet. -->

# ForePass research step 3: tool survey

- Status: Draft 1, accepted on 9 December 2026
- Date: 9 December 2026
- Research step: 3 of 8, as `specs/design-brief.md` defines it in the section "Research plan"
- Inputs: the design brief, Draft 3, `specs/research/01-taxonomy.md`, Draft 3, and `specs/research/02-languages.md`, Draft 1
- Next step: research step 4, `04-verification-and-fuzz.md`. It starts after the user accepts this document

## Summary

The brief defines research step 3: "Survey the tools for each category and tier 1 language. Score each tool on license class, maintenance, SARIF output, offline use, and noise. Include the fuzz tools, the AI exploration frameworks, and SonarQube. Confirm how the ForePass run loads an analyzer without a package reference in the target."

This draft checked 81 tool repositories on GitHub on 9 December 2026. It scores four of the five measures. It does not measure noise, because noise needs a run of each tool. The section "Noise" asks the user how to measure it.

Seven results matter most:

1. Most candidates are active and have a class A license. 61 of the 81 published a release in the last six months.
2. Four candidates are inactive. CAI is archived. Infer# has had no release since May 2023. Security Code Scan has had no release since September 2022, and the sample application depends on it. git-secrets has had no commit for more than a year. Two more, detect-secrets and eslint-plugin-jsx-a11y, have had no release for more than a year.
3. An attacker published a malicious Trivy release in March 2026 (CVE-2026-33634). This draft selects Grype and Syft for images and keeps Trivy out of the core. The incident confirms the brief's rule to pin each tool by version and checksum.
4. SonarQube Community Build has an LGPL-3.0 license. By the brief's own policy, that makes it class A, not class B.
5. 30 of the 81 repositories write SARIF natively. ESLint and most others need a formatter or a small converter in the normalizer. The section "SARIF" lists which.
6. The draft selects 64 tools and names 12 more as candidates, optional runners, or imports. Each selected tool adds an entry to `tools.lock` and a possible point of compromise. The user can narrow the list.
7. ForePass can load a C# analyzer without a package reference. It builds a copy of the target with an MSBuild property that imports a props file from outside the target. ESLint, Opengrep, Ruff, and Bandit need no reference at all.

## Method

For each candidate, this step read the GitHub repository through the GitHub interface with `gh`. It recorded the license, whether the repository is archived, the date of the last push, and the latest release. It then searched the source of each repository for the word "SARIF". Where a search found one or two matches, this step read the file paths to decide whether the tool writes SARIF.

The measures have these meanings:

| Measure | Values |
|---|---|
| Class | A, B, or C, as the brief defines them in the section "Tool license policy" |
| Maintenance | "Active": a release on or after 9 June 2026. "Slow": no release since then, but a push in the last 12 months. "Inactive": no push in the last 12 months, or archived. Some tools publish releases only on npm or PyPI, which this step did not read. The column notes them |
| SARIF | "Native": the tool writes SARIF. "Formatter": a separate formatter writes SARIF. "Converter": ForePass must convert the tool's JSON. "Not a finding": the tool does not report findings, such as an SBOM generator |
| Offline | "Yes": the tool runs without a network. "Cached data": it needs a database that ForePass can download in advance. "Network": it needs the network by design |

The method has five limits:

- Activity is not quality. An active tool can still be noisy or wrong.
- The offline values come from the tools' documentation and their design, not from a test. Research step 4 runs the selected tools and confirms them.
- This step did not read each tool's rule list. A taxonomy row marked L1 still needs a check that the tool has the rule. That check happens when the rule packs are built.
- The brief names web pages, not repositories, for two candidates: ponytail and graphify. This step did not score them. Research step 5 examines graphify with the knowledge layers.
- Java moved to tier 1 on 18 December 2026, per decision D41 of the brief, and research step 11 surveys its tools. The rest of this note is the record of 9 December 2026.
- Java moved to tier 2 on 9 December 2026. This survey covers it only through tools that also serve tier 1, such as Opengrep, PMD, PIT, and Jazzer. The Java-specific survey is deferred. Its candidates are SpotBugs with the Find Security Bugs plugin, OWASP Dependency-Check as a second opinion to osv-scanner on `pom.xml`, PMD, and Checkstyle. FindBugs is the dead predecessor of SpotBugs, and SpotBugs replaces it. Checkstyle rules are mostly taste checks. The seven-day age rule applies when the survey runs, so this note records no version. The user named these candidates in the review of 12 December 2026.

## Code security (category 1)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| Opengrep | Most pattern and data-flow rows, all tier 1 languages | LGPL-2.1, A | v2.1.0, 25 November 2026 | Active | Native | Yes | Select. Default analyzer |
| .NET analyzers (Microsoft.CodeAnalysis.NetAnalyzers) | C# rows, such as T01-10 and T04-02 | MIT, A | Ships with the .NET SDK | Active | Native, through the compiler's error log | Yes | Select for C# |
| Roslynator | C# quality rows | Apache-2.0, A | v5.0.1, 4 October 2026 | Active | Native | Yes | Select for C# |
| Security Code Scan | C# security rows | LGPL-3.0, A | 5.6.7, 5 September 2022 | Inactive | Native | Yes | Exclude. The sample application references it, so ForePass reports the inactive dependency |
| Infer# | T04-01, T08-12 | MIT, A | v1.5, 31 May 2023 | Inactive | Native | Yes | Exclude. T04-01 loses its only tool. Step 8 records the gap, with Coyote as the fallback through proposal P-02 |
| Bandit | Python rows | Apache-2.0, A | 1.9.4, 25 February 2026 | Slow. Commits continue | Native | Yes | Select for Python |
| Ruff | Python rows, T11-09 | MIT, A | 0.17.6, 19 November 2026 | Active | Native | Yes | Select for Python |
| ESLint with typescript-eslint | TypeScript and JavaScript rows | MIT, A | v8.75.0, 7 December 2026 | Active | Formatter | Yes | Select |
| eslint-plugin-security | TypeScript and JavaScript security rows | Apache-2.0, A | v4.2.1, 30 October 2026 | Active | Formatter | Yes | Select |
| eslint-plugin-no-unsanitized | T01-02 | MPL-2.0, A | v4.1.5, 19 February 2026 | Slow. Commits continue | Formatter | Yes | Select |
| CodeQL alerts | Import only | C | Not applicable | Not applicable | Native | Network | Import with `--enable-github-codeql` (decision O6) |

### Secrets

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| gitleaks | T01-07, T02-06 | MIT, A | v8.30.1, 21 March 2026 | Slow. Commits continue | Native | Yes | Select. Primary secret scanner |
| TruffleHog | T01-07 | AGPL-3.0, A | v3.100.1, 23 November 2026 | Active | Native | Yes. Its verification step calls the network | Select as a second scanner, with verification off by default |
| detect-secrets | T01-07 | Apache-2.0, A | v1.5.0, 6 May 2024 | Slow | Converter | Yes | Exclude. gitleaks covers it |
| git-secrets | T01-07 | Apache-2.0, A | No releases | Inactive. Last push 17 September 2025 | Converter | Yes | Exclude. It is a commit hook, not a scanner |
| GitHub secret scanning alerts | T01-07 | C | Not applicable | Not applicable | Native | Network | Import |

## Supply chain and system security (category 2)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| osv-scanner | T02-01, every ecosystem of step 2 | Apache-2.0, A | v2.7.1, 9 November 2026 | Active | Native | Cached data | Select. Primary dependency scanner |
| Syft | T02-12, T02-14, inventory | Apache-2.0, A | v1.57.2, 16 November 2026 | Active | Not a finding | Yes | Select. Builds the component inventory |
| Grype | T02-03, X-04 | Apache-2.0, A | v0.122.1, 18 November 2026 | Active | Native | Cached data | Select. Image and inventory vulnerabilities |
| Trivy | T02-03, T02-07 | Apache-2.0, A | v0.77.0, 1 December 2026 | Active | Native | Cached data | Exclude from the core. A malicious release, v0.69.4, was published in March 2026 |
| retire.js | T02-12 | Apache-2.0, A | 6.1.2, 25 November 2026 | Active | Converter | Cached data | Select for copied JavaScript files |
| ScanCode Toolkit | T02-14 | Apache-2.0, A | v33.0.0, 1 December 2026 | Active | Converter | Yes | Select for license detection |
| cdxgen | T01-34 | Apache-2.0, A | v13.9.0, 27 November 2026 | Active | Native | Yes | Candidate for the cryptographic inventory. Step 4 tests it |
| Checkov | T02-04 to T02-07 | Apache-2.0, A | 3.4.14, 1 December 2026 | Active | Native | Yes | Select |
| hadolint | Dockerfile rows | GPL-3.0, A | v2.16.1, 7 December 2026 | Active | Native | Yes | Select |
| zizmor | T02-08 | MIT, A | v1.33.1, 22 November 2026 | Active | Native | Yes, with its offline mode | Select. Primary workflow scanner |
| actionlint | T02-08 | MIT, A | v1.7.12, 30 March 2026 | Slow. Commits continue | Native, through a template | Yes | Select as a second workflow checker |
| ShellCheck | Shell rows, new in tier 1 | GPL-3.0, A | v0.12.0, 3 December 2026 | Active | Converter | Yes | Select |
| OpenSSF Scorecard | T02-11 | Apache-2.0, A | v5.7.0, 19 November 2026 | Active | Native | Network | Select for dependency health |
| GuardDog | T02-11 | Apache-2.0, A | v3.2.0, 12 August 2026 | Active | Native | Network | Select for suspicious new packages |
| pip-audit | T02-01 for Python | Apache-2.0, A | v2.10.1, 10 June 2026 | Active | Converter | Cached data | Exclude. osv-scanner covers Python |

## AI-specific security (category 3)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| garak | T03-02 | Apache-2.0, A | v0.18.0, 4 December 2026 | Active | Converter | Needs a model | Select |
| promptfoo | T03-02 | MIT, A | 0.127.0, 2 December 2026 | Active | Native | Needs a model | Candidate. The brief notes that OpenAI acquired the company in March 2026 |
| assay | MCP tool calls | MIT, A for the engine | v8.2.0, 4 December 2026 | Active | Native | Yes | Candidate. The project has 17 stars, so its future is uncertain |

The code rows of category 3, such as T03-01 and T03-05, use Opengrep rules.

For Java, on 27 December 2026, the survey found no open-source tool with rules
for model calls. CodeQL's query `js/system-prompt-injection` covers JavaScript
only. Semgrep's AI pack covers Python only, as a third-party comparison reports.
Moderne's recipe `FindPromptInjection` covers Java and needs a Moderne
subscription. Sonar's rule S7518 covers prompt injection in Java, and the survey
did not find it in an open-source analyzer. So ForePass writes its own Opengrep
rules for Java, in `forepass-ai-java.yaml` (#473).

## Concurrency and verification (category 4)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| Coyote | T04-08, proposal P-02 | MIT, A | v1.7.11, 30 October 2026 | Active | Converter | Yes | Select. Step 4 writes one test |
| TLA+ tools | T04-11, proposal P-03 | MIT, A | v1.8.0, 6 December 2026 | Active | Converter | Yes | Select. Step 4 writes one model |

The other rows of category 4 use Opengrep rules and the .NET analyzers.

## Contracts and interfaces (category 5)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| vacuum | T05-01, T05-05, T05-09, T11-07, T17-05 | MIT, A | v0.43.0, 25 November 2026 | Active | Native | Yes | Select. It reads Spectral rule sets |
| Spectral | Same rows | Apache-2.0, A | v6.17.1, 6 November 2026 | Active | Native | Yes | Keep as the second choice |
| oasdiff | T05-02 | Apache-2.0, A | v1.42.0, 4 December 2026 | Active | Native | Yes | Select |
| buf | T05-03 | Apache-2.0, A | v1.76.0, 3 December 2026 | Active | Converter | Yes | Select for targets with Protobuf files |

Step 2 found that no sample repository commits an OpenAPI file. These tools need the specification from a running target or from a path in the target configuration.

## Maintainability and architecture (categories 6 and 7)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| jscpd | T06-01, T06-02 | MIT, A | v5.4.3, 8 November 2026 | Active | Native | Yes | Select |
| PMD CPD | T06-01, T06-02 | BSD-style, A | 7.30.0, 27 November 2026 | Active | Native | Yes | Select for languages that jscpd handles poorly |
| knip | T06-04 for TypeScript | ISC, A | 6.54.0, 8 December 2026 | Active | Native | Yes | Select |
| vulture | T06-04 for Python | MIT, A | v2.16, 25 March 2026 | Slow. Commits continue | Converter | Yes | Select |
| SonarQube Community Build | Category 6 | LGPL-3.0, A | 26.12, 3 December 2026 | Active | Converter | Yes, as a local server | Optional runner. See the section "Corrections to the brief" |
| dependency-cruiser | T07-01 to T07-03 for TypeScript | MIT, A | v18.9.1, 8 December 2026 | Active | Converter | Yes | Select |
| import-linter | T07-01 to T07-03 for Python | BSD-2-Clause, A | Releases on PyPI only | Commits continue. Releases not read | Converter | Yes | Select |
| ArchUnit | T07-01 to T07-03 for Java | Apache-2.0, A | 1.5.1, 25 September 2026 | Active | Converter | Yes | Select, with #474. It runs as a library in a self-built image and reads class files. ForePass checks the rules |
| jdeps | T07-01 to T07-03 for Java | GPL-2.0 with the Classpath Exception, A | Comes with each JDK | Active | Converter | Yes | Select, with #474, as the second tool per D40. It comes with the JDK of the Java build's image |
| ArchUnitNET | T07-01 to T07-03 for C# | Apache-2.0, A | 0.13.5, 26 October 2026 | Active | Converter | Yes | Candidate. It runs as a test project. ForePass would add that project to a copy of the target, never to the target |

## Test and documentation quality (category 10)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| StrykerJS | T10-05 for TypeScript | Apache-2.0, A | v10.1.1, 23 October 2026 | Active | Converter | Yes | Select for the mutation run |
| Stryker.NET | T10-05 for C# | Apache-2.0, A | 5.2.0, 29 November 2026 | Active | Converter | Yes | Select for the mutation run |
| mutmut | T10-05 for Python | BSD-3-Clause, A | 3.8.0, 12 September 2026 | Active | Converter | Yes | Select for the mutation run |
| PIT | T10-05 for Java | Apache-2.0, A | 1.30.2, 5 November 2026 | Active | Converter | Yes | Select for the mutation run, tier 2 |
| lychee | T10-08 | Apache-2.0, A | v0.24.2, 1 May 2026 | Slow. Commits continue | Converter | Network for outside links | Select |
| markdownlint-cli2 | Markdown, new in tier 1 | MIT, A | Releases on npm only | Commits continue. Releases not read | Formatter | Yes | Select for taste checks |
| Vale | Prose rules G-REP-14 to G-REP-21 | MIT, A | v3.30.0, 5 December 2026 | Active | Converter | Yes | Select for taste checks |

T10-01, T10-02, and T10-09 use Opengrep rules and the test plugins of ESLint. Step 4 checks the rule lists.

## Input handling and fuzz tests (category 11)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| SharpFuzz | T11-01 for C# | MIT, A | v2.2.0, 11 January 2025 | Slow. Commits in June 2026 | Converter | Yes | Select, with a risk note. Step 4 tests it |
| Atheris | T11-01 for Python | Apache-2.0, A | Releases on PyPI only | Slow. Commits in June 2026 | Converter | Yes | Select, with a risk note. Step 4 confirms support for current Python |
| Jazzer.js | T11-01 for TypeScript | Apache-2.0, A | v4.0.0, 15 April 2026 | Slow. Commits continue | Converter | Yes | Select |
| Jazzer | T11-01 for Java | Apache-2.0, A | v0.30.0, 24 February 2026 | Slow. Commits continue | Converter | Yes | Select, tier 2 |
| Hypothesis | T11-02 for Python | MPL-2.0, A | v6.170.35, 8 December 2026 | Active | Converter | Yes | Select |
| fast-check | T11-02 for TypeScript | MIT, A | 8 December 2026 | Active | Converter | Yes | Select |
| FsCheck | T11-02 for C# | BSD-3-Clause, A | 3.6.0, 21 October 2026 | Active | Converter | Yes | Select |
| Schemathesis | T11-05, T11-06 | MIT, A | v4.35.2, 7 December 2026 | Active | Converter | Yes, against a local target | Select |
| RESTler | T11-05 | MIT, A | No releases | Slow | Converter | Yes | Exclude. Schemathesis covers it |

## Live exposure (category 13)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| ZAP | T13-04, T13-09, T13-11 | Apache-2.0, A | v2.17.1, 29 November 2026 | Active | Converter | Network | Select |
| Nuclei | T13-01, T13-02, T13-08 | MIT, A | v3.11.1, 8 August 2026 | Active | Native | Network | Select |
| testssl.sh | T13-03, T13-14 | GPL-2.0, A | v3.2.5, 4 November 2026 | Active | Converter | Network | Select |
| k6 | T08-09 | AGPL-3.0, A | v2.4.0, 12 November 2026 | Active | Converter | Network | Select |
| subfinder | T13-05, the discovery run | MIT, A | v2.17.0, 8 October 2026 | Active | Converter | Network | Select. It reads public sources and can skip active checks |

The authorization matrix (T13-06, T13-07, T13-13, T09-10) has no tool. It is a ForePass component.

## Cloud and identity posture (categories 14 and 15)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| Prowler | Categories 14 and 15 | Apache-2.0, A | 5.54.0, 4 December 2026 | Active | Native | Network | Select |
| Steampipe | Custom cloud queries | AGPL-3.0, A | v2.6.0, 8 December 2026 | Active | Converter | Network | Select |

## Data integrity (category 17)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| Squawk | T05-07 | Apache-2.0, A | v2.75.0, 7 December 2026 | Active | Converter | Yes | Select for PostgreSQL migrations |
| The framework's drift check | T17-03 | Varies | Not applicable | Not applicable | Converter | Yes, in a copy | Select. ForePass runs the command that step 2 lists |

The other rows of category 17 use Opengrep rules or custom components.

## Accessibility (category 18)

| Tool | Rows | License, class | Latest release | Maintenance | SARIF | Offline | Decision |
|---|---|---|---|---|---|---|---|
| axe-core | T18-01, T18-03 to T18-07 | MPL-2.0, A | v4.14.1, 16 November 2026 | Active | Converter | Yes, against a local target | Select. Primary live engine |
| Lighthouse | T18-01, T18-07 | Apache-2.0, A | v13.7.0, 2 December 2026 | Active | Converter | Yes, against a local target | Select |
| Pa11y | Live rows | LGPL-3.0, A | 10.0.0, 28 August 2026 | Active | Converter | Yes, against a local target | Candidate. It overlaps with axe-core |
| IBM Equal Access Checker | Live rows | Apache-2.0, A | 4.0.35, 13 November 2026 | Active | Converter | Yes, against a local target | Select as the second engine |
| html-validate | T18-04, T18-06 in HTML files | MIT, A | Releases on npm. The main repository is on GitLab | Commits continue. Releases not read | Converter | Yes | Select for static HTML |
| eslint-plugin-jsx-a11y | T18-03 to T18-06 in JSX | MIT, A | v6.10.2, 5 January 2025 | Slow | Formatter | Yes | Exclude from the core. It applies to JSX only, and the target's front ends use plain TypeScript |
| Stylelint | SCSS and CSS, tier 2 | MIT, A | 18.2.0, 2 December 2026 | Active | Converter | Yes | Select for taste checks and SCSS |

No surveyed tool checks accessibility in plain TypeScript code that builds the DOM. The live engines cover those pages. A static rule set for plain DOM code is a gap for step 8.

## AI exploration frameworks

| Framework | License, class | Latest release | Maintenance | SARIF | Decision |
|---|---|---|---|---|---|
| Strix | Apache-2.0, A | v1.8.0, 30 November 2026 | Active | Native | Select. Main candidate, as in the brief |
| Shannon | AGPL-3.0, A | v3.7.0, 2 December 2026 | Active | Native | Candidate for step 7 |
| PentAGI | MIT, A | v2.3.0, 8 December 2026 | Active | Converter | Candidate for step 7 |
| ARTEX | AGPL-3.0, A | v0.3.15-global.1, 13 October 2026 | Active | Converter | Candidate with a risk note. Its original repository is unreachable, and it runs as a server with a database |
| CAI | MIT and a proprietary research-only license, B | No releases | Inactive. Archived in August 2026 | Converter | Exclude |

Research step 7 tests two of these frameworks against a staging copy.

## Categories that rely on rules and ForePass components

Four categories have no table above, because rules and ForePass components cover them:

| Category | Coverage |
|---|---|
| 8. Performance and resource use | k6 for T08-09. Opengrep rules and the .NET analyzers for the code rows. T08-08 needs the database schema |
| 9. Data handling and privacy | Opengrep data-flow rules for T09-01 to T09-03 and T09-09. The authorization matrix for T09-10. Outlier checks for T09-05, T09-06, and T09-11 |
| 12. Guide conformance | The ForePass core for T12-01 to T12-03, and the rule packs for the taste checks |
| 16. Resilience and cloud design patterns | Opengrep rules for the code rows. Steampipe queries for T16-05 and T16-08 |

Every exclusion in this draft keeps another tool on its rows, except Infer#. T04-01 has no tool at level L1 after its exclusion.

## SARIF

The normalizer reads SARIF. 30 of the 81 surveyed repositories write it natively, and so do the .NET analyzers and the two GitHub alert sources. The others fall into three groups:

| Group | Tools | Work for ForePass |
|---|---|---|
| Formatter | ESLint and its plugins, markdownlint-cli2 | Run the tool with a SARIF formatter, such as `@microsoft/eslint-formatter-sarif` |
| Converter | ShellCheck, Squawk, axe-core, Lighthouse, ZAP, testssl.sh, the fuzz tools, the mutation tools, and others marked "Converter" | Write one small converter for each JSON format |
| Not a finding | Syft | No conversion. Its inventory feeds other tools |

A converter is a small, testable component. Each one needs a fixture case, like each rule.

## Loading an analyzer without a package reference

The brief asks how a ForePass run loads an analyzer when the target does not reference the ForePass package. ForePass must not change the target, so each answer works from outside it.

| Language | Method | Needs a build |
|---|---|---|
| C# | Build a copy of the target with `dotnet build /p:CustomBeforeMicrosoftCommonProps=<path>`. The path names a props file outside the target. That file adds the ForePass analyzers as `Analyzer` items and asks the compiler for a SARIF error log. SonarSource uses the same import hook in its own analyzer tests | Yes, in a copy |
| TypeScript, JavaScript | Run ESLint with `--config` and a ForePass configuration file outside the target. In the flat configuration format, the configuration file imports its plugins, so they resolve beside that file | No |
| Python | Run Bandit, Ruff, and vulture as command-line tools | No |
| All tier 1 languages | Run Opengrep with the ForePass rule packs | No |

Research step 4 confirms the C# and ESLint methods on a copy of the sample application.

## Inactive tools and stable tools

On 9 December 2026 the user asked whether Infer# and git-secrets are quiet because they are finished. The evidence says no for both.

A stable tool has a small surface that does not age, and its open reports get answers. An inactive tool has reports that wait without answers, or depends on parts that have aged out.

| Tool | Evidence, read on 9 December 2026 | Verdict |
|---|---|---|
| Infer# | Its Dockerfile builds on the .NET 6 SDK, which reached end of support in November 2024. It reads compiled code, and each C# release adds forms it may not parse. Open issue 206 reports a `NotImplementedException` crash on such a form. 46 issues are open. The last commit to the main branch was in September 2023 | Inactive. This step did not run it on .NET 8 or later code. Step 4 can confirm the failure if the user wants proof |
| git-secrets | It matches secrets against fixed patterns, so the core can be stable. But the patterns must track new key formats from providers. Issue 278, from May 2026, reports that it misses Amazon Bedrock keys. 132 issues and 38 pull requests are open. Issue 279, from September 2026, asks who the maintainers are | Inactive. Gitleaks and TruffleHog cover its row |

A tool with a fixed surface, such as a parser for a frozen format, can be stable without releases. A security analyzer has no fixed surface, because languages and secret formats keep changing.

## Corrections to the brief

| # | Brief, Draft 3 | Finding | Proposed change |
|---|---|---|---|
| 1 | SonarQube Community Build is class B | Its repository has an LGPL-3.0 license, which the Open Source Initiative approves | Class A. SonarQube Cloud and the paid editions stay class C |
| 2 | Infer# is a candidate, "Partly" checked | No release since May 2023, and no push since January 2024 | Remove |
| 3 | "Roslyn security analyzers" are a candidate | Security Code Scan, the main one, is inactive since 2022 | Name the .NET analyzers and Roslynator instead |
| 4 | Atheris supports Python "only to 3.10", per one source | The repository has commits in June 2026 but no GitHub releases | Step 4 confirms the supported Python versions |
| 5 | CAI is an AI exploration alternative | Archived in August 2026, with a research-only license for some parts | Remove |
| 6 | The brief names no image scanner | Trivy published a malicious release in March 2026 | Name Grype and Syft. Cite the incident as an example of scanner compromise |
| 7 | The section "ForePass packages" treats a package reference in the target as the way analyzers reach a build | ForePass can load every tier 1 analyzer from outside the target | A consequence for Draft 4, not a decision. A package reference helps the target's own build, but a scan does not need it. T12-01 and proposal P-04 become a convenience |

## Noise

Noise is the fifth measure of the brief. It needs a run of each tool on real code, and a person must sort a sample of findings into true and false. This draft does not measure it. There are two ways to measure it:

- Run the selected tools now. ForePass would install them in containers, run them read-only on copies of the sample application and `theme`, count the findings, and sample them. This gives real numbers before step 8. It installs software on the user's machine and takes longer.
- Measure noise in research step 4, which already runs tools on real code, or in step 8. This draft would then mark noise as "unmeasured".

## Answers on 9 December 2026

| # | Answer |
|---|---|
| Q1 | Yes. The selections stand |
| Q2 | Yes. Draft 4 of the brief applies the first six corrections. The seventh is weighed in Draft 4 |
| Q3 | Yes. Run the selected tools in containers, as part of step 4, under the rules below |
| Q4 | Yes. Trivy stays out of the core |
| Q5 | Yes. A dependency on an inactive analyzer is an informational finding under T02-11 |

The user set two rules for the containers that step 4 runs:

- Before pulling an image, confirm its source and provenance with the user. Name the publisher, the repository, the digest, and any signature or attestation.
- Never run a container as root.

On this machine, OrbStack runs the engine inside a Linux virtual machine. An earlier version of this section named Docker Desktop, which was wrong. Each container runs with these settings:

- a user that is not root, set with `--user`
- `--cap-drop=ALL` and `--security-opt no-new-privileges`
- a read-only root file system, and a read-only copy of the target
- no network, except for a tool that needs to download its advisory database first

A tool that refuses to run without root is reported to the user, not run.

## Questions for the user

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Do you accept the selections in the tables above? | Yes |
| Q2 | Do you accept the corrections to the brief? | Yes, the first six. Draft 4 of the brief applies them. The seventh is a consequence to weigh in Draft 4 |
| Q3 | How does step 3 measure noise? | Run the selected tools in containers on copies of the sample application and `theme`, as part of step 4 |
| Q4 | Does Trivy stay out of the core, or does it stay as an optional runner pinned by digest? | Out of the core. Grype and Syft cover its rows |
| Q5 | Does ForePass report a target's dependency on an inactive analyzer, such as Security Code Scan in the sample application? | Yes, as an informational finding under T02-11 |

## Sources

- The GitHub repositories of the 81 tools, read through the GitHub interface on 9 December 2026
- Trivy security advisory GHSA-69fq-xp46-6x23 and CVE-2026-33634: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23
- Aqua Security, "Trivy supply chain attack": https://www.aquasec.com/blog/trivy-supply-chain-attack/
- Microsoft, "Customize all .NET builds" (the property `CustomBeforeMicrosoftCommonProps`): https://learn.microsoft.com/en-us/visualstudio/msbuild/customize-net-builds
- `specs/design-brief.md`, Draft 3, sections "Tool license policy" and "Tool candidates"
