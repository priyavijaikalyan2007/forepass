<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 8736bdee-4b47-4112-8b64-6dee9e4d7e31
Created: 2026
-->

<!-- AGENT: Research step 2 output. Confirms the language tiers and lists the file types, frameworks, and detection rules for each tier. Step 3 (tool survey) and step 8 (coverage matrix) use these lists. Row identifiers such as T17-04 refer to specs/research/01-taxonomy.md. -->

# ForePass research step 2: languages

- Status: Draft 1, with the user's answers, accepted on 9 December 2026
- Date: 9 December 2026
- Research step: 2 of 8, as `specs/design-brief.md` defines it in the section "Research plan"
- Inputs: the design brief, Draft 3, and `specs/research/01-taxonomy.md`, Draft 3
- Next step: research step 3, `03-tool-survey.md`

## Summary

The brief defines research step 2 in one line: "Confirm the language tiers. List the file types and frameworks in each tier." Step 1 passed three more points to this step:

- How ForePass detects a web front end.
- Whether ForePass reads a target's `PROJECT_PROFILE.md`. The user decided that it does not.
- Which frameworks the generic signals of step 1 need.

The evidence is the set of eight local repositories of the user. Five results matter most:

1. The source languages in these repositories match the tiers of the brief, with four gaps. Shell scripts appear in all eight repositories, but no tier lists them. CI workflow files and Markdown documents also have no tier. SCSS appears beside CSS. The sample identity provider is written in Java, which is tier 3.
2. Many checks of step 1 need knowledge of a framework. This document names 25 groups of frameworks and the rows that need each one. Python is in tier 1, but no repository of the user uses a Python web framework. Its framework knowledge must come from outside sources.
3. A tested rule detects a web front end. It fires on five of the eight repositories, and each result matches the user's description of the repository.
4. ForePass does not read `PROJECT_PROFILE.md`. It bases detection on an analysis of the file system, and the target configuration corrects it.
5. The user's repositories commit no OpenAPI file and no infrastructure-as-code file. Several rows of step 1 assume these files exist.

The section "Answers" records the answers to the six questions.

## Scope and sources

This step counted the tracked files of eight repositories in the user's work folders. The count left out the folders `node_modules/`, `dist/`, `bin/`, `obj/`, `vendor/`, `lib-retained/`, and `third_party/`. It read the package manifests: `.csproj` files, `package.json` files, `pom.xml`, `pyproject.toml`, and `requirements*.txt` files. It also read the parser of `PROJECT_PROFILE.md` in `scripts/configure_instructions.py`.

The evidence has three limits:

- All eight repositories come from one source. They show what the user builds, not what every target contains.
- A file count measures volume, not risk. For example, 14,269 of the files in `theme` are SVG icons. The tier argument rests on which source languages are present, not on their volume.
- This step did not read the tier 2 and tier 3 language guides of the template. Under rule A2, those guides are a source of taste presets. A list of which guide exists is enough here.

The repository `codetools` holds one file. It does not appear in the tables.

## Evidence from the sample repositories

The table lists the main tracked file types of each repository. It leaves out images, media, licenses, and files that appear fewer than three times.

| Repository | Content | Main file types |
|---|---|---|
| The sample application | A multi-tenant web application | 768 `.cs`, 384 `.ts`, 234 `.sql`, 41 `.sh`, 41 `.html`, 43 YAML, 15 `.py`, 13 `.css`, 7 `.csproj`, 1 Dockerfile, 795 `.md` |
| The sample identity provider | A Keycloak identity provider | 36 `.java`, 16 `.sh`, 6 `.ftl`, 7 YAML, 1 `pom.xml`, 1 Dockerfile, 71 `.md` |
| `theme` | An open-source component library | 751 `.ts`, 144 `.html`, 132 `.scss`, 76 `.mjs`, 14 `.sh`, 11 `.py`, 10 `.css`, 428 `.md` |
| `rapid` | Applications for macOS, iOS, and iPadOS, and their website | 443 `.swift`, 60 `.mjs`, 37 `.py`, 29 `.sh`, 8 `.html`, 6 `.bats`, Xcode project files, 188 `.md` |
| `workspace` | Google Workspace tools | 56 `.py`, 48 `.ts`, 15 `.sh`, 153 `.md` |
| `blog` | A static blog | 5 `.njk`, 4 `.sh`, 3 `.js`, 25 `.md` |
| `instructions` | The instructions template | 55 `.py`, 5 `.sh`, 126 `.md` |
| `machinesetup` | Machine setup scripts | 32 `.sh`, 2 `.py`, 1 `.ps1`, 13 `.md` |

Other facts from the count:

- Five repositories have GitHub Actions workflows, 14 files in total.
- No repository commits an OpenAPI or Swagger file. The sample application generates its specification at run time, with NSwag and `Microsoft.AspNetCore.OpenApi`.
- No repository has Terraform or another infrastructure-as-code file. The sample application deploys to Cloud Run with shell scripts.
- The sample application has two migration layouts. 19 files in `api/Migrations/` come from Entity Framework. 158 files in `sql/migrations/` are hand-written SQL with a ledger.
- Three repositories have a `PROJECT_PROFILE.md`: `rapid`, `workspace`, and `instructions`. Neither sample repository has one.

## Tiers

The brief sets three tiers. A tier is complete when each applicable category has a runner for each language in the tier. The table shows the brief's tiers and the changes that this step proposes. Each change is a question for the user.

| Tier | Brief, Draft 3 | Proposed addition | Evidence | Question |
|---|---|---|---|---|
| 1 | C#, TypeScript, JavaScript, Python, SQL (PostgreSQL), Dockerfiles and base images | Shell scripts | In all eight repositories. The root operation scripts of each template target are shell scripts | Q1 |
| 1 | | CI workflow files and Markdown documents | Workflows in five repositories. T02-08 checks workflows. T10-07, T10-08, and T10-10 check documents | Q2 |
| 2 | HTML, CSS | SCSS | 132 files in `theme` | Q3 |
| 2 or 3 | Java is tier 3 | Java in tier 2 | The sample identity provider is Java. It decides who can sign in | Q4 |
| 3 | Java, Go, Swift, Rust | None | Swift in `rapid`. Go and Rust appear in no repository | |

Tiers apply to each language, not to each repository. `rapid` is mostly Swift, a tier 3 language, but its JavaScript, Python, and shell files get the tier 1 checks.

Template languages belong to the tier of their host language:

| Template language | Extension | Host | Seen in |
|---|---|---|---|
| Razor | `.cshtml`, `.razor` | C# | None |
| Nunjucks | `.njk` | JavaScript | `blog` |
| FreeMarker | `.ftl` | Java | The sample identity provider |
| Velocity | `.vm`, `.vtl` | Java | None. In scope by decision D41 |
| Jinja | `.j2`, `.jinja` | Python | `instructions`, `workspace`. Both use one file, the template of a local HTML report |
| Handlebars, EJS | `.hbs`, `.ejs` | JavaScript | None |

## File types by tier

This table lists what ForePass reads for each language. "Manifests" are the inputs of advisory lookup. "Tests" is the pattern that test rules, such as T10-01 and T10-09, use.

| Tier | Language | Source files | Manifests and lock files | Tests |
|---|---|---|---|---|
| 1 | C# | `.cs`, `.cshtml`, `.razor` | `.csproj`, `Directory.Packages.props`, `packages.lock.json` | Projects that reference xUnit, NUnit, or MSTest |
| 1 | TypeScript | `.ts`, `.tsx`, `.mts`, `.cts` | `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` | `*.test.ts`, `*.spec.ts`, `__tests__/` |
| 1 | JavaScript | `.js`, `.mjs`, `.cjs`, `.jsx`, `.njk`, `.hbs`, `.ejs` | Same as TypeScript | `*.test.js`, `*.spec.js` |
| 1 | Python | `.py`, `.j2`, `.jinja` | `pyproject.toml`, `requirements*.txt`, `uv.lock`, `poetry.lock` | `test_*.py`, `*_test.py`, `tests/` |
| 1 | SQL (PostgreSQL) | `.sql` | None | None |
| 1 | Dockerfiles | `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `Containerfile`, `Containerfile.*`, `compose.yaml`, `docker-compose.yml` | Base image references | None |
| 1, proposed | Shell | `.sh`, `.bash`, files with a shell shebang line | None | `.bats` |
| 1, proposed | CI workflows | `.github/workflows/*.yml` and `.yaml` | Action references | None |
| 1, proposed | Markdown | `.md` | None | None |
| 2 | HTML | `.html`, `.htm` | None | None |
| 2 | CSS | `.css`, `.scss` (proposed) | None | None |
| 3 | Java | `.java`, `.ftl` | `pom.xml`, `build.gradle`, `build.gradle.kts` | `src/test/` |
| 3 | Go | `.go` | `go.mod`, `go.sum` | `*_test.go` |
| 3 | Swift | `.swift` | `Package.swift`, `Package.resolved`, Xcode project files | Targets that import XCTest |
| 3 | Rust | `.rs` | `Cargo.toml`, `Cargo.lock` | `#[test]` functions, `tests/` |

Configuration files that several rows read, such as YAML, JSON, `.properties`, and Keycloak realm exports, have no tier. A row that needs one names it.

### Folders that ForePass leaves out

Code rules skip folders of third-party and generated files: `node_modules/`, `dist/`, `build/`, `bin/`, `obj/`, `vendor/`, `third_party/`, and minified files. Advisory lookup still reads them, because T02-12 and T02-13 look for components that only these folders show. A target can add folders to both lists in its configuration. For example, `theme` keeps retired library versions in `cdn/lib-retained/`.

## Frameworks

Many checks of step 1 work in an unknown codebase only through knowledge of a framework (decision HD2). The table names each framework, what ForePass must know about it, and the rows that use that knowledge. The column "Seen" states whether a repository of the user uses the framework.

| Tier | Framework | Seen | What ForePass must know | Rows |
|---|---|---|---|---|
| 1 | ASP.NET Core | Yes | Authorization attributes and policy calls, service lifetimes, exception filters and middleware, health checks | T01-08, T01-33, T04-14, T05-11, T16-03 |
| 1 | Entity Framework Core with Npgsql | Yes | `SaveChanges`, transactions, the execution strategy, `DbUpdateConcurrencyException`, concurrency tokens, the migrations folder, `has-pending-model-changes` | T04-07, T17-01, T17-03, T17-04, T17-06 |
| 1 | Polly | Yes | Retry and circuit-breaker policies | T16-01, T16-02 |
| 1 | Serilog | Yes | Log calls and enrichers | T01-29, T09-01, T09-09 |
| 1 | FluentValidation | Yes | Validator classes for request models | T11-03 |
| 1 | StackExchange.Redis | Yes | Shared state, as opposed to in-memory state | T16-10 |
| 1 | xUnit, Moq, Testcontainers, Playwright for .NET | Yes | Test methods and assertion calls | T10-01, T10-02, T10-09 |
| 1 | Browser DOM in plain TypeScript | Yes | Event listeners, timers, `postMessage`, `innerHTML`, request cancellation | T01-02, T01-35, T04-15, T08-12 |
| 1 | Lit and React | Yes, in `theme` | Component lifecycles and destroy paths | T08-12, category 18 |
| 1 | Vite and esbuild | Yes | Build configuration, bundles, and source maps | T02-13, G-SEC-28 |
| 1 | Vitest and Playwright | Yes | Test functions, assertions, and awaited callbacks | T10-01, T10-09 |
| 1 | Eleventy | Yes, in `blog` | Templates and the generated site | T01-27, category 18 |
| 1 | Cloudflare Pages and Workers | Yes | `wrangler` configuration and the `_headers` file | T13-04, X-05 |
| 1 | Node.js servers, such as Express and Fastify | No | Routes and authorization middleware | T01-08, T13-06 |
| 1 | pytest and unittest | Partly. Tool tests in `instructions` follow `test_*.py` | Test functions and assertions | T10-01, T10-09 |
| 1 | Django and FastAPI | No | Routes, permission decorators, and dependency injection | T01-08, T01-33, T04-14 |
| 1 | SQLAlchemy and Alembic | No | `session.commit`, `StaleDataError`, the versions folder, `alembic check` | T17-01, T17-03, T17-04, T17-06 |
| 1 | PostgreSQL with hand-written migrations | Yes | The migration folder and its ledger, from the target configuration | T05-07, T14-10, T17-02, T17-04 |
| 1 | Flyway and Liquibase | No | Their checksum ledgers | T17-04 |
| 1 | Docker | Yes | `FROM`, `USER`, `ADD` with a URL, and build arguments | T02-03 to T02-06, T02-13 |
| 1, proposed | GitHub Actions | Yes | Action references, `permissions`, and secrets | T02-08 |
| 3 | Keycloak providers and Maven | Yes, in the sample identity provider | Realm exports, provider classes, and FreeMarker themes | T01-27, T15-07 |
| 3 | Spring | No | Security annotations, bean scopes, and `@Version` | T01-08, T04-14, T17-06 |
| 3 | SwiftUI and XCTest | Yes, in `rapid` | The XCTest accessibility audit | Category 18 |
| 3 | Go and Rust frameworks | No | Not listed. No target needs them yet | None |

Python is in tier 1, but the user's Python is tool code. No repository uses Django, FastAPI, or SQLAlchemy. The framework knowledge for these comes from their documentation, and the fixture cases of research step 4 need outside code.

ForePass detects a framework from the manifests. A `.csproj` `PackageReference`, a `package.json` dependency, a `pyproject.toml` dependency, or a `pom.xml` artifact names it. The target configuration can add a framework that the manifests do not show.

## Detecting a web front end

Decision HD12 turns category 18 on by default for a target with a web front end. This step proposes a rule and tests it.

ForePass reports a web front end when any of four signals is present outside the folders that ForePass leaves out, documentation folders, and test folders:

1. An HTML file.
2. A front-end build configuration, such as `vite.config.*`, `webpack.config.*`, `angular.json`, or an Eleventy configuration.
3. A `package.json` dependency on a user-interface library, such as React, Vue, Angular, Svelte, Lit, Preact, Bootstrap, or Eleventy.
4. A server-side page template: `.cshtml`, `.razor`, `.ftl`, `.njk`, `.hbs`, or `.ejs`. A `.j2` or `.jinja` file counts only when a Python web framework, such as Flask or Django, is a dependency.

The condition on Jinja matters for two repositories. `instructions` and `workspace` each have one `.j2` file, the template of the metrics tool's HTML report. That report is a local file, not a served page. The target configuration can override the result in either direction.

| Repository | HTML files | Build configuration | UI dependency | Page templates | Result |
|---|---|---|---|---|---|
| The sample application | 41 | 1 | 0 | 0 | Front end |
| The sample identity provider | 0 | 0 | 0 | 6 | Front end |
| `theme` | 144 | 0 | 1 | 0 | Front end |
| `rapid` | 8 | 0 | 0 | 0 | Front end |
| `blog` | 0 | 1 | 1 | 5 | Front end |
| `workspace` | 0 | 0 | 0 | 0 | None |
| `instructions` | 0 | 0 | 0 | 0 | None |
| `machinesetup` | 0 | 0 | 0 | 0 | None |

Each result matches the content of the repository. Two results need a note:

- The sample identity provider fires through its six FreeMarker templates. These are the Keycloak sign-in pages. People use them, so the accessibility checks apply.
- `rapid` fires through its website and the HTML page of its document renderer. Its Swift applications are not web pages. The XCTest audit covers them.

## Detection from the file system

The brief says that ForePass reads a target's `PROJECT_PROFILE.md` to learn its components, languages, and paths. The user decided on 9 December 2026 that ForePass does not read it (Q5). ForePass bases detection on an analysis of the file system alone.

Detection works in three parts:

1. ForePass detects languages, frameworks, and a front end from the files, with the rules in this document.
2. ForePass writes what it detected to the report.
3. The target configuration corrects a detection that is wrong.

The evidence supports the decision. Only three of the eight repositories have `PROJECT_PROFILE.md`, and neither sample repository does. Detection had to work without the file in any case.

The brief also says that ForePass "asks the user to confirm the result" of detection. A run in CI cannot ask. The report and the target configuration replace that request.

Two taste rules of the instructions template name the file: G-REP-01 and G-REP-05. They check a target's own records when the target turns on the preset `instructions-template`. They do not configure ForePass, so the decision does not remove them.

## Effects on the taxonomy and the brief

The evidence changes six assumptions of step 1 or of the brief:

| # | Finding | Effect | Where |
|---|---|---|---|
| 1 | No repository commits an OpenAPI file | The rows that use specification lint or specification comparison need the specification. ForePass fetches it from a running target, or reads a path or a URL from the target configuration | T05-01, T05-02, T05-04, T05-09, T11-05, T11-06, T17-05, the G-API rules. Draft 4 of the brief |
| 2 | No repository has infrastructure-as-code files | T02-07 and X-03 find nothing on the sample targets. Cloud posture comes from the cloud track alone | T02-07, X-03 |
| 3 | The sample application has two migration layouts, one of them hand-written | The target configuration needs a migrations section that names each migration folder and its ledger | T05-07, T17-04 |
| 4 | The user's front ends use plain TypeScript, not React | `eslint-plugin-jsx-a11y` does not apply to them. Research step 3 must find static accessibility rules for plain DOM code. The live checks with axe-core still apply | T18-03 to T18-06 |
| 5 | A run in CI cannot ask the user to confirm detection | ForePass reports what it detected. The target configuration corrects it | The brief, section "Repository layout" |
| 6 | Tiers apply to each language | A repository in a tier 3 language still gets the tier 1 checks for its other languages | The brief, section "Language tiers" |

## Questions for the user

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Do shell scripts join tier 1? | Yes. They appear in all eight repositories, and they deploy the sample application. ShellCheck is the obvious candidate for step 3 |
| Q2 | Do CI workflow files and Markdown documents join tier 1 as artifacts, like Dockerfiles? | Yes. Universal rows already check them: T02-08 for workflows, and T10-07, T10-08, and T10-10 for documents |
| Q3 | Does SCSS join tier 2 with CSS? | Yes. Common CSS linters, such as Stylelint, can read SCSS, and `theme` uses it |
| Q4 | Does Java move from tier 3 to tier 2? | Yes, for the universal security checks only. The sample identity provider is Java, and it decides who can sign in |
| Q5 | Does ForePass read `PROJECT_PROFILE.md` with a static reader, as a hint below detection and the target configuration? | Yes. It also replaces the request to confirm detection with a report |
| Q6 | Does the rule in the section "Detecting a web front end" decide the default of category 18? | Yes. It matched all eight repositories. The target configuration can override it |

## Answers

The user answered on 9 December 2026.

| # | Answer |
|---|---|
| Q1 | Yes. Shell scripts join tier 1 |
| Q2 | Yes. Markdown documents and GitHub Actions workflow files join tier 1 |
| Q3 | Yes. SCSS joins tier 2 |
| Q4 | Yes. Java moves to tier 2. Superseded on 18 December 2026 by decision D41 of the brief: Java is tier 1, with Maven, FreeMarker, Velocity, and the Keycloak files of the sample identity provider |
| Q5 | No. ForePass does not read `PROJECT_PROFILE.md`. It bases detection on an analysis of the file system. The section "Detection from the file system" describes the result |
| Q6 | Yes, by the user's direction to base detection on the file system. The rule in the section "Detecting a web front end" uses files only |

The tiers after these answers:

| Tier | Languages and artifacts |
|---|---|
| 1 | C#, TypeScript, JavaScript and Node.js, Python, SQL (PostgreSQL), Dockerfiles and base images, shell scripts, Markdown documents, GitHub Actions workflows, and the dependency manifests and lock files of each ecosystem |
| 2 | HTML, CSS, SCSS, Java |
| 3 | Go, Swift, Rust |

C# was in tier 1 in the brief and stays there. It is the main language of the sample application, with 768 files.

The user added a second point on 9 December 2026. Dependency manifests are tier 1 for each ecosystem, even when the language itself is tier 2 or tier 3. The user named Maven `pom.xml` files, Go dependencies, and npm for TypeScript, JavaScript, and Node.js. The agent applied the same rule to the other ecosystems in the section "File types by tier". Advisory lookup (T02-01, T02-02, T02-12, T02-14) therefore covers these manifests from the start:

| Ecosystem | Manifests and lock files | Language tier |
|---|---|---|
| npm | `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` | 1 |
| NuGet | `.csproj`, `Directory.Packages.props`, `packages.lock.json` | 1 |
| PyPI | `pyproject.toml`, `requirements*.txt`, `uv.lock`, `poetry.lock` | 1 |
| Maven and Gradle | `pom.xml`, `build.gradle`, `build.gradle.kts` | 2 |
| Go modules | `go.mod`, `go.sum` | 3 |
| Swift Package Manager | `Package.swift`, `Package.resolved` | 3 |
| Cargo | `Cargo.toml`, `Cargo.lock` | 3 |

## Sources

- `specs/design-brief.md`, Draft 3, sections "Language tiers", "Repository layout", and "Research plan"
- `specs/research/01-taxonomy.md`, Draft 3
- The tracked files and package manifests of eight repositories in the user's work folders, counted on 9 December 2026
- `scripts/configure_instructions.py` at forepass commit `2ebb5be`
