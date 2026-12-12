<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: c7c14f5a-1591-4b2b-878f-f6c09b67b278
Created: 2026
-->

<!-- AGENT: Reference report on codebase complexity, preserved here. It informs the code-quality epic (issue #21). Copied from the former codetools repository, which is gone. -->

# Understanding and Resolving Codebase Complexity at Scale

*A research report on multi-dimensional complexity analysis, prioritization, and agent-driven remediation for a 1.2 M-LOC enterprise SaaS codebase.*

---

## 1\. Executive summary

A single cyclomatic-complexity-plus-LOC score is a useful starting point but it is a *one-dimensional* view of a fundamentally multi-dimensional problem. Teams that rely on it alone routinely refactor the wrong things — code that *looks* complex but never changes — while the real pain points (complex code that *keeps* changing) stay untouched.

What you are building is not a *complexity counter*. It is a **complexity observatory** — a continuous, multi-sensor platform capability that surfaces structural risk, prioritizes remediation, and emits deterministic work packets a coding agent can execute. The output is not a dashboard; the output is a ranked backlog of machine-readable refactoring tasks, each with acceptance criteria and a rollback plan.

This report argues that you should measure complexity along **eight complementary axes**, combine them into a *risk score* that tells you where to act first, and emit both a SARIF-compatible machine-readable file and a human-readable report on every check-in. The machine file is what you hand to a coding agent; the human report is what you use to review the agent's work and to have an honest conversation with your team about where the sharp edges live.

The stakes are higher than they were two years ago. Peer-reviewed research published in January 2026 by Borg and Tornhill at CodeScene found that AI-coding assistants increase defect risk by roughly 30% when applied to unhealthy code, and a separate MSR 2026 study of 806 open-source repos that adopted Cursor AI measured a \~41% increase in code complexity and \~30% more static analysis warnings after adoption. In other words, **the complexity you don't clean up first becomes a multiplier on everything an agent writes on top of it.** A complexity observatory is therefore not a nice-to-have; it is a precondition for safe agent-assisted development.

The rest of this report unpacks the eight axes, names concrete tools for each, proposes a scoring and prioritization model, specifies machine- and human-readable output formats, and provides a refactoring playbook with LLM-agent prompt templates and YAML work-packet specs keyed to each class of finding.

---

## 2\. Why cyclomatic \+ LOC is not enough

The cyclomatic complexity metric, introduced by Thomas McCabe in 1976, counts linearly independent paths through a function. It is fast, language-neutral, and correlates with "how many tests you need to cover every branch." Those are real virtues. But it has five well-documented blind spots:

1. **It treats all decision points equally regardless of nesting.** A function with three sequential `if` statements scores the same as a function with three `if`s nested three levels deep — yet the nested version is dramatically harder to read, change, or verify.  
2. **It does not see structural complexity.** A 50-line function that calls 40 collaborators across 12 modules has low cyclomatic complexity and high *coupling* complexity. Coupling is invisible to McCabe.  
3. **It does not see change pressure.** A file with cyclomatic complexity 30 that nobody has touched in three years is a museum piece; a file with complexity 15 that gets modified weekly by five different engineers is a bleeding wound. McCabe cannot tell you which is which.  
4. **It does not see duplication.** Copy-pasted logic across ten files looks fine per-function but is a maintenance trap.  
5. **It does not see knowledge concentration.** If one departing engineer wrote 70% of the hottest module, the bus-factor risk does not show up in any syntactic metric.

A grade of "C, 5.6" is an average — averages hide exactly the outliers that matter. The fix is to stop asking "what is the complexity of this codebase?" and start asking "which 2% of this codebase, measured across which dimensions, is causing 80% of the pain?"

---

## 3\. The eight dimensions of practical complexity

| \# | Dimension | What it captures | Signal it produces |
| :---- | :---- | :---- | :---- |
| 1 | **Code-level (intrinsic) complexity** | How hard a single unit is to understand and test | Cyclomatic, Cognitive, Halstead, NPath, nesting depth, parameter count, LOC per function |
| 2 | **Structural / coupling complexity** | How tangled the module graph is | Afferent/efferent coupling, instability, LCOM, cyclic dependencies, fan-in/out, graph centrality |
| 3 | **Duplication** | How much the same logic appears in multiple places | Token-level clones, Type-2/Type-3 clones, semantic near-duplicates |
| 4 | **Dead code / reachability** | How much code is no longer referenced, reached, or needed | Unused exports, unreachable branches, orphan endpoints, stale feature flags |
| 5 | **Change / behavioral complexity** | Which code is complex *and* frequently modified *and* by whom | Hotspots, temporal coupling, complexity trend, knowledge map, bus factor |
| 6 | **Architectural complexity** | Whether the code obeys its own stated structure | Layer violations, forbidden dependencies, bounded-context leakage |
| 7 | **Domain / business-rule density** | How concentrated business logic is and how hard it is to reason about | Conditional density per function, rules-engine candidates, magic-number density, domain-term clustering |
| 8 | **Test & type safety complexity** | How confidently you can change the complex code | Mutation score, branch coverage-gap × complexity, type-annotation coverage, assertion density |

Dimensions 1–4 are static — they look at code in isolation. Dimensions 5–8 are contextual — they look at code in the context of git history, architecture rules, domain language, and test signal. **The highest-leverage finding comes from combining a static signal with a contextual one.** A function that is merely complex is a candidate; a function that is complex *and* changes weekly *and* has no tests is a fire.

A ninth dimension — **operational complexity** (runtime observability gaps, log/trace coverage on hot code paths, alerting density) — matters deeply for production systems but sits outside pure static-analysis tooling; it is addressed briefly at the end of the report and otherwise left to SRE-side instrumentation.

The sections below expand each dimension with specific metrics, formulas, and tools.

---

## 4\. Dimension 1 — Code-level complexity

Beyond cyclomatic complexity, four metrics add genuinely new information:

### 4.1 Cognitive complexity (SonarSource, 2017\)

Cognitive complexity is explicitly designed to measure how hard code is to *read*, not just to test. It scores by three rules: it ignores "shorthand" structures that let multiple statements read as a single block; it adds 1 for every break in linear flow (if, for, catch, goto, break with label, logical operators after the first); and it adds an additional increment for every level of nesting on each of those breaks. Two functions with identical cyclomatic complexity can have cognitive complexities differing by 3–4x if one is flat and the other is deeply nested.

Industry-standard thresholds: aim for cognitive complexity ≤ 15 per function and treat anything over 25 as a refactor-now finding. Tools: SonarQube, the open-source `sonar-cognitive-complexity` rule ports available for ESLint, Pylint, and similar linters, and the `radon` fork `cognitive-complexity` for Python.

### 4.2 Halstead metrics

Halstead operates on counts of *operators* and *operands* rather than control flow, yielding four derived numbers:

- **Volume** \= `N × log₂(n)` where `N` is total operators+operands and `n` is distinct operators+operands. Correlates with how much information the reader must hold.  
- **Difficulty** \= `(n1/2) × (N2/n2)` — how hard the code is to produce or modify.  
- **Effort** \= `Difficulty × Volume` — a rough estimate of programmer seconds to understand.  
- **Estimated bugs** \= `Volume / 3000` — empirically correlates (loosely) with defect counts.

Halstead complements cyclomatic/cognitive because it catches code that is syntactically *flat* but semantically *dense* — long arithmetic expressions, giant object literals, enormous regexes. Radon computes these for Python; the `escomplex` family handles JavaScript/TypeScript; `javaparser`\-based tools handle Java.

### 4.3 NPath complexity

NPath counts acyclic execution paths through a function (not merely independent paths, which is what cyclomatic counts). A function with a sequence of 5 independent if/else statements has cyclomatic complexity 6 but NPath complexity 32 (2⁵). NPath is the right metric when you want to understand the *combinatorial* state-space a tester or reviewer must reason about. Available in PMD (Java), `jsnpath`, `gocyclo -over`.

### 4.4 Maintainability Index (MI)

The Visual Studio / Microsoft formulation is:

MI \= max(0, (171 − 5.2·ln(V) − 0.23·G − 16.2·ln(LOC)) · 100 / 171\)

where `V` is Halstead volume, `G` is cyclomatic, and `LOC` is source lines. It bundles three signals into one 0–100 score with published heuristics (≥ 85 good, 65–85 moderate, \< 65 bad). It is useful as a rolling per-file gauge in dashboards; it is *not* useful as a per-finding signal because you cannot tell *why* a file scored 40\.

### 4.5 Secondary code-level signals worth collecting

- **Parameter count** — flag functions with \> 5 parameters. Strong predictor of hidden coupling and suggests an "introduce parameter object" refactor.  
- **Nesting depth** — flag any function nested deeper than 4 levels. Predicts cognitive complexity even before you compute it.  
- **Function length (NLOC, non-comment lines)** — flag \> 60 NLOC for typical languages, \> 100 for Java/C\#. Longer functions mechanically resist change.  
- **Return-statement count** — many early returns are fine (they flatten code). Many returns *plus* high nesting is usually an escape-hatch code smell.  
- **Comment density** anomalies — too little is a documentation gap, but *too much* in a small function is often a sign the code is so confusing someone had to annotate it line by line.

### 4.6 Tools for dimension 1

For your stack (.NET Core \+ TypeScript \+ SQL \+ YAML/JSON), the practical toolchain is:

| Tool | Applies to | Key output |
| :---- | :---- | :---- |
| **Roslyn analyzers \+ Microsoft.CodeAnalysis.Metrics** | C\# / .NET Core | Cyclomatic, depth of inheritance, class coupling, maintainability index; native to the compiler, runs in-build |
| **SonarAnalyzer.CSharp** (NuGet) or **SonarQube / SonarCloud** | C\# | Cyclomatic, cognitive, duplication, maintainability rating, quality gates — first-class C\# support |
| **NDepend** | .NET (commercial) | CK suite (WMC, CBO, RFC, LCOM), dependency metrics, main-sequence distance, custom CQLinq rules — best-in-class for .NET |
| **ReSharper / Rider inspections** | C\# (commercial) | Code smells, unused members, complex method detection — strong IDE integration |
| **ESLint** with `eslint-plugin-sonarjs` \+ built-in `complexity` rule | TypeScript / JavaScript | Cyclomatic \+ cognitive complexity per function |
| **TypeScript compiler (`tsc`) with `--strict`** | TypeScript | Type coverage, unused locals, implicit-any — set the strictness baseline |
| **type-coverage** | TypeScript | Per-file percentage of expressions with non-`any` types |
| **complexity-report** / **escomplex** | JavaScript / TypeScript | Halstead volume, MI — older but still useful for JS |
| **Biome** | TS / JS / JSON | Fast linter/formatter with built-in complexity rules, SARIF output |
| **Lizard** | C\#, TS, JS, and \~20 others | Cyclomatic, NLOC, parameter count across the whole stack — the one tool that sees the whole repo as one thing |
| **SQLFluff** | SQL (multi-dialect, including T-SQL) | Lint, complexity heuristics, style; CI-friendly |
| **SchemaSpy** | SQL databases | Schema complexity, table-dependency graph, orphan tables |
| **yamllint** \+ **ajv / JSON Schema** | YAML / JSON | Structural lint, schema validation for configs |
| **spectral** | YAML / JSON (rule-based) | Custom rules for OpenAPI / config documents — can enforce your config conventions |

Two stack-specific principles worth naming:

- **Run Lizard across the whole repo as a unifying baseline** even if you already have per-language tools. Lizard's cross-language function table is what lets you rank, say, a 300-line C\# method next to a 250-line React component in the same report.  
- **Put Roslyn analyzers and ESLint complexity rules inside the build** rather than running them as a separate CI step. Both have "fail the build on violation" modes (Roslyn via `TreatWarningsAsErrors` \+ specific rule severity, ESLint via non-zero exit). Making them part of compilation means nobody can merge code that skipped the check.

### 4.7 Custom structural audits via Tree-sitter

Off-the-shelf linters cover the well-known metrics but miss the anti-patterns specific to *your* codebase. For a 1.2 M-LOC polyglot estate, the highest-leverage addition is a custom audit layer built on **Tree-sitter** — an incremental parsing library written in C11 that produces concrete syntax trees for most major languages, with grammars maintained by a broad community.

Tree-sitter's S-expression query language lets you match structural patterns that regex cannot. Practical custom audits to build on top of it:

- **Deeply nested logic** — match `if_statement` nodes whose ancestor-`if_statement` count exceeds a threshold, skipping `else if` chains that do not actually increase cognitive load.  
- **Type-2 clones via AST subtree hashing** — normalize variable/parameter names to placeholders, hash the resulting subtree, group by hash. Catches clones that token-based detectors miss.  
- **Entangled side effects** — match functions whose body contains both complex arithmetic and I/O calls (DB, network, filesystem). Violations of functional cohesion that no off-the-shelf metric surfaces.  
- **Custom LCOM** — track field-access nodes per method; build the LCOM graph directly from the AST.  
- **Cross-repo symbol extraction** — pull all public API signatures into a single index, enabling change-impact analysis across your two repos.  
- **Dead-code matching** — find symbols whose only references are their own declaration.

Because Tree-sitter is dependency-free and fast (incremental re-parsing on edit), it runs happily inside CI and locally. The canonical embedding is a small Rust or Go binary that loads the grammars you need and emits findings as SARIF.

**Agent context distillation.** A second, agent-specific use of Tree-sitter that is worth its own mention: you can produce a *distilled* view of the codebase containing only public APIs, type definitions, module exports, and structural skeletons — implementation bodies stripped out. A multi-megabyte distilled index lets a coding agent hold a global mental model of a 1.2 M-LOC system that would otherwise blow any context window. When the agent needs to modify a specific function, you load that function's full text on demand; everything else it needs to understand about the rest of the system comes from the distilled index. This is the practical answer to "how does the agent know what exists in the other 1.19 M lines it is not currently looking at?"

---

## 5\. Dimension 2 — Structural / coupling complexity

Code-level metrics tell you nothing about how modules interconnect. Robert Martin's package metrics, published in the late 1990s, remain the canonical frame:

- **Afferent coupling (Ca)** — how many modules depend on this module ("who needs me")  
- **Efferent coupling (Ce)** — how many modules this module depends on ("who do I need")  
- **Instability (I)** \= `Ce / (Ca + Ce)` — 0 means fully stable (lots of incoming, nothing outgoing), 1 means fully unstable (lots of outgoing, no incoming)  
- **Abstractness (A)** \= abstract types / total types in the module — 0 means fully concrete, 1 means fully abstract  
- **Distance from main sequence (D)** \= `|A + I − 1|` — modules should ideally sit on the line `A + I = 1`. Large `D` flags either "painful" modules (stable and concrete, therefore hard to change) or "useless" modules (abstract but nobody depends on them).

### 5.1 Cycles and tangles

Cyclic dependencies between modules are the single most reliable signal of architectural corrosion. One circular dependency is a bug; a tangle of 40 files that all transitively import each other is an architectural emergency. The algorithmic toolkit:

- **Tarjan's strongly connected components (SCC)** — runs in O(V+E) and partitions the dependency graph into the groups of modules that are mutually reachable. Every SCC of size \> 1 is a cycle; the *size* of the largest SCC is a leading indicator of architectural decay. Most dependency tools use Tarjan internally; if you build your own, this is the algorithm.  
- **Betweenness centrality** — for every node in the dependency graph, measure the fraction of shortest paths between all other node pairs that pass through it. Modules with high betweenness are architectural bridges: they are disproportionately expensive to change, because many other modules transit through them. These are the "hubs behind interfaces" candidates.  
- **Reverse-topological ordering** of the condensed graph (the DAG you get after collapsing each SCC to a single node) tells you the natural build / layering order and surfaces layer violations without needing an explicit architecture specification.

Detect with:

- **NDepend** — best-in-class for .NET. Implements Tarjan internally, computes Ca/Ce/I/A/D for every assembly, namespace, and type, and exposes a CQLinq query language for custom rules. If you buy one commercial tool for your .NET side, make it this one.  
- **Roslyn call-graph \+ custom analyzer** — if you can't justify NDepend, build a small `Microsoft.CodeAnalysis` tool that walks the compilation's `SymbolFinder` APIs to extract the type/assembly dependency graph and runs Tarjan over it. A few hundred lines of C\# gets you most of the same signal.  
- **dependency-cruiser** (TS/JS) — the right tool on the frontend side. Policy-based; you write declarative forbidden-dependency rules in a config file and it fails the build. Produces graph visualizations too.  
- **madge** (TS/JS) — lighter-weight alternative focused on circular dependency detection and visualization.  
- **ts-arch** — ArchUnit-style fluent architecture tests specifically for TypeScript (see also §9).  
- **Visual Studio Code Maps** — built into VS Enterprise; useful for one-off exploration but not CI.  
- **SchemaSpy** for your SQL side — builds the table-to-table foreign-key graph, detects orphan tables and circular references across schema objects.  
- **Semgrep** (multi-language, rule-based) — not a dependency tool per se, but lets you encode cross-file import and call-graph constraints as rules. Works on C\# and TS uniformly, which is valuable when you want the same rule enforced on both sides of the stack.

### 5.2 Cohesion (LCOM) and the CK suite

Lack of Cohesion of Methods quantifies whether a class is really one thing or several things glued together. Several LCOM variants exist; LCOM4 (Hitz-Montazeri) is the most defensible: build an undirected graph where class methods are nodes and an edge connects two methods if they share at least one instance variable; LCOM4 is the number of connected components. A class with LCOM4 \> 1 is probably two classes wearing a trench coat.

LCOM sits inside the **Chidamber-Kemerer (CK) metric suite**, a standardized family of object-oriented measures that remains the canonical frame for class-level analysis:

- **Weighted Methods per Class (WMC)** — sum of the cyclomatic complexities of all methods in a class. High WMC flags classes with too many responsibilities — "extract class" candidates.  
- **Response for a Class (RFC)** — the set of methods that can be executed in response to a message sent to an object (own methods \+ methods invoked). High RFC indicates a class that is hard to test in isolation.  
- **Coupling Between Objects (CBO)** — count of other classes this class is coupled to. High CBO creates ripple-effect changes across many files.  
- **LCOM** — as above.

CK is worth computing alongside Martin's package metrics because they operate at different granularities (class vs. package) and catch different pathologies. For OO-heavy codebases (Java, C\#, Kotlin), treat CK as primary; for module-oriented languages (Go, Rust, Python), Martin's package metrics matter more.

The "Zone of Pain" is a useful shorthand coined around Martin's main-sequence diagram: modules that are both highly stable (many incoming dependencies) and highly concrete (no abstractions) sit in this zone. They are load-bearing *and* rigid. Every module in the Zone of Pain is a candidate for introducing an interface so that dependents depend on an abstraction rather than a concrete type — this moves the module back toward the main sequence and restores change-ability.

### 5.3 Inheritance-related metrics

For your C\# side, track Depth of Inheritance Tree (DIT) and Number of Children (NOC) per class — NDepend computes both directly, and Roslyn can extract them with a few dozen lines of analyzer code. DIT \> 5 or NOC \> 10 are heuristic flags for fragility or god-parent classes. In modern .NET code that favors composition and interfaces over inheritance these matter less than coupling metrics, but the older parts of a 1.2M-LOC .NET estate will have them, and they are worth scanning for.

### 5.4 Fan-in / fan-out at the function level

Most tools compute coupling at the module level. At the function level, you have three decent options on this stack: **NDepend** computes per-method caller/callee counts out of the box; **Roslyn** exposes `SymbolFinder.FindCallersAsync` which you can drive from a custom analyzer; on the TS side **dependency-cruiser** can be configured with `--metrics` to emit per-module stats, and a short script over the TypeScript compiler API (`ts.createProgram` \+ `LanguageService.findReferences`) gives you per-function granularity. Functions with very high fan-in (called by \> 50 places) are both load-bearing and dangerous to modify; functions with very high fan-out (calling \> 20 other functions) are orchestration hotspots that often benefit from decomposition.

---

## 6\. Dimension 3 — Duplication

Duplication is the complexity you introduce by having three copies of almost-the-same logic and needing to change all three whenever business rules shift. Three levels matter:

- **Type-1 clones** — exact copies (minus whitespace/comments). Cheap to detect, easy to fix.  
- **Type-2 clones** — syntactically identical but with renamed identifiers. Harder; need tokenized comparison.  
- **Type-3 clones** — similar logic with small additions/deletions. Needs tree-based or AST-based comparison.  
- **Type-4 (semantic) clones** — different syntax, same behavior. Requires deeper analysis; practical detection uses embeddings or graph isomorphism.

Tooling for your stack: **jscpd** (multi-language, handles C\#, TS, SQL, HTML, JSON — genuinely cross-stack, which is what you want), **SonarQube duplication detection** (first-class C\# and TS support, configurable token thresholds), **CPD (Copy/Paste Detector from PMD)** which supports C\# as well as frontend languages, and **Roslyn's copy-paste detection analyzer** available as a NuGet for C\#-only analysis. jscpd is the pragmatic default because it sees your whole repo — a duplicated validation rule implemented once in C\# and again in TypeScript form-validation is a common real-world clone your per-language tools will miss.

A practical threshold: if more than 3% of your NLOC is in clone pairs, or if any single clone group contains more than 4 instances, you have an actionable problem. Treat clone detection as a separate report category from complexity because the resolution is fundamentally different (extract helper, introduce strategy, delete one copy) and the risk profile is different (duplication is low-immediate-risk but high-chronic-risk).

Research-grade tooling worth knowing about: **NiCad** (tree-based, handles near-misses well) and **CCFinder** / **SourcererCC** for very large-scale corpus-level clone detection. Most product teams will not need these, but for a one-time audit of a 1.2 M-LOC estate they give higher recall than the CI-friendly tools.

---

## 7\. Dimension 4 — Dead code and reachability

Dead code is the complexity tax you pay without getting anything for it. It clutters search results, misleads readers about what is in use, inflates build times, and — most dangerously — gives false confidence that a feature is maintained when in reality it has been abandoned. *Deletion is the highest-ROI refactor:* it always reduces complexity, never breaks anything that is actually exercised, and almost never requires writing new tests.

What to detect:

- **Unused exports / unreferenced public API**:  
  - *TypeScript:* **`knip`** is the current best-in-class — it finds unused files, exports, dependencies, and class members in one pass; output is machine-parseable. **`ts-prune`** is lighter-weight if `knip` is overkill.  
  - *C\# / .NET:* Roslyn already emits `CS0169` / `CS0649` / `IDE0051` / `IDE0052` for unused fields and private members; enable them at warning-or-error severity in `.editorconfig`. For **unused `public` members across projects** (which Roslyn can't flag on its own because anything public might be called externally), use **NDepend's "dead code" rule**, or a dedicated tool like **Reflector Object Browser**, or write a Roslyn analyzer over your solution's `SymbolFinder.FindReferencesAsync` results.  
  - *SQL:* stored procedures and views with no references — query `sys.sql_expression_dependencies` on SQL Server or `information_schema.routine_routine_usage` on Postgres; flag procs with zero inbound references plus no recent `last_execution_time` in `sys.dm_exec_procedure_stats` (90-day window).  
- **Unreachable branches** — C\# emits `CS0162` for unreachable code; TypeScript emits `TS7027`. Both should be treated as errors, not warnings.  
- **Orphan endpoints** — ASP.NET Core controllers / minimal API routes that no client has called in 90 days. Enumerate routes via `IApiDescriptionGroupCollectionProvider` (a small reflection-based report at startup), join to access logs, flag non-called routes. This is the single highest-value dead-code category for an enterprise SaaS — and it's invisible to every static analyzer.  
- **Stale feature flags** — flags (whether you use a service like LaunchDarkly or home-grown config toggles) that have been 100% on or 100% off for \> 90 days. A nightly job that greps flag names across both repos and joins against flag-state data surfaces these cheaply.  
- **Unused dependencies** — `depcheck` or `knip` for your frontend `package.json`; **`dotnet list package --outdated`** combined with a custom walker over `using` directives for NuGet packages (there is no exact equivalent to `depcheck` for .NET, but a Roslyn analyzer can produce it in an afternoon).  
- **Unused NuGet references** — `dotnet-depends` and the newer **`dotnet-project-graph`** highlight referenced-but-unused project and package references.  
- **Orphan SQL tables / columns** — rarely removed, because teams are scared to touch the schema. Use SchemaSpy to enumerate tables; join against a week of query logs (from SQL Server's Query Store or equivalent) to find tables with zero reads and zero writes.  
- **Dead YAML/JSON config keys** — configs drift over years of change. A small reflection-based tool that enumerates the keys your `IConfiguration` code actually reads (via `builder.Configuration.GetSection(...)` call sites in Roslyn) and diffs against the keys present in your `appsettings.*.json` / YAML files finds the dead ones.  
- **Shadow code** — old implementations kept "just in case" behind `#if` conditionals, commented-out blocks, or deprecated-but-not-deleted classes. No tool finds these automatically; they surface during hotspot reviews.

Threshold for action: any file where \> 30% of exported symbols are unreferenced is a candidate for deletion or consolidation. Every orphan endpoint is a delete-now candidate (after a one-release deprecation window). Every feature flag older than 90 days past its rollout completion is a delete-now candidate.

The resolution playbook is almost always "delete, run tests, verify." The category deserves its own CI report because unlike every other finding type, the fix does not produce new code — it produces less code, and that should be celebrated.

---

## 8\. Dimension 5 — Change-based (behavioral) complexity

This is where most single-metric tools fail and where you get the biggest gains. The insight, formalized by Michael Feathers and operationalized by Adam Tornhill's *Your Code as a Crime Scene* and *Software Design X-Rays*, is that you should overlay version-control history on top of static complexity. The metrics you want:

### 8.1 Hotspots and the churn-complexity quadrant

Plot every file on two axes: complexity (use LOC or cyclomatic as a proxy) and *commit frequency* over a trailing window (6–12 months, or since a major release). This produces a 2×2 matrix that is the single most useful prioritization diagram in the entire pipeline:

| Quadrant | Complexity | Churn | What it means | What to do |
| :---- | :---- | :---- | :---- | :---- |
| I — **Healthy** | Low | Low | Stable, simple code; the bulk of a well-designed system | Leave alone |
| II — **Museum** | High | Low | Ugly but untouched; legacy algorithms, historical modules | Ignore unless a major feature change forces you in. The cost of refactoring often exceeds the benefit because nobody is paying the interest. |
| III — **Healthy-churning** | Low | High | Config, glue code, feature-flag scaffolding, well-designed infrastructure | Usually fine; a good sign |
| IV — **Hotspot** | High | High | The code you pay interest on every sprint | **Refactor these first.** This is where agent-assisted remediation yields the highest ROI |

Research summarized in Tornhill's book and in the academic literature on defect prediction consistently finds that hotspots — quadrant IV — comprise only 2–4% of a large codebase but account for a disproportionate share of defects (often cited in the 40–50% range, though the exact figure varies by study and codebase). For a 1.2 M-LOC estate, that translates to roughly 24,000–48,000 lines that warrant focused attention. That is a tractable target for a coherent refactoring campaign; 1.2 M lines is not.

How to compute the change axis:

git log \--since="12 months ago" \--name-only \--pretty=format: \\

  | grep \-v '^$' | sort | uniq \-c | sort \-rn

Multiply per-file change count by per-file complexity and sort descending. That column is your hotspot rank.

### 8.2 Complexity trend (per hotspot)

For each hotspot, compute complexity at weekly or monthly checkpoints over the trailing year. A rising trend on a hotspot is an *active volcano* — it is getting worse under active development. A flat trend is a *dormant* hotspot; a falling trend is being actively cleaned up. The tool `code-maat` (Tornhill, open source) and `code-forensics` (Montanari, open source) compute this out of the box. Or script it: run your complexity analyzer at each monthly commit checkpoint (`git checkout <sha>` then re-run) and plot the results.

### 8.3 Temporal coupling (change coupling)

When two files change together in \> 40% of the commits that touch either one, they are *temporally coupled* — changing one almost certainly forces a change to the other. Temporal coupling is the empirical fingerprint of hidden logical coupling that static analysis can miss (shared assumptions, parallel data structures, coordinated config). Detect via commit co-occurrence:

code-maat \-l git\_log.txt \-c git2 \-a coupling \--min-revs 5 \--min-coupling 40

Temporal coupling between two files is a lint finding in its own right. Coupling across module boundaries is worse — it indicates a broken abstraction.

### 8.4 Knowledge distribution and bus factor

For each hotspot, compute authorship concentration:

- **Main author fraction** \= commits by top author / total commits on file  
- **Active author count** \= distinct authors in the trailing 6 months  
- **Fragmentation** \= (1 − main author fraction). High fragmentation on a hotspot means nobody owns it, which Tornhill's work identifies as a strong correlate with quality problems.

Bus factor per module is the minimum number of contributors whose departure would leave \> 50% of the module unowned. Bus factor \= 1 on a critical module is a risk finding, not just a metric.

### 8.5 Complexity delta on pull requests

The metric your CI pipeline should enforce on every PR: **the PR must not increase the aggregate complexity of touched files unless an opt-out is explicitly requested.** This is the "complexity ratchet" — once a file reaches a complexity floor you never let it rise. Over months, the ratchet bends the curve down without needing large refactoring campaigns.

### 8.6 Tools for this dimension

- **code-maat** — Tornhill's original tool, CLI, reads git log, outputs CSVs for temporal coupling, hotspots, fragmentation, age. Open source.  
- **code-forensics** (Montanari) — wraps code-maat with richer visualization.  
- **CodeScene** — commercial, best-in-class behavioral analysis, supports most major languages, includes the Code Health™ 10-point metric that specifically correlates with defect rates. Integrates a "code-health-aware MCP server" intended to be read by coding agents.  
- **git-quick-stats** / custom scripts — for small-scale prototyping before committing to a tool.

Given your scale and setup, a pragmatic path is to start with code-maat \+ your Lizard output, fuse them yourself, and only buy a commercial tool if you need the polished UI and ongoing support.

---

## 9\. Dimension 6 — Architectural complexity

Architectural complexity is the gap between the architecture you *intended* and the architecture the code *actually* exhibits. The right way to measure it is via *architectural fitness functions* (Ford, Parsons, Kua) — executable tests that assert structural invariants.

Concrete examples to encode for your stack:

- The `MyApp.Domain` project must not reference `MyApp.Infrastructure` or `MyApp.Api`.  
- No C\# class outside `MyApp.Api.Controllers` may use `[HttpGet]` / `[HttpPost]` attributes.  
- TypeScript code in `src/components/` may not import from `src/services/persistence/`.  
- No direct `DbContext` usage outside repository classes.  
- Every public controller action must have a corresponding OpenAPI description.  
- No raw SQL string concatenation — enforce parameterized queries via Roslyn analyzer.  
- No cycles between top-level C\# assemblies, and no cycles between top-level TypeScript domain folders.

Tools to express these rules:

- **NetArchTest** — the go-to for .NET. Fluent API (`Types.InAssembly(...).That().ResideInNamespace(...).Should().NotHaveDependencyOn(...)`) that reads like English, runs as xUnit tests, fails the build on violation.  
- **ArchUnitNET** — a more feature-complete ArchUnit port for .NET if NetArchTest doesn't express something you need. Heavier API; more expressive.  
- **NDepend CQLinq rules** — if you already have NDepend, its rule language is strictly more powerful than NetArchTest and can express almost anything. The downside is CQLinq lives in NDepend, not in your test project, which makes it slightly less "live with the code."  
- **Roslyn analyzers** — the right answer when a rule is really a lint ("no raw SQL strings," "no `DateTime.Now` — use `IClock`," "no direct `HttpClient` instantiation"). Write one per rule, ship as an internal NuGet, add to every project's `PackageReference`.  
- **dependency-cruiser** (TS/JS) — declarative forbidden-dependency rules in `.dependency-cruiser.js`. Handles both your React/frontend structure and any Node.js build tooling.  
- **ts-arch** — ArchUnit-style fluent assertions for TypeScript, written as Jest/Vitest tests. The TypeScript-side equivalent of NetArchTest in ergonomics.  
- **Semgrep** — the cross-stack tool. One rule file can enforce "no direct DB access outside repositories" consistently across C\# and TypeScript. Excellent for the rules that straddle the front-back boundary.  
- **SqlFluff custom rules** — for SQL architecture ("no `SELECT *` in stored procedures," "all tables must have a primary key," "foreign keys must be indexed").

A practical convention: put the rules for both sides of the stack in a single solution folder (e.g., `tests/architecture/`) so reviewers can see all of the system's structural invariants in one place.

Finding: each violation of an architectural rule becomes a blocking lint, with a clearly prescribed resolution (move the file, invert the dependency via an interface, extract a module). This is often the cleanest agent-handleable category because the resolution is mechanical.

### 9.1 Semantic / bounded-context leakage

A step beyond mechanical architectural rules: do your packages match your bounded contexts? Signals of leakage include the same domain concept (e.g., `Customer`) represented in multiple incompatible ways in sibling packages, or packages whose names no longer match their responsibilities. These are harder to automate; a common heuristic is to flag any package whose top-level type names overlap substantially (\> 30%) with another package's top-level type names. The resolution is almost always a human design discussion, not an agent task.

---

## 10\. Dimension 7 — Domain and business-rule density

Enterprise SaaS codebases have a complexity category that generic metrics underweight: **the density of business rules embedded in code**. A 40-line function that implements a tax-calculation ruleset with 15 jurisdictional variants has the same cyclomatic complexity as a 40-line function with 15 unrelated `if` branches — but the tax function is harder to verify, harder to change safely (changes may have legal consequences), and harder for anyone to reason about without domain context. Domain density is what makes enterprise codebases uniquely brittle.

Signals worth capturing:

- **Conditional density** — ratio of conditional statements to total statements per function. A function that is 60% conditionals is almost always a business-rules dispatcher and a candidate for a rules engine or decision table.  
- **Magic-number and magic-string density** — frequency of numeric and string literals that encode business constants (tax rates, discount thresholds, plan names, feature codes) inline rather than in configuration. High density is both a correctness risk and a modifiability risk.  
- **Domain-term clustering** — terms from your glossary (ubiquitous language) appearing scattered across multiple packages that do not name themselves after those terms. Computable via a simple lexical scan against a hand-maintained glossary.  
- **Rule externalization potential** — functions whose logic is well-approximated by a table of (input pattern → output) pairs, detectable heuristically by looking for sequences of `if/elif` chains each returning simple values or applying simple arithmetic.  
- **Cross-rule coupling** — business rules that reference each other implicitly via shared state or shared literals. The empirical signature is temporal coupling (see §8.3) between files whose names suggest unrelated domains — a sign that business logic bleeds across context boundaries.

Tools: no mainstream static-analysis tool targets this dimension directly, but a lightweight Semgrep ruleset can surface most of it. Many teams build a custom AST analyzer on tree-sitter that counts literals, conditionals, and glossary-term occurrences per function, and emits findings when those metrics exceed thresholds.

Resolution patterns:

- **Extract to rules engine** — pure business logic that looks like a decision table moves into a data-driven engine (Drools, `json-logic`, a custom table evaluator). The code then becomes data and versions separately from application logic.  
- **Replace conditional with polymorphism** — variant-by-type logic becomes a type hierarchy, one class per variant, dispatched polymorphically.  
- **Promote literals to configuration** — magic values move to a configuration file or typed config object, with a documented owner.  
- **Document invariants as property-based tests** — use **FsCheck** or **CsCheck** on the C\# side and **fast-check** on the TypeScript side to codify business rules as properties. This is both a test and a specification.

Domain density is the category where agent-assisted refactoring needs the tightest human oversight, because "what the rule means" is not derivable from code alone — it lives in contracts, regulations, and product specs. Agents are good at extracting a rules table *once a human has named which conditionals constitute the rule*; they are not good at knowing which conditionals are business rules versus which are incidental control flow.

---

## 11\. Dimension 8 — Test coverage and type safety as complexity amplifiers

Complex code is not inherently bad. Complex code *without* tests or types is a landmine, because you cannot safely change it. Three metrics are worth combining with the rest:

### 11.1 Coverage-gap × complexity

Per function, compute `(1 − line coverage) × cyclomatic_complexity`. Sort descending. This surfaces the functions that are simultaneously the hardest to reason about and the least protected. On your stack: **Coverlet** (the de facto .NET Core coverage tool, typically driven by `coverlet.collector` in xUnit/NUnit projects) emits Cobertura or OpenCover XML; **c8** or **nyc (Istanbul)** on the TypeScript side emits Istanbul JSON. A small script joins both outputs to the complexity report by file+function.

### 11.2 Mutation score on hotspots

Mutation testing injects small bugs and checks whether your tests catch them. A coverage score of 90% can coexist with a mutation score of 40% — meaning your tests execute the code but do not meaningfully assert about it. For your stack: **Stryker.NET** handles your C\# code (xUnit, NUnit, MSTest all supported), and **StrykerJS** handles your TypeScript. Running mutation on the whole codebase is usually prohibitive at your scale, but running Stryker.NET / StrykerJS on the top-20 hotspots per quarter is feasible and catches tests that look like tests but aren't.

### 11.3 Type-annotation coverage (for TypeScript)

TypeScript allows `any` to leak in, and `any` is a complexity amplifier: untyped hot code is harder to refactor safely. Tools: **`type-coverage`** produces a per-file non-`any` percentage; **`tsc --noImplicitAny --strict`** in the compiler config prevents new drift. Report per-file percentage and threshold that hotspots must be at ≥ 95%. (Your C\# side is fully statically typed and doesn't need the equivalent, though `dynamic` and `object` usage are worth flagging as an analogous signal.)

### 11.4 Assertion density

A cheap proxy metric for test quality: assertions per test, assertions per test NLOC. Tests with one assertion and twenty lines of setup are usually integration shells masquerading as unit tests. Low assertion density on tests covering hotspots is an implicit test-quality finding. On xUnit, look for `Assert.*` calls per `[Fact]`/`[Theory]`. On Jest/Vitest, look for `expect()` calls per `test()`.

---

## 12\. Composing the signals — from metrics to prioritized findings

Measuring is 30% of the work. Prioritizing is the other 70%. The goal is that your report should not list 40,000 findings; it should list a ranked backlog in which the top 50 items, if resolved, materially reduce risk.

### 12.1 A composite Risk Score (per file and per function)

For each code unit, compute:

base\_risk \= w1 · normalize(cognitive\_complexity)

          \+ w2 · normalize(nesting\_depth)

          \+ w3 · normalize(change\_frequency\_12mo)

          \+ w4 · normalize(coverage\_gap)

          \+ w5 · normalize(coupling\_out)

          \+ w6 · normalize(duplication\_fraction)

          \+ w7 · normalize(author\_fragmentation)

          \+ w8 · architecture\_violation\_count

risk \= base\_risk × business\_criticality

Normalize each input to \[0, 1\] using percentile rank across the codebase (not z-score — the distribution is long-tailed). Start with weights `w1=0.20, w2=0.10, w3=0.25, w4=0.15, w5=0.10, w6=0.05, w7=0.05, w8=0.10` and tune after a month of data. Calibrate by asking three senior engineers to name the ten files they most dread touching and check whether those files appear in your top-ten by risk score; if not, adjust weights.

The `business_criticality` multiplier is a value in `[1.0, 2.0]` assigned per module by human judgment — not by any automation. It captures the fact that a risky function in the payment flow is worse than an equally risky function in an internal admin tool. Maintain the mapping in a committed file (e.g. `criticality.yaml`) listing module paths and their multipliers, with an owner and a rationale for each. Review it quarterly. Without this multiplier, the risk model will promote findings in whatever code happens to have the most complex control flow; with it, the model promotes findings that actually matter to the business. Two modules with identical base risk — one in billing, one in an internal tool — should not receive equal attention.

The top 2% of files by risk score are your hotspots. The top 2% of functions (within those files) are your X-Ray targets — the actual things a coding agent will be asked to refactor.

### 12.2 Classes of finding

Group findings into categories that each map to a specific refactoring strategy (see §15). At minimum:

1. **Oversized function** — NLOC or nesting or cognitive complexity over threshold  
2. **Too many parameters** — parameter count over threshold  
3. **Deep nesting** — nesting depth over threshold  
4. **Duplicate code block** — clone detected  
5. **Dead code / orphan symbol** — unreferenced export, unreachable branch, orphan endpoint, stale feature flag  
6. **God class / low cohesion** — LCOM4 \> 1 or file-NLOC above threshold with low internal clustering  
7. **Cyclic dependency** — between files or modules  
8. **Temporal coupling** — change-co-occurrence above threshold  
9. **Coverage gap on hotspot** — coverage × complexity  
10. **Architectural violation** — broken fitness function  
11. **Bus-factor risk** — single-author concentration on hotspot  
12. **Rising complexity trend** — hotspot getting worse over time  
13. **Domain-rule density** — conditional density, magic-literal density, or rule-externalization candidate

Each category has a stable `rule_id` so that reports, suppressions, and agent prompts can reference it reliably.

---

## 13\. Output format — machine-readable

You want one output format that your tooling, dashboards, IDEs, and coding agents can all consume. The industry standard is **SARIF 2.1.0** (Static Analysis Results Interchange Format), an OASIS standard JSON schema supported natively by GitHub code scanning, Azure DevOps, VS Code, IntelliJ, and every major static-analysis product. Use SARIF as the primary output.

SARIF's core object is a `result` with a `ruleId`, a `level` (note/warning/error), a `message`, and a `location` (file \+ line range). It supports custom properties via a `properties` bag, which is where you stuff complexity-specific numbers.

### 13.1 A SARIF result, extended for complexity

{

  "ruleId": "oversized-function",

  "level": "warning",

  "message": {

    "text": "Function processOrder has cognitive complexity 32 (threshold 15\) and 187 NLOC."

  },

  "locations": \[{

    "physicalLocation": {

      "artifactLocation": { "uri": "src/orders/processor.ts" },

      "region": { "startLine": 142, "endLine": 329 }

    },

    "logicalLocations": \[{

      "name": "processOrder",

      "kind": "function",

      "fullyQualifiedName": "orders.processor.processOrder"

    }\]

  }\],

  "properties": {

    "metrics": {

      "cyclomatic": 18,

      "cognitive": 32,

      "nloc": 187,

      "nesting\_depth\_max": 6,

      "parameter\_count": 9,

      "halstead\_volume": 4821,

      "churn\_12mo": 34,

      "distinct\_authors\_12mo": 7,

      "coverage\_line": 0.42,

      "fanout": 23

    },

    "risk\_score": 0.87,

    "risk\_percentile": 99,

    "recommended\_refactor": "extract-method \+ introduce-parameter-object",

    "agent\_prompt\_template": "refactor-oversized-function-v1",

    "blocking": true

  },

  "fixes": \[{

    "description": { "text": "Decompose by responsibility: validation, pricing, persistence, notification." },

    "artifactChanges": \[\]

  }\]

}

Critical design choices:

- **`ruleId` is a stable category**, not a per-finding ID. The same rule fires on many functions; the location disambiguates.  
- **The `properties.metrics` bag is where you stash everything specific to complexity analysis.** SARIF consumers that don't know about it will ignore it gracefully; consumers that do (your agent) will use it.  
- **`recommended_refactor` and `agent_prompt_template`** are your bridge to the coding agent. The agent reads the template name and the metrics and assembles a prompt.  
- **`risk_score` and `risk_percentile` are redundant** — keep both because different consumers want different things (dashboards want percentile, gates want absolute score).  
- **`blocking: true`** signals the CI gate. By default only findings above a severity threshold should block; everything else is advisory.

### 13.2 The `fixes` array — structured code transformations

The SARIF `fixes` array is where the format earns its keep as a bridge to agent remediation. Each `fix` contains `artifactChanges`, each of which contains `replacements` — and each `replacement` consists of a `deletedRegion` (file \+ line range to remove) and an `insertedContent` (exact text to insert). For mechanical refactorings — renames, guard-clause introduction, parameter extraction, dead-code deletion — the pipeline can emit a fully-specified `fix` that the agent applies directly without needing to search for the problem area or design the solution:

"fixes": \[{

  "description": {

    "text": "Guard-clause the early-return case to flatten one nesting level."

  },

  "artifactChanges": \[{

    "artifactLocation": { "uri": "src/orders/processor.ts" },

    "replacements": \[{

      "deletedRegion": { "startLine": 147, "endLine": 152 },

      "insertedContent": {

        "text": "  if (\!order.isValid()) { return Result.invalid(order.errors); }\\n"

      }

    }\]

  }\]

}\]

For complex refactorings (god-class split, cycle breaking), the `fixes` array typically contains only a `description` with the plan and leaves `artifactChanges` empty — the agent reads the description as guidance and produces the transform itself. The distinction matters: deterministic fixes get full replacements; design-level fixes get descriptions. This prevents agents from over-reaching on mechanical work and under-reaching on design work.

### 13.3 AI-Native SARIF enrichments

Standard SARIF was designed for static-analysis dashboards. To make it maximally useful for LLM coding agents, enrich the `properties` bag (and each rule's metadata in `tool.driver.rules`) with three additions that consistently improve agent performance:

- **Rule context** — embed a short paragraph in each rule's metadata explaining *why* the rule exists and giving one good/bad code example per rule. When the agent constructs its prompt it pulls this in, grounding its reasoning in the same rationale a human would apply. Without it, agents often produce syntactically correct but idiomatically wrong transformations.  
- **Code context** — generate a static-analysis summary of the *surrounding scope* of each finding (the file's imports, the class's public methods, the module's declared purpose) and attach it as a `properties.code_context` string. This gives the agent the ambient information it needs to avoid regressions without having to read the whole file.  
- **Triage metadata** — attach `properties.triage` to carry verdicts from previous runs: which findings were confirmed as real, which were marked false positives, which were deferred with a reason. This lets successive agent runs learn from earlier runs and avoid re-proposing the same rejected fix. It also gives humans a deduplication signal across runs.

All three are non-breaking SARIF extensions (they live in the `properties` bag) so standard consumers ignore them and agent-aware consumers use them. This is the same extension pattern the SARIF specification explicitly invites via its `properties` escape hatch.

### 13.4 Supplementary JSON files

Some analyses do not fit naturally into SARIF's per-result model. Emit these as sidecar JSON:

- `hotspots.json` — ranked list of files with their full metric vector and risk score.  
- `temporal_coupling.json` — graph edges with weights.  
- `architecture_violations.json` — rule-by-rule counts and trend.  
- `trend.json` — per-file and aggregate metric trajectories for the last N check-ins.

Your coding agent should read the SARIF file for per-unit actions and the sidecar files when it needs cross-cutting context (e.g., "before refactoring this file, check if it is temporally coupled to others").

---

## 14\. Output format — human-readable

The human report is a different document with a different reader. The reader is a developer or tech lead who wants to know: *what's hot, what changed, and what should I care about this week?* Not a 40,000-line SARIF dump.

Structure the human report as a single markdown file (or HTML with the same content) generated from the same underlying data:

### 14.1 Sections (in this order)

1. **Headline numbers** — four to six tiles: total findings, new findings this run, blocking findings, risk-weighted trend (↑/↓ vs. last run), bus-factor-1 hotspots.  
2. **Top 20 risk-ranked hotspots** — a table with file, risk score, primary rule, one-line prescription, and a link to the SARIF entry.  
3. **New blockers** — anything introduced by the current check-in. This is the "stop the merge" section.  
4. **Regressions** — files whose risk score rose vs. last run, even if still under threshold. Early warning.  
5. **Improvements** — files whose risk score fell. Cheap morale.  
6. **Category breakdown** — histogram of findings by rule\_id.  
7. **Architectural violations** — a focused section because these are usually mechanical and can be fixed quickly.  
8. **Temporal coupling map** — a force-directed diagram or top-N edge list.  
9. **Knowledge map** — who owns what, where the bus-factor-1 risks are.  
10. **Appendix: full findings list**, grouped by file, collapsible.

### 14.2 Design principles

- **Show trends, not just absolutes.** "Complexity 32" is neutral; "complexity 32, up from 18 three months ago, on a file touched by 7 people" is actionable.  
- **Always show the prescribed action next to the finding.** If a reader has to click through to know what to do, they will not click through.  
- **Color-code by rule category, not by severity alone.** Severity is a derived number; category is intrinsic and helps pattern-match.  
- **Link every finding to the SARIF entry and to the git blame for the introducing commit** when possible.  
- **Include a "what's safe" section**, listing modules with low risk and high coverage. Developers need to know where the safe refactoring practice ground is.

---

## 15\. The refactoring playbook — mapping findings to prescribed fixes

For each rule category, predefine (a) the class of refactoring that resolves it, (b) the preconditions an agent should verify, (c) the structured work-packet spec that encodes the task, and (d) the prompt template. This is how you make "agent fixes the report" into something that works on average rather than something that occasionally works and often breaks things. **Never produce vague advice; produce executable work.**

### 15.1 The seven core resolution actions

Almost every finding boils down to one of seven actions. Internalizing this short list matters because it lets the tool, the reviewer, and the agent share vocabulary:

| Finding category | Preferred action |
| :---- | :---- |
| Deep nesting / oversized function | **Extract and simplify** — guard clauses, helper methods, flatten |
| Duplication | **Consolidate** — extract shared helper or strategy |
| Dead code | **Delete** — no replacement, no refactor, just remove |
| God class / low cohesion | **Split** — decompose by responsibility cluster |
| Cyclic dependency | **Invert** — introduce interface in the stable direction |
| Low test confidence on hotspot | **Characterize** — add tests *before* any code change |
| Architecture drift | **Enforce** — move or reshape until the fitness function passes |

The last two bear emphasizing because they reverse the usual instinct. *Characterization tests come before refactoring, not after* — you write tests that pin down current observable behavior (including current bugs) so that the refactor has a safety net. *Architecture violations do not get redesigned* — they get moved back inside the lines. These are principles, not negotiable.

### 15.2 Detailed refactoring map

| Rule ID | Refactoring | Preconditions for agent |
| :---- | :---- | :---- |
| `oversized-function` | Extract method; split by responsibility; introduce helper class if extraction yields \> 3 helpers | Tests covering function must exist and pass before and after |
| `too-many-parameters` | Introduce parameter object; split function if parameters cluster by role | Check all call sites; generate the new type; update incrementally |
| `deep-nesting` | Guard clauses \+ early return; extract nested block into method; replace conditional with polymorphism if branching on type | No semantic change; tests pass |
| `duplicate-block` | Extract helper and call it from both sites; if near-clone, parameterize the variations | Verify the "clones" truly share a semantic contract, not just syntax |
| `dead-code` | Delete; remove corresponding tests if any; remove unused imports | Grep entire monorepo for references including reflective/dynamic uses; check one release of access logs for orphan endpoints |
| `god-class` | Split by cohesion clusters (methods sharing field access); promote each cluster to its own class | Large change — split into multiple PRs |
| `cyclic-dependency` | Introduce interface in the shared-stable direction; move one side to depend on the interface; or extract shared types to a third module | Decide direction with the tech lead; agent proposes, human approves |
| `temporal-coupling` | Investigate and refactor to remove implicit coordination: extract shared logic, introduce an orchestrator, or accept and document if intrinsic | Often needs human judgment; agent drafts the investigation, not the fix |
| `coverage-gap-on-hotspot` | Add characterization tests before refactoring; this rule's resolution is *write tests*, not *change code* | Agent may add tests but must not "fix" untested behavior |
| `architectural-violation` | Mechanical: move file, invert dependency, extract shared type | Usually safe for agent to fix directly |
| `bus-factor-1` | Not a code change; create a knowledge-sharing ticket, schedule a walkthrough, add ADR | Agent should emit a documentation task, not refactor code |
| `rising-complexity-trend` | Look at the last 10 commits, identify the pattern causing growth, decompose | Agent summarizes the pattern first, then proposes |
| `domain-rule-density` | Extract to rules engine / decision table / polymorphic type hierarchy; promote literals to configuration | Requires human to validate which branches constitute a business rule vs. incidental control flow |

### 15.3 The YAML work-packet spec

The SARIF result tells the pipeline *what is wrong*. The work packet tells the agent *what to do about it*. Emit one YAML work packet per actionable finding, derived mechanically from the SARIF entry plus the rule's playbook metadata:

work\_packet\_id: WP-2026-04-24-0142

rule\_id: oversized-function

template\_version: refactor-oversized-function-v1

location:

  file: src/orders/processor.ts

  symbol: processOrder

  start\_line: 142

  end\_line: 329

problem: \>

  processOrder is 187 NLOC with cognitive complexity 32 and nesting depth 6\.

  It is in the 99th percentile of risk across the codebase and has been

  modified 34 times in the last 12 months by 7 distinct authors.

why\_it\_matters: \>

  This function sits on the critical payment path (business criticality 1.8x).

  Its high churn rate combined with low test coverage (42% line) makes every

  change a regression risk. It is temporally coupled to

  src/orders/pricing.ts, suggesting hidden shared state.

safe\_first\_step:

  action: add\_characterization\_tests

  target\_coverage: 0.85

  notes: \>

    Before any refactoring, pin down current behavior by recording

    inputs/outputs for the last 1000 production invocations (sanitized)

    and converting them to golden-file tests.

refactor\_strategy:

  pattern: extract\_method\_by\_responsibility

  proposed\_helpers:

    \- OrderValidator       \# lines 142-189, input validation

    \- PricingCalculator    \# lines 190-247, pricing and discount logic

    \- PersistenceGateway   \# lines 248-291, database writes

    \- NotificationRouter   \# lines 292-329, post-commit events

  staging:

    \- "PR 1: add characterization tests (must reach 85% line coverage)"

    \- "PR 2: extract OrderValidator"

    \- "PR 3: extract PricingCalculator"

    \- "PR 4: extract PersistenceGateway and NotificationRouter"

required\_tests:

  \- all existing tests must pass

  \- new characterization tests must pass

  \- mutation score on processOrder must not decrease

acceptance\_criteria:

  \- cognitive\_complexity \<= 15 (from 32\)

  \- nloc \<= 60 per extracted function

  \- nesting\_depth\_max \<= 3

  \- line\_coverage \>= 0.85

  \- no new static analysis warnings

  \- public signature of processOrder unchanged

rollback\_strategy: \>

  Each PR is independently revertable via \`git revert\`. If the first

  extraction shows test regressions, stop and escalate rather than

  iterating on the extraction.

forbidden:

  \- modifying behavior

  \- changing the public API

  \- touching files outside src/orders/ and tests/orders/

  \- merging across multiple staging steps in one PR

human\_review\_required:

  \- true  \# Because this is in the payments critical path and has a

          \# business-criticality multiplier above 1.5

token\_budget: 40000

escalation\_condition: \>

  If cognitive complexity is still above 20 after two iteration cycles,

  stop and produce a written design note explaining the obstacle.

This YAML is the primary hand-off to the coding agent. A good agent prompt simply says "here is the work packet, execute it." A less-capable agent gets the full prompt template (below) with the YAML fields interpolated.

### 15.4 Prompt templates for a coding agent

Each template should take the structured work packet as input and produce a self-contained work order. Keep templates versioned (`v1`, `v2`) so the tooling can tell the agent which version it is using. Example:

TEMPLATE refactor-oversized-function-v1

You are refactoring the function {{function\_name}} in file {{file\_path}}

(lines {{start\_line}}-{{end\_line}}).

Current metrics (threshold in parentheses):

\- Cognitive complexity: {{cognitive}} ({{cognitive\_threshold}})

\- NLOC: {{nloc}} ({{nloc\_threshold}})

\- Nesting depth: {{nesting\_depth\_max}} ({{nesting\_threshold}})

\- Parameter count: {{parameter\_count}} ({{parameter\_threshold}})

\- Line coverage: {{coverage\_line}} (must be \>= {{coverage\_threshold}}

  before and after)

Context:

\- This file is in the top {{risk\_percentile}} percentile of the codebase

  by risk score.

\- It has been modified {{churn\_12mo}} times in the last 12 months by

  {{distinct\_authors\_12mo}} distinct authors.

\- It is temporally coupled to: {{coupled\_files}}

  (verify that your changes do not break implicit contracts with these).

Task:

1\. Run the existing tests for this function and record that they pass.

2\. Identify the natural responsibility boundaries of this function.

   Typical decomposition patterns for this rule: {{decomposition\_patterns}}

3\. Propose a decomposition as a short written plan (5-10 lines).

   Do not start refactoring until the plan is in place.

4\. Implement the decomposition as a series of small, commit-sized steps.

5\. Run tests after each step. If tests fail, stop and report.

6\. Do not change externally observable behavior. Do not add new features.

   Do not change the public API unless explicitly instructed.

7\. After the refactor, report the new metrics. If cognitive complexity

   is still above threshold, iterate once. If it is still above after the

   iteration, escalate with a note explaining why.

Constraints:

\- Language: {{language}}

\- Style guide: {{style\_guide\_path}}

\- Tests live at: {{test\_path}}

\- Do not modify files outside: {{file\_path}}, {{test\_path}}

\- Budget: {{token\_budget}} tokens. Stop and summarize if you exceed it.

Output format:

\- A unified diff for the code change.

\- A plain-text summary of what changed and why.

\- A JSON object with post-refactor metrics conforming to {{metrics\_schema}}.

Principles behind the template design:

- **Give the agent the numbers it is trying to beat.** "Reduce complexity below X" is much better than "make this simpler."  
- **Constrain the scope explicitly** — which files it may touch, which behavior it may change.  
- **Require a plan before code.** Agents that write first and think second write more code; agents that plan first produce smaller, safer diffs.  
- **Require post-metrics in machine-readable form** so your pipeline can verify objectively whether the refactor succeeded.  
- **Give it the context that changes the approach** — the temporal coupling list is often the difference between a clean refactor and a silent breakage.  
- **Escalate, don't force.** If after two iterations the metric is still above threshold, the agent should stop and emit an escalation rather than butcher the code.

### 15.5 Per-template variations worth building

Beyond `refactor-oversized-function-v1`, build templates for `extract-duplicate-v1`, `break-cycle-v1` (with instructions to discuss the direction of dependency inversion before coding), `flatten-nesting-v1`, `delete-dead-code-v1`, `add-characterization-test-v1`, `externalize-business-rule-v1`, and `fix-architectural-violation-v1`. Keep the surface narrow — six to eight templates cover \> 90% of automatable cases; everything else should be flagged for human design discussion.

### 15.6 Multi-agent orchestration for high-risk refactorings

The single-agent-executes-template model works well for mechanical findings. For high-risk refactorings — god-class splits, cycle breaks, cross-repo API changes — a **multi-agent orchestration pipeline** modeled on spec-driven development produces better outcomes. It separates concerns across four roles, each with a narrow job:

1. **Orchestrator** — consumes the SARIF finding and produces a `spec.md` that names the goal (e.g., "reduce `processOrder` cognitive complexity from 32 to ≤ 15"), constraints ("preserve public signature," "no DB schema changes," "human approval required before step 3"), and acceptance criteria. No code is written at this stage.  
2. **Architect** — analyzes the dependency ripple. Which call sites across both repos will be affected? Which tests need updating? Which temporal-coupled files need to be touched in the same PR? This stage emits an impact report, not code.  
3. **Generator** — executes the actual refactor, guided by the spec and impact report. This is where the usual prompt template runs.  
4. **Validator** — runs the test suite, the complexity analyzer, and architectural fitness tests; compares pre- and post-metrics; and either approves the change or feeds the failure log back to the generator for an iteration loop. Only code that passes both complexity and functional verification is presented for human review.

The value of splitting these roles is that each stage has a crisp exit criterion. The orchestrator cannot start coding; the generator cannot skip the impact analysis; the validator cannot sign off without evidence. This structure consistently beats one-shot "here is a big prompt, please refactor" because it matches the tight-feedback-loop structure that makes refactoring safe for humans too.

For simple findings (dead code, guard-clause flattening, parameter-object introduction), skip the orchestration overhead and run the single-agent template. The 80/20 heuristic: if the finding carries `human_review_required: true` in its work packet (see §15.3), route it through the four-stage pipeline; otherwise run the template directly.

### 15.7 Use language servers, not text manipulation

A practical implementation detail that matters more than it sounds: when the agent performs mechanical refactorings — rename, extract method, move file, change signature — it should invoke the **language server (LSP)** for the target language rather than edit text directly. Language servers are syntactically aware; text edits are not. A rename via LSP updates all references across the project atomically and correctly handles edge cases (shadowing, string references, comments in some configurations). A rename via text edit corrupts code that shares the identifier's spelling in unrelated scopes.

Concretely for your stack: on the C\# side use **Roslyn workspaces** directly (they are the language server) — `DocumentHighlights.GetDocumentHighlightsAsync`, `Renamer.RenameSymbolAsync`, and the `CodeActionsService` APIs give you atomic, compilation-aware edits. Alternatively, invoke the **OmniSharp LSP** via its JSON-RPC interface. On the TypeScript side use **`typescript-language-server`** or the **TypeScript compiler API** directly (`ts.LanguageService.getEditsForRefactor`, `getRenameInfo`, `findReferences`). Reserve free-form text generation for operations no LSP implements (creating new files, writing genuinely new logic, SQL migrations, YAML config edits).

---

## 16\. CI integration and the ratchet pattern

Running the pipeline once tells you where you are. Running it on every check-in is what keeps the problem from returning.

### 16.1 Pipeline stages

1. **On every push (fast path, \< 60 s):** run Lizard \+ ESLint/PMD/language-native complexity \+ architectural fitness tests on *changed files only*. Emit a small SARIF file. Fail the build on blocking findings, warn on others.  
2. **On every PR:** run the fast path plus duplication detection against the diff and compute the delta in risk score for all touched files. Post a PR comment summarizing deltas. **Fail the PR if any touched file's risk score increased above a configured ratchet.** This is the enforcement mechanism for "never worse."  
3. **Nightly on main:** run the full pipeline including hotspot analysis, temporal coupling, knowledge map, and complexity trend. Emit the full SARIF \+ sidecars \+ human report. Publish to a dashboard.  
4. **Weekly:** run mutation testing on the top-20 hotspots.  
5. **Off-peak scheduled agent cleanup:** a continuous background job that walks the top-50 hotspots in priority order, emits work packets for the lowest-risk subset (dead code, duplication, parameter objects, guard clauses), dispatches them to the coding agent, and opens draft PRs for human review in the morning. Run it nightly or weekly; cap the number of PRs per run (5–10 is a good starting point) so human reviewers are not drowned. Skip any file that has been modified by a human in the last 48 hours to avoid merge conflicts.  
6. **Quarterly:** review weights and thresholds. Metrics drift matters less than rule drift — a useful rule a year ago may be noise now.

Stages 1–2 are gates; stages 3–5 are asynchronous; stage 6 is governance. The off-peak agent cleanup is what actually burns down the baseline — the ratchet alone prevents *new* debt but does not reduce the old.

### 16.2 The ratchet

The ratchet is a simple rule: for any file touched by a PR, the post-PR risk score for that file must be ≤ its pre-PR score \+ ε (where ε accounts for measurement noise). Teams often set ε \= 0.02 on a 0–1 scale. Exemptions are allowed via a committed `.complexity-ignore` file with an expiry date and a reason; the tool reads this file and surfaces expiring exemptions in the weekly report so they don't become permanent escape hatches.

Ratcheting is more important than the absolute thresholds. A codebase that is imperfect but monotonically improving is a healthy codebase. A codebase that is perfect on average but whose hotspots are degrading is unhealthy. Design the ratchet before you design the thresholds.

### 16.3 Baseline suppression

For the initial rollout, most teams will have far too many findings to act on. The standard approach is to baseline: on day 1, the current state is accepted as the floor, and from then on the tool only flags *new or worsened* findings. Store the baseline in version control. Once the new-finding rate is zero, plan a campaign to burn down the baseline in priority order, starting with the top hotspots.

---

## 17\. A rollout plan for 1.2 M LOC

You cannot turn on all of this at once. A staged rollout over roughly a quarter tends to work:

**Week 1 — Instrumentation.** Wire Lizard into CI (one run across both repos, emits SARIF); enable `Microsoft.CodeAnalysis.Metrics` on the .NET solution via MSBuild targets; publish a static dashboard of per-file cyclomatic \+ NLOC. No gates yet. This replaces the existing script but emits the structured format.

**Week 2 — Cognitive complexity \+ nesting depth \+ parameters.** Add `SonarAnalyzer.CSharp` to every .NET project (NuGet, versioned centrally), and `eslint-plugin-sonarjs` to the TypeScript side. Still no gates; add the new metrics to the SARIF output.

**Weeks 3–4 — Change analysis \+ dead code.** Run code-maat on 12 months of git history in both repos. Compute hotspots. Run dead-code detectors: `knip` on the TS side, the Roslyn `IDE0051`/`IDE0052` rules at warning severity plus NDepend's dead-code rule on the .NET side, and the SQL stored-procedure last-execution-time query on your database. Publish the first human report. Start the conversation with the team about the top 20 hotspots and the dead-code inventory — the latter is often a quick early win that builds credibility.

**Weeks 5–6 — Architectural fitness.** Encode 5–10 architectural rules — a mix of NetArchTest tests for the .NET project layering, dependency-cruiser rules for the TypeScript side, and two or three Semgrep rules for cross-stack conventions (e.g., "no raw SQL strings outside `*/SqlQueries/*`"). These *do* block from the start because they are high-signal and mechanical.

**Week 7 — Coverage correlation \+ business criticality.** Join your Coverlet (.NET) and c8/Istanbul (TS) coverage data to the complexity data. Add coverage-gap-on-hotspot as an advisory finding. Produce the first draft of the `criticality.yaml` file with the tech leads and review it.

**Week 8 — The ratchet goes live.** From this point, PRs that raise the risk score on a touched file fail. Publish the ratchet policy to the engineering handbook and make it appealable.

**Weeks 9–10 — Baseline \+ first agent runs.** Baseline everything older than day-90. Start a focused campaign on the top-10 hotspots. Emit YAML work packets. Have the coding agent consume them. Measure whether agent-produced PRs actually reduce the metrics on their target files, and adjust the prompt templates based on what went wrong.

**Weeks 11–12 — Temporal coupling \+ mutation testing \+ domain-rule density.** The last layer. Run Stryker.NET and StrykerJS against the top-20 hotspots. Domain-rule density findings should go to human design review first, not to agents.

Plan for approximately one full-time engineer across the quarter to set this up and one half-time engineer to maintain it thereafter. If that sounds expensive, price it against the 30% defect-risk multiplier that unhealthy code imposes on agent-authored changes.

---

## 18\. Pitfalls, anti-patterns, and things that look smart but aren't

**Averaging risk across the codebase.** Averages hide the long tail. Always report percentiles (p50, p90, p99) and always surface the top-N by absolute score.

**Gating on a single metric.** Cyclomatic ≤ 10 as a hard rule will be ignored within a quarter because it fires on too many functions that are not actually problems (state machines, parsers, dispatch tables). Gate on composite risk, not on individual metrics.

**Treating all findings as equal.** A file with one architectural violation and a file with 400 duplication warnings are incomparable. Keep categories separate and prioritize within them.

**Rewarding metric improvement without checking behavior.** Agents can game cyclomatic by extracting trivial helpers that restore the same complexity distributed across three functions. Always couple the refactor to a behavior-preservation check (tests passing, characterization tests added for uncovered behavior, snapshot tests for output-producing code).

**Treating the report as authoritative.** The report is a prior, not a verdict. A senior engineer's judgment about which module is painful is still better-calibrated than any metric on any given day. Use the metrics to focus the conversation, not to replace it.

**Hotspot theater.** If the top hotspot is your authentication module, do *not* let an agent refactor it unsupervised just because the report says so. High-risk scores mean "needs careful human-directed work with agent assistance," not "green-light autonomous refactoring."

**Ignoring bus factor and knowledge gaps.** Refactoring a hotspot whose one remaining expert just left the company is a good way to destroy what works. Pair every hotspot-refactor ticket with a "who has the context?" question.

**Using the metrics for individual performance evaluation.** This destroys the system. Engineers will optimize the metric at the cost of the code. Tornhill has written extensively on this; the short version is *never use behavioral code metrics as a performance-review input*.

**Skipping the human report.** If only the SARIF exists, only agents read it, and humans lose situational awareness. The human report is the mechanism by which the team stays calibrated.

**Assuming AI agents improve code monotonically.** Recent research (He et al., MSR 2026\) found a \~41% increase in code complexity and \~30% increase in static analysis warnings in open-source repositories after they adopted Cursor AI, and a peer-reviewed study by Borg & Tornhill (2026) measured roughly a 30% higher defect rate when AI assistants work on unhealthy code. Agents are amplifiers. The complexity pipeline is the safeguard.

---

## 19\. The reference stack — tools for .NET Core \+ TypeScript \+ SQL \+ YAML/JSON

Your stack is coherent enough that the tooling choices fall out cleanly. The following is the recommended minimum, organized by surface.

### 19.1 .NET Core / C\# backend

**In-build (every project, every push).** Three things live inside the build:

- **Roslyn analyzers**: enable the Microsoft default set plus `Microsoft.CodeAnalysis.NetAnalyzers` at warning-or-error severity in `.editorconfig`. Add the `IDE*` unused-member rules at `warning` or `error`.  
- **`SonarAnalyzer.CSharp`** (NuGet) for cyclomatic \+ cognitive complexity, duplication, and code smells. Adds \~600 rules; curate down to \~50 that fire meaningfully.  
- **`Microsoft.CodeAnalysis.Metrics`** MSBuild target for per-assembly MI, cyclomatic, depth of inheritance, class coupling — emits an XML report per build, cheap to post-process.

**Architecture fitness (xUnit tests).** One test project, `MyApp.Architecture.Tests`, containing NetArchTest (or ArchUnitNET) assertions. Runs on every push; fails the build on violations.

**Deeper analysis (nightly).** NDepend if you buy it — otherwise a custom Roslyn workspace tool that extracts CK metrics, builds the assembly dependency graph, runs Tarjan for cycles, and emits SARIF. A few hundred lines of C\#.

**Test coverage & mutation.** Coverlet for per-test coverage; Stryker.NET weekly on the top-20 hotspots.

**Dead code.** Roslyn `IDE0051`/`IDE0052` at `error` severity catches private unused members immediately. For cross-project unused public members, use NDepend's "dead code" rule or a custom Roslyn analyzer using `SymbolFinder.FindReferencesAsync`. Pair with the orphan-endpoint query described in §7.

### 19.2 TypeScript / JavaScript / HTML frontend

**In-build (every project, every push).**

- **ESLint** with `@typescript-eslint`, `eslint-plugin-sonarjs`, and the built-in `complexity` rule configured. SARIF output via `@microsoft/eslint-formatter-sarif`.  
- **TypeScript compiler** (`tsc`) run with `--strict --noUnusedLocals --noUnusedParameters --noImplicitReturns`. These are free lints.  
- **Prettier** for formatting (not complexity, but removes a whole category of PR noise).

**Consider adopting Biome** as a replacement for ESLint \+ Prettier if your project allows. It's 10-20x faster, natively emits SARIF, and bundles linting, formatting, and import sorting.

**Architecture fitness.** `dependency-cruiser` with a committed `.dependency-cruiser.js` rule file. `ts-arch` for Jest/Vitest-based fluent architecture tests.

**Deeper analysis (nightly).** `knip` for unused files/exports/dependencies. `madge` for circular dependency detection. `jscpd` for cross-file duplication (configurable to also scan the C\# side).

**Test coverage & mutation.** `c8` (or `nyc`) for coverage via Istanbul; StrykerJS weekly on the top-20 frontend hotspots.

**Type coverage.** `type-coverage --strict` as a CI gate — hotspots must be at 95%+ non-`any`.

### 19.3 SQL

SQL is the surface most teams under-instrument, and it's often where real correctness risk lives. The three things worth doing:

- **SQLFluff** on all `.sql` files in CI. Supports T-SQL (if you're on SQL Server) and ANSI SQL; includes cyclomatic-equivalent heuristics (too many joins, too many CTEs, deeply nested subqueries).  
- **SchemaSpy** nightly against a dev snapshot of your schema. Emits a navigable HTML report of tables, relationships, orphan tables, and foreign-key coverage. Capture the table-dependency graph and feed it into the same graph-analysis pipeline (Tarjan for circular FK dependencies).  
- **Dependency and usage analysis** — enumerate stored procedures / views with no references via `sys.sql_expression_dependencies` (SQL Server) or `pg_depend` (Postgres). Join with a 90-day execution-history window to find orphans. This is the dead-code report for your database.

If you use Entity Framework Core, add one more: a migration review step that runs `dotnet ef migrations script` against the diff and flags destructive operations (`DROP TABLE`, `DROP COLUMN`, type narrowing) for mandatory human review.

### 19.4 YAML / JSON configuration

Config files hide complexity: deep nesting, duplication across environments, dead keys, and schema drift. Add:

- **`yamllint`** for YAML lint (style and structural).  
- **JSON Schema** validation for every config file. Publish the schemas alongside the code; the CI gate fails if a config file does not validate against its schema.  
- **`ajv`** (JS) or **`Newtonsoft.Json.Schema`** / **`JsonSchema.Net`** (C\#) for the validation runners. Run the same schemas at application startup — this catches drift that the CI check might miss.  
- **`spectral`** for rule-based lint of OpenAPI specs, CloudFormation templates, and custom YAML formats. It lets you encode conventions like "every API path must have a `security` block" or "every YAML config must have a `version` key."  
- **Dead config key detection** — the custom Roslyn walker described in §7 that enumerates `IConfiguration.GetSection` call sites and diffs them against the keys your `appsettings.*.json` and YAML files declare. Dead keys are a real, common source of operational surprise.

### 19.5 Cross-stack and behavioral

These run once per repo, regardless of language:

- **`code-maat`** — Tornhill's behavioral analysis tool. Language-neutral, works on git log. Run on both repos nightly. Produces hotspots, temporal coupling, author fragmentation. Free. **Run this first; it gives you 80% of the prioritization signal.**  
- **Lizard** — one cross-language per-function table; the file that lets you rank a C\# method next to a TS component in the same report.  
- **Semgrep** — custom rules that span C\#, TypeScript, SQL, and YAML. Excellent for conventions that cut across the stack ("all SQL queries must be parameterized," "no hard-coded connection strings in JSON config").  
- **GitHub CodeQL** or **SonarQube** as a managed dashboard layer if you want one place to view trends across both repos. Both ingest SARIF, so your custom pipeline slots in cleanly.

### 19.6 Commercial vs open-source — where to spend

If you are going to buy one commercial tool for this effort, **make it NDepend**. It's the only product that produces high-quality structural analysis for .NET with minimal setup, and the CQLinq rule language lets you encode almost any conceivable architectural invariant. CodeScene is the second-best investment if the team wants behavioral analysis with a polished UI rather than raw code-maat output. Everything else on this list is open source and free.

### 19.7 A brief note on operational complexity

The ninth dimension called out in §3 — operational complexity — is outside the scope of a static pipeline but worth a mention because the feedback loops tie back into this report. Specifically, three operational signals belong on the same dashboard as the code-complexity report:

- **Observability coverage on hot paths** — which of the top-N production code paths (by traffic or by latency) lack structured logs, traces, or metrics. A code hotspot that is also an observability hotspot is dangerous to change. On .NET Core, audit OpenTelemetry instrumentation coverage against your controller action inventory.  
- **Incident-linked files** — the set of files modified in the PRs that introduced P1/P2 incidents over the last year. Join this to your hotspot list; files that are on both lists deserve extra scrutiny.  
- **Runtime error density** — exceptions-per-request-per-module from your error tracker. Modules with high runtime error density are often the same files the complexity report flags, and the intersection is a high-confidence refactor target.

These are produced by your observability and incident tooling (Application Insights, Datadog, Sentry, PagerDuty), not by the static pipeline — but designing the complexity report so it can ingest those signals later pays off.

---

## 20\. Summary prescriptions

1. **Measure on eight axes**, not one. The richest finding is the intersection of a static axis and a contextual one — complex *and* churning *and* undertested.  
2. **Build a complexity observatory, not a complexity counter.** The output is a ranked backlog of machine-readable work packets, not a dashboard.  
3. **Produce SARIF** as the primary machine-readable output. Extend via the `properties` bag with your per-finding metric vector, risk score, and prompt-template hint.  
4. **Emit a YAML work packet per actionable finding.** SARIF tells the pipeline what is wrong; the YAML tells the agent what to do.  
5. **Produce a separate human-readable report** whose first 200 words tell a tech lead what changed and what to care about.  
6. **Prioritize with a composite risk score** multiplied by business criticality. Normalize by percentile. Surface the top 2%.  
7. **Predefine the refactoring playbook** with seven core actions: extract, consolidate, delete, split, invert, characterize, enforce.  
8. **Ratchet on PRs, baseline on rollout.** The ratchet is more important than the absolute threshold.  
9. **Gate hard on architectural violations** from day 1\. They are mechanical to fix and catastrophic to ignore.  
10. **Never gate on a single-file absolute metric alone.** Gate on risk-score delta.  
11. **Characterize before you refactor.** Characterization tests come first; refactoring follows.  
12. **Reserve agent autonomy for low-risk categories.** Dead-code deletion, architectural violations, duplication extraction, and parameter-object introduction are usually safe. God-class decomposition, cycle-breaking, and domain-rule externalization need human design input.  
13. **Keep the human in the loop on hotspots.** Agents are force multipliers; they are not architects.  
14. **Never produce vague advice. Produce executable work.** If a finding does not map to a specific action with acceptance criteria, it is noise.

The investment is real — a quarter of engineering time to stand up, ongoing cost to maintain — but it is what converts AI-assisted development from a technical-debt accelerator into an actual productivity win. Complexity analysis is no longer just a code-quality nicety. It is the runway you need before you let agents take off inside your codebase.

---

## 21\. Key references and further reading

- Tornhill, A. *Your Code as a Crime Scene* (2nd ed., 2024\) and *Software Design X-Rays* (2018). The canonical texts on behavioral code analysis and hotspot prioritization.  
- Campbell, G. A. *Cognitive Complexity: A New Way of Measuring Understandability.* SonarSource white paper.  
- Martin, R. C. *Agile Software Development: Principles, Patterns, and Practices.* Chapter on package design metrics (Ca, Ce, instability, abstractness), the Stable Dependencies Principle, and the Zone of Pain.  
- Chidamber, S. R. & Kemerer, C. F. *A Metrics Suite for Object Oriented Design.* IEEE Transactions on Software Engineering, 1994\. Origin of WMC, RFC, CBO, DIT, NOC, LCOM.  
- Feathers, M. *Working Effectively with Legacy Code.* Characterization testing and safe refactoring technique.  
- Ford, N., Parsons, R., Kua, P. *Building Evolutionary Architectures.* Architectural fitness functions.  
- OASIS. *Static Analysis Results Interchange Format (SARIF) Version 2.1.0.* The spec, including the `fixes` array for structured remediation.  
- Brandt, M. *Tree-sitter: An Incremental Parsing System for Programming Tools.* GitHub docs. The parsing substrate for custom structural audits and agent context distillation.  
- Microsoft. *Language Server Protocol specification.* The right substrate for mechanical refactoring operations (`textDocument/rename`, `textDocument/codeAction`).  
- Borg, M. & Tornhill, A. *Code for Machines, Not Just Humans: Quantifying AI-Friendliness with Code Health Metrics* (CodeScene, 2026). The empirical basis for the "unhealthy code \+ AI \= 30% defect multiplier" finding.  
- He, Y. et al. *The Impact of Cursor AI on Software Development.* MSR 2026\. Empirical study on complexity growth after AI tool adoption.  
- Liu, Y. et al. *Debt Behind the AI Boom.* 2026\. Large-scale empirical study of technical debt introduced by AI-authored commits.  
- Storey, M-A. et al. *From Technical Debt to Cognitive and Intent Debt.* arXiv:2603.22106. Expands the debt taxonomy to cover knowledge erosion and rationale loss — both newly urgent in the agent era.

