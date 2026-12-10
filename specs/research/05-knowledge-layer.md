<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 221df2b1-9f4b-4a5b-ad99-2de0e797b0a3
Created: 2026
-->

<!-- AGENT: Research step 5 output. Studies the map pre-pass: graphify and the marker index on copies of two repositories, with coverage, speed, accuracy, and a test that links step 4 findings to entry points. It also compares everystate with TLC. The sample application and theme are samples. The conclusions must hold for any target. -->

# ForePass research step 5: the map pre-pass

- Status: Draft 1, accepted on 9 December 2026, with the proposed answers to Q1 to Q4
- Date: 9 December 2026
- Research step: 5 of 8. The user changed its scope on 9 December 2026, from a comparison of knowledge layer candidates to a study of the map pre-pass
- Inputs: the design brief, Draft 3, `specs/research/04-verification-and-fuzz.md`, Draft 1, and the status record's section "Codebase understanding"
- Targets: read-only copies of the sample application and `theme`, each at a fixed commit. ForePass changed no file in either repository
- Next step: research step 6, `06-live-and-cloud.md`. It starts after the user accepts this document

## Summary

The map pre-pass builds a static map of the target before the checks run. The link stage then places each finding in that map. This step tested whether the candidate tools can do that.

| Question | Answer |
|---|---|
| Can graphify map C# and TypeScript? | Yes. It mapped every C#, shell, and Python file, and all but two TypeScript files, in 15 and 28 seconds |
| Is the graph accurate? | 6 of 6 sampled call edges that graphify read directly were right. 5 of 6 inferred call edges were right |
| Can the map link findings to entry points? | Yes for the parser defects, which it traced to the search endpoints. The ordering gap shows the limit: the graph reports a path that a runtime condition closes |
| What does the marker index add? | Full-text search, and named components and entry points where the target has markers. It has no graph |
| Does everystate agree with TLC? | Yes. Same verdicts, same traces, and the same state counts on the full search |

Four results change the design:

1. Static reachability is an upper bound. The graph cannot see a runtime condition, such as a mode flag. "Reachable" must carry the confidence of the weakest edge on the path, and it never proves that a finding is exploitable.
2. graphify picks an LLM backend by itself when it finds a provider key in its environment. ForePass must control that choice. By default it sets `GRAPHIFY_BACKEND=none` and passes no keys. The user decided on 10 December 2026 that the user may turn on a tool's LLM backend in the configuration.
3. Entry points need ForePass's own detection. graphify finds code, not routes. Framework knowledge from step 2 names the entry points, such as ASP.NET controller actions. Markers help where they exist.
4. everystate can replace the Java runner for TLA+. It needs no Java, runs offline, and matched TLC on this model. It is four weeks old, so TLC stays as a cross-check in the fixture corpus.

## Method

The user approved these items on 9 December 2026:

| Item | Version | Provenance | Use |
|---|---|---|---|
| `python:3.13-slim` | `sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`, built 24 November 2026 | Docker build attestations | graphify and the marker index |
| graphifyy | 0.9.124, 30 November 2026 | PyPI attestation from `Graphify-Labs/graphify`, workflow `publish.yml` | The code graph |
| everystate | 0.4.6, 1 December 2026 | npm attestation | The TLA+ model checker |
| The marker index | `scripts/repo-index.py` in this repository | Our own code | Full-text and marker search |

graphify was installed in a virtual environment with `pip install --only-binary=:all: --uploaded-prior-to 2026-12-02T00:00:00Z`. Binary wheels run no build scripts. The date limit applies the seven-day rule to every dependency, not only to graphify. The install has 31 packages: graphify, about 25 tree-sitter grammars, networkx, numpy, RapidFuzz, and PyYAML. `05-experiments/graphify-freeze.txt` records each version, and `05-experiments/run.sh` repeats the installs and the maps.

everystate was installed with `npm install --ignore-scripts`. It has no dependencies and no install scripts.

Every run used the rules of step 4. Each container ran as a user that is not root, with no added privileges, a read-only root file system, and a read-only target. Only the installs had network access. graphify ran with `GRAPHIFY_BACKEND=none` and wrote to an output folder through `GRAPHIFY_OUT`. The marker index wrote its database through `_REPO_INDEX_DIR`.

The shell clock shows under 5 minutes from the user's approval to the last measurement. Writing this document took longer.

## graphify

### Coverage

| Kind of file | The sample application, mapped | theme, mapped |
|---|---|---|
| C# | 773 of 773 | 3 of 3 |
| TypeScript | 387 of 387 | 752 of 754 |
| JavaScript | 16 of 16 | 84 of 161 |
| Shell | 41 of 41 | 14 of 14 |
| Python | 15 of 15 | 11 of 11 |
| SQL | 0 of 237 | none |
| HTML, CSS, SCSS | 0 of 54 | 0 of 545 |

The 77 JavaScript files that graphify skipped in theme are all vendored libraries in `cdn/lib-retained/`. In the sample application, graphify warned that one TypeScript file had a syntax error and extracted it only in part. graphify skipped them by itself. That is the behavior that step 4 asked for.

SQL needs graphify's optional SQL grammar, which this step did not install. graphify builds no nodes for markup or style files.

### Speed and size

| Target | Time | Nodes | Edges | `graph.json` |
|---|---|---|---|---|
| The sample application | 15 seconds | 22,098 | 74,516 | 38 MB |
| theme | 28 seconds | 24,793 | 51,867 | 23 MB |

Every edge has a relation and a confidence. In the sample application, 64,894 edges are "EXTRACTED", read directly from the source, and 9,622 are "INFERRED", derived by resolution. The most common relations are `calls`, `references`, `method`, `contains`, and `imports`.

### Accuracy

The agent sampled 6 `calls` edges of each confidence from the sample application with a fixed seed, and read the source line of each.

| Confidence | Right | Wrong |
|---|---|---|
| EXTRACTED | 6 | 0 |
| INFERRED | 5 | 1 |

The wrong edge resolved `this.graph.zoomToFit()` to the caller's own method of the same name, not to the method on the `graph` object.

### Linking findings to entry points

The agent walked the graph backwards from each finding of step 4, over `calls`, `indirect_call`, and `dispatches_to` edges. It stopped at controllers, drainers, and `Program.cs` in production code.

| Finding | Start | Entry points reached | Matches step 4? |
|---|---|---|---|
| The parser defects | The parser's entry method | The two search actions of a controller, through a search service and a query compiler | Yes. Step 4 found by hand that search reaches the parser |
| The ordering gap | The queue's ordered drain method | A jobs controller's drain action, through a drain coordinator and a leased drainer | No. The path exists in the code, but the drainer takes it only when its mode is "ordered", and no production drainer used that mode |

The ordering-gap path also depends on inferred edges, through a queue interface. A report must show that: "reachable through an inferred edge" is weaker than "reachable through extracted edges".

## The marker index

The marker index of the instructions template is a full-text index of files. It stores each file's path, language, checksum, content, and markers. It has no graph of calls or imports.

| Target | Files | Files with markers | `⚓` components | `[[ ]]` links | `@entrypoint` | Time | Size |
|---|---|---|---|---|---|---|---|
| The sample application | 2,406 | 780 | 537 | 720 | 33 | 3 seconds | 50 MB |
| theme | 1,415 | 853 | 536 | 654 | 162 | 1.5 seconds | 40 MB |

On a target from the template, markers name components and entry points that a call graph cannot infer. On another target, the index is only full-text search. It writes outside the target through `_REPO_INDEX_DIR`, as ForePass needs.

The index stores the full content of each file. A ForePass run writes it to `.forepass/history`, so the output folder holds a copy of the code. The report must say so.

## everystate and TLC

everystate ran on the three configurations of `04-experiments/tla/OrderedDrain.tla`, with no network.

| Configuration | TLC v1.7.4 | everystate 0.4.6 |
|---|---|---|
| Two drainers | Violated after 7 states | Violated after 7 states |
| One drainer | Violated after 8 states. 34 states generated, 23 distinct | Violated after 8 states. 34 states generated, 23 distinct |
| Two drainers, with the candidate fix | No error. 46,809 states generated, 12,367 distinct, depth 43 | No error. 46,809 states generated, 12,367 distinct, depth 43 |

With two drainers, the counts at the violation differ: 75 distinct states in TLC and 35 in everystate. TLC used 18 workers and everystate used 1. The order of a parallel search changes where it stops. Both runs took under a second.

everystate prints TLC's output format and exit codes, so a ForePass parser for TLC output reads both.

## Effects on ForePass

| # | Effect | Where it goes |
|---|---|---|
| M1 | graphify builds the code graph of the pre-pass. By default it reads code only, with `GRAPHIFY_BACKEND=none` and no provider keys in its container. The user may turn on its LLM backend, as for any tool with one | Draft 4, sections "Repository knowledge layer" and "Solution overview" |
| M2 | Reachability has three values: through extracted edges, only through inferred edges, and not found. None of them hides a finding | Draft 4, the link stage |
| M3 | ForePass detects entry points itself, from the framework knowledge of step 2, and adds `@entrypoint` markers where the target has them | Draft 4, the map pre-pass |
| M4 | The marker index is an optional layer for full-text search and named components. It needs no markers to run | Draft 4, section "Repository knowledge layer" |
| M5 | Install Python tools with `--only-binary=:all:` and `--uploaded-prior-to`, so the seven-day rule covers every dependency and no build script runs | Draft 4, section "Rules for the tool supply chain", and `tools.lock` |
| M6 | everystate is the default TLA+ checker, and the fixture corpus checks it against TLC on each upgrade | Draft 4, section "Position on formal methods" |
| M7 | The output folder can hold large files: 38 MB of graph and 50 MB of index for a repository of 2,400 files. The report states the size | Draft 4, section "Report outputs" |

## Questions for the user

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Do you accept graphify as the source of the code graph, under effect M1? | Yes |
| Q2 | Should the pre-pass also map SQL, with graphify's optional SQL grammar? | Yes. Step 8 tests it, because SQL is a tier 1 language |
| Q3 | Do you accept everystate as the default TLA+ checker, with TLC as a cross-check? | Yes |
| Q4 | Is it acceptable that the marker index copies the target's code into `.forepass/history`? | Yes, with a note in the report. It is optional |

## Answers on 9 December 2026

The user replied "continue". The agent took this as acceptance of step 5 with the proposed answers: graphify is the source of the code graph under M1, step 8 tests the SQL grammar, everystate is the default TLA+ checker with TLC as a cross-check, and the optional marker index may copy code into `.forepass/history` with a note in the report.

### Comment on 10 December 2026

The user commented on the second design result: "if a tool supports such a capability, we should support that as a passthrough and not impose on our end that they cannot use a LLM. Upto the user to decide this via configuration."

The comment applies to every tool with an LLM capability, not only to graphify. The agent proposes these rules for the user to confirm:

- The target configuration has a setting for each such tool. It names the provider, the model, and the environment variable that holds the key.
- ForePass passes that key, and only that key, into the tool's container. A key for one tool never reaches another tool.
- A hosted provider needs network access. The same setting turns on the tool's network access, under the rule of 9 December 2026.
- The default is off. A run with no setting stays static, as the user prefers.
- The report states which tools used an LLM, with the provider and the model. Findings that depend on LLM output carry that label.

## Sources

- graphify: https://github.com/Graphify-Labs/graphify, and the package `graphifyy` on PyPI
- everystate: https://github.com/mattzcarey/everystate, and the package `everystate` on npm
- The marker index: `scripts/repo-index.py` and `instructions/REPO_INDEX.md` in this repository

<!-- monoleaf:reading-data:start -->
## Monoleaf reading notes

Auto-generated by Monoleaf. Each export replaces this section.

### Annotation 1 (yellow)

**Section:** ForePass research step 5: the map pre\-pass › Summary

**Source lines:** 35–39

**Highlighted text:**

> graphify picks an LLM backend by itself when it finds a provider key in its environment\. ForePass must set GRAPHIFY\_BACKEND\=none and pass no keys to the container\.

**Comment:**

On this: if a tool supports such a capability, we should support that as a passthrough and not impose on our end that they cannot use a LLM\.   
  
Upto the user to decide this via configuration\.

<!-- monoleaf:reading-data:end -->
