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

- Date of this record: 11 December 2026
- Phase: research complete. Draft 4 of the brief is written and waits on the owner review. No source code exists. The folder `src/` is empty.
- Design document: `specs/design-brief.md`, Draft 4, for review. It folds in the effects of research steps 1 to 9. Its table "Changes from Draft 3" lists each change
- Research step 9: `specs/research/09-apple-artifact-track.md`, accepted by the owner on 11 December 2026. The artifact track checks built packages for macOS, iOS, and iPadOS, and container images
- Research step 8: `specs/research/08-coverage-and-gaps.md`, accepted by the owner. The coverage matrix of the 18 categories and 11 gaps, with the lowest level named for each gap
- Research step 7: `specs/research/07-ai-exploration.md`, approved by the owner on 10 December 2026. AI exploration runs in a full lab VM, with Kimi K3.1 Pro and GLM-5.4. Strix is the working framework and found real findings. Shannon and ARTEX are tracked in issues #4 and #5
- Research step 6: `specs/research/06-live-and-cloud.md`, Draft 1, accepted by the owner on 10 December 2026, with effects L1 to L15. The experiment files are in `specs/research/06-experiments/`
- Research step 5: `specs/research/05-knowledge-layer.md`, Draft 1, accepted by the owner on 9 December 2026. The files are in `specs/research/05-experiments/`
- Research step 4: `specs/research/04-verification-and-fuzz.md`, Draft 1, accepted by the owner on 9 December 2026. The experiment files are in `specs/research/04-experiments/`
- Research step 3: `specs/research/03-tool-survey.md`, Draft 1, accepted by the owner on 9 December 2026
- Research step 2: `specs/research/02-languages.md`, Draft 1, accepted by the owner on 9 December 2026
- Research step 1: `specs/research/01-taxonomy.md`, Draft 3, accepted by the owner on 9 December 2026. It has 203 known issues in 18 categories, and it sorts 212 guide rules into 59 universal and 153 taste checks
- Repository commit: the work of the sessions of 10 November and 8 December 2026 is committed on `main`. Run `./scripts/repo-index.sh rebuild` after each commit. The command `build` refuses when an index exists

## Next action

All nine research steps are accepted. Draft 4 of the brief is written and waits on the owner review. Draft 4 folds in the effects of steps 1 to 9, which include the four tracks, the 18 categories, the renamed profiles `read-only` and `read-write`, the artifact track, the map pre-pass and the link stage, and decisions D17 to D22. The brief's table "Changes from Draft 3" lists each change. After the owner accepts Draft 4, implementation begins with the Python skeleton and the first runner, TruffleHog for secrets.

## Blocked items

| Item | Blocked by |
|---|---|
| All implementation work | The owner review of Draft 4 of the brief |

The research is complete. Draft 4 resolves open decision O3 and the Draft 3 contradictions. No open decision remains.

## Draft 4 of the brief

Draft 4 of the brief folds in the effects of research steps 1 to 9 and resolves the contradictions that Draft 3 left open. The brief's own table "Changes from Draft 3" lists each change, grouped by section. That table replaces the detailed change list that this status record held before Draft 4.

## Codebase understanding

On 9 December 2026 the owner asked for a look at four tools, and proposed "codebase understanding" as a third category. The owner then decided that codebase understanding is a pre-pass: a static map of the target that ForePass builds before the checks and uses to link findings. A visual, interactive report that shows how a finding's file or component relates to others comes later. The brief's table "Changes from Draft 3" records the decisions. The owner also suggested that the marker index of the instructions template could serve that category on its own. Facts read on 9 December 2026:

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
| 11 December 2026 | Research steps 7 to 9, and Draft 4 of the brief | Step 7 reached a working state: Strix found real findings against a staging copy of Knobby, and Shannon and ARTEX are tracked in issues #4 and #5. The owner accepted step 8, the coverage matrix of 18 categories and 11 gaps, and step 9, the artifact track for built packages, grounded in a real `CropPrint.app` run. The owner agreed to regroup the built container-image checks into the artifact track. Draft 4 of the brief folds in the effects of steps 1 to 9, resolves the Draft 3 contradictions, closes open decision O3, and adds decisions D17 to D22 |

The first design conversation took place outside this repository. `CONVERSATION.md` records only that it happened. The section "Decisions" in the design brief records its results.
