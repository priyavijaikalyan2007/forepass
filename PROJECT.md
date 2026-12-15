<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-FileCopyrightText: 2026 Outcrop Inc, WA, USA. Priya & Vijai Kalyan.
SPDX-License-Identifier: GPL-3.0-or-later
Repository: ForePass
File GUID: 5fd3b67d-e59c-45c3-99c7-84192bea6b8b
Created: 2026
-->

<!-- AGENT: Project facts, verified commands, architecture, and release process. -->

# ForePass project facts

| Fact | Value |
| --- | --- |
| Project | ForePass |
| Owner | Outcrop Inc, WA, USA. Priya & Vijai Kalyan. |
| Repository | https://github.com/priyavijaikalyan2007/forepass |
| Purpose | Project to wrap security, quality and reliability tools and run them against an existing repository, service or cloud. |
| Intended users | SaaS developers. |
| User problem | Wraps many valuable security, reliability and quality tools, much of it open source and executes them systematically against a code base with baselining and reporting. |
| Expected value | Identify many low/medium level security, reliability and quality issues before engaging professional pen testing, compliance or auditing companies. |
| Initial scope | Fetch and execute specified tools. |
| Success criteria | Identifies low/medium level, common security, reliability and quality issues for coding agent outputs. |
| Constraints and exclusions | Only identifies issues identifiable through the tools this wrapper uses. A pass does not imply the codebase, deployment or cloud configuration being tested is totally secure against attackers. Does not perform DDoS testing, instead finding issues that would make such attacks cheap. |
| Build and test commands | `./build.sh` installs the package into `.venv`. `./build.sh images` builds the self-built tool images. `./test.sh` runs pytest, and `./test.sh scripts` runs the BATS script tests in the test image. `./run.sh` starts `forepass`. `./package.sh` builds `dist/`. `./clean.sh` removes generated output. Verified on a fresh clone on 15 December 2026 |
| Architecture | One Python package, `src/tool/forepass/`, holds the code. It has the command line (`cli.py`), the configuration and container core (`core/`), and one runner for each tool (`runners/`). The tracks are in `tracks/`, the normalizer in `normalizer/`, and the report writers in `reports/`. Each tool runs in a container. The self-built images are under `containers/<tool>/`, and the ForePass Opengrep rules are under `rules/opengrep/` |
| Source locations | Recorded in the component profile linked below |
| Database migration ownership | None. ForePass has no database |
| Component and cross-component tests | `src/tool/tests/` holds the pytest suite, which `./test.sh` runs. `test/scripts/` holds the BATS tests for the root scripts, which `./test.sh scripts` runs |
| Source and generated output mapping | `pyproject.toml` builds the `forepass` package from `src/tool/` into `dist/` as a wheel and a source archive. `.venv/`, `dist/`, `build/`, `*.egg-info/`, and `__pycache__/` are generated and ignored. A scan writes only to its output folder |
| Deployment | No release yet. The proposed first channel is a wheel attached to a GitHub release, which a user installs with pipx. Only a release pipeline publishes, under the rules in the brief. PyPI waits until those rules are met and the name `forepass` or `outcrop-forepass` is settled |

Component selections are in [PROJECT_PROFILE.md](<PROJECT_PROFILE.md>).
Local refinements are in [ADDITIONAL.md](<ADDITIONAL.md>).
Licensing choices and attribution scope are recorded in the root LICENSE and THIRD_PARTY_NOTICES.md.

Setup completion record: SETUP.md. The root operation scripts were verified on 15 December 2026.
