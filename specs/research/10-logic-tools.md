<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 99ffb5a8-8e89-47c0-a719-9f4eb1afdde4
Created: 2026
-->

<!-- AGENT: Research for taxonomy row T19-01 in shell, SQL, Dockerfiles, and CI workflows. It adds to research step 3, 03-tool-survey.md, and closes the open questions of issues #428 and #429. -->

# Logic rules for shell, SQL, Dockerfiles, and CI workflows

- Status: Draft 1, for the user to decide
- Date: 16 December 2026
- Inputs: `03-tool-survey.md`, `04-verification-and-fuzz.md`, `02-languages.md`, and gap G12 in `08-coverage-and-gaps.md`
- Issues: #420, #428, and #429

## Summary

Gap G12 holds for four kinds of tier 1 file: shell scripts, SQL, Dockerfiles,
and CI workflows. This document finds a tool with logic rules for each one.

1. Shell, Dockerfiles, and CI workflows need no new tool. Step 3 selected
   ShellCheck, hadolint, and actionlint, and step 4 ran each one on the user's
   repositories. Each has logic checks beside its other checks.
2. SQL needs a tool that step 3 did not survey. Squawk, which step 3 selected,
   checks migrations for safety, and it has no logic rule.
3. Each tool needs an image. The user chose each one, as the section
   "Decisions" records.

## Method

On 16 December 2026, this step read each candidate's repository with `gh`: the
license, the latest releases, the date of the last push, and the files that
build and publish an image. It read each rule list from the source at the
release that ForePass would pin. It counted the SQL in the sample application: 245 SQL files,
of which 25 define a PL/pgSQL function.

A rule list from the source is a research input. The Task that adds a tool
lists the rules again from the pinned image, as #425, #426, and #427 did.

## Shell scripts: ShellCheck (#428)

| Field | Value |
|---|---|
| License, class | GPL-3.0, A |
| Latest release | v0.12.0, 3 December 2026. It meets the seven-day rule |
| Local image | `koalaman/shellcheck@sha256:61862eba…`, version 0.11.0, pulled for step 4 |
| Noise in step 4 | 29 findings, 13 true. All 4 false findings were at the level "info". Each error and warning was true |

This step first scanned ShellCheck's source at v0.12.0 and found 283 checks
in its analyzer. That scan missed each check whose message is not on the same
line as its level. The build of #428 scanned the source again, on 17 December
2026, and found 323 checks in the analyzer, codes SC2000 to SC2341. 238 of
them can be an error or a warning. The parser adds its own errors and
warnings, codes SC1000 to SC1146, and the portability checks for `sh` add
codes SC3000 and above.

This step first read about 70 of the errors and warnings as logic defects. The
build of #428 read each one again and put 197 in category 19: 185 analyzer
checks and 12 parser checks. `docs/forepass/shell-shellcheck.md` describes
them. Examples:

| Code | Defect |
|---|---|
| SC2050, SC2078, SC2194 | A test that is constant, often a missing `$` |
| SC2056, SC2252 | `||` where `&&` was meant, so the test is always true |
| SC2066, SC2043 | A loop that runs only once |
| SC2193, SC2195, SC2222 | A comparison or a `case` pattern that can never match |
| SC2159 | `[ 0 ]`, which is true |
| SC2165, SC2167 | A nested loop that overrides the index of its parent |
| SC2106 | `exit` that leaves only a subshell |
| SC2265, SC2266 | `&` or `|` where `&&` or `||` was meant |
| SC2283, SC2284 | An assignment or a comparison written as a command |

The other errors and warnings are about quoting, portability, and robustness.
They belong to category 2, in the new row T02-15. No ShellCheck check is in
category 1. Opengrep covers command injection, row T01-03.

Image options:

| Option | Source | Notes |
|---|---|---|
| S1 | The official image `koalaman/shellcheck:v0.12.0` on Docker Hub, pinned by digest | Published by the project's own workflow, `build.yml`. The image holds only the binary. It needs one pull |
| S2 | A self-built image: the release binary `shellcheck-v0.12.0.linux.<arch>.tar.xz` from GitHub, on the Python base that the Bandit image pins | No new base image. The release has no checksum file, so ForePass records the sha256 of each archive itself |
| S3 | The local image, version 0.11.0 | No pull. It is 16 months old, and it misses the checks added in v0.12.0 |

## Dockerfiles: hadolint

| Field | Value |
|---|---|
| License, class | GPL-3.0, A |
| Latest release | v2.16.1, 7 December 2026. It meets the seven-day rule |
| Local image | `hadolint/hadolint@sha256:27086352…`, version 2.14.0, pulled for step 4 |
| Noise in step 4 | 4 findings, each a matter of style |

hadolint has 73 rules of its own at v2.16.1, and it runs ShellCheck on each
`RUN` line, so the shell logic checks apply there too. Its logic rules:

| Rule | Defect |
|---|---|
| DL4003, DL4004 | More than one `CMD` or `ENTRYPOINT`. Only the last one applies |
| DL3012 | More than one `HEALTHCHECK` |
| DL4006 | A `RUN` with a pipe and no `pipefail`, so a failure before the pipe is lost |
| DL3022, DL3023, DL3024 | `COPY --from` that names no earlier stage or its own stage, and a stage name used twice |
| DL3021 | `COPY` of several files to a destination that is not a folder |
| DL3044 | An `ENV` that refers to a variable that the same statement defines |
| DL3043 | `ONBUILD` that triggers `FROM`, `ONBUILD`, or `MAINTAINER` |
| DL3061 | An instruction before the first `FROM` |
| DL3011 | A port outside 0 to 65535 |
| DL3000, DL3045 | A relative `WORKDIR`, or a `COPY` to a relative path with no `WORKDIR` |

The pinning rules, such as DL3008 for `apt-get` versions, belong to category 2,
row T02-13.

Image options:

| Option | Source | Notes |
|---|---|---|
| H1 | The official image `hadolint/hadolint:v2.16.1` on Docker Hub, or the same on `ghcr.io/hadolint/hadolint`, pinned by digest | Published by the project's release workflow. It needs one pull |
| H2 | A self-built image: the release binary `hadolint-linux-<arch>` from GitHub, checked against the release's `checksums.sha256`, on the Bandit base | No new base image |
| H3 | The local image, version 2.14.0 | No pull. It misses two minor releases |

## CI workflows: actionlint

| Field | Value |
|---|---|
| License, class | MIT, A |
| Latest release | v1.7.12, 30 March 2026 |
| Local image | `rhysd/actionlint@sha256:b1934ee5…`, version 1.7.12, pulled for step 4 |
| Noise in step 4 | No findings in 8 workflows |

actionlint checks a workflow's meaning, not only its syntax. Its logic checks,
from `docs/checks.md` at v1.7.12:

| Check | Defect |
|---|---|
| Constant conditions at `if:` | An `if:` that is always false, such as `if: false`, or always true, such as a block string that holds `${{ … }}` and so is never empty |
| Type checks in `${{ }}` and strict comparison types | A property that does not exist, or a comparison of two types that never match |
| Contextual typing of `steps`, `matrix`, and `needs` | An output or a matrix key that is not defined |
| Job dependencies | A `needs` cycle, or a job that is not defined |
| Matrix values, job and step ID uniqueness | A duplicate value or ID |
| Availability of contexts | A context used where it is not available |
| Glob and cron syntax | A filter or a schedule that cannot match as written |
| ShellCheck and pyflakes on `run:` | The shell and Python logic checks inside each step |

Script injection, hard-coded credentials, and permissions are security
checks. They belong to categories 1 and 2, beside zizmor.

Image options:

| Option | Source | Notes |
|---|---|---|
| A1 | The local image, `rhysd/actionlint` 1.7.12, the latest release | No pull. It holds ShellCheck from `koalaman/shellcheck-alpine:stable` and pyflakes from Alpine, both fixed when the image was built |
| A2 | A self-built image: the release binary, plus the ShellCheck that ForePass pins for #428, on the Bandit base | One ShellCheck version for every runner. pyflakes would come from a pinned wheel |

The build of #430 checked the README rule table of hadolint against its
source at v2.16.1. Both list the same 73 rules at the same levels. A target's
`.hadolint.yaml` can add checks, trusted registries and required labels, as
well as ignore rules. Under decision D36 (#436), ForePass applies the settings
that add checks and drops the ones that hide findings. hadolint rejects a whole
config with a label type that it does not know, so ForePass keeps only the
types in `readEitherLabelType` in `src/Hadolint/Rule.hs`: `email`, `hash`,
`text`, `rfc3339`, `semver`, `spdx`, and `url`.

The build of #431 found two facts that this step did not record. actionlint
reads `.github/actionlint.yaml` only when it finds a `.git` folder, and the
config can hold ignore patterns beside the runner labels. The runner passes a
config of its own with only the labels and the variables. actionlint also
turns off seven ShellCheck checks on `run:` steps, which
`docs/forepass/ci-actionlint.md` lists.

## SQL (#429)

No tool that step 3 selected checks SQL for logic. The candidates:

| Tool | License, class | Latest release | Maintenance | Logic rules | Decision |
|---|---|---|---|---|---|
| SQLFluff | MIT, A | 4.6.0, 3 December 2026. 4.6.1 is from today | Active | About 12, below | Candidate |
| sqruff | Apache-2.0, A | v0.44.0, 30 October 2026 | Active | The same 12, ported from SQLFluff | Candidate |
| plpgsql_check | MIT style, A | v2.12.1, 8 December 2026 | Active | Checks the body of each PL/pgSQL function: an unknown column or table, a type that does not match, dead code, an unused variable, and a missing `RETURN` | Candidate, as a second step |
| Squawk | Apache-2.0, A | v2.75.0, 7 December 2026 | Active | None. It checks migration safety | Stays in category 17 |
| Postgres Language Server | MIT, A | 0.28.2, 14 October 2026 | Active | Its lint rules come from Squawk. Its type checks need a live database | Exclude |
| sqlcheck | Apache-2.0, A | v1.3, March 2022 | Inactive | Anti-patterns | Exclude |
| sql-lint | MIT, A | v1.0.1, May 2025 | Slow | MySQL first | Exclude |
| SQLGlot | MIT, A | Tag v30.40.0. It publishes no GitHub release | Active | None. It is a parser and a transpiler, not a linter | Exclude |

The logic rules of SQLFluff and sqruff:

| Rule | Defect |
|---|---|
| CV05 | `= NULL` or `<> NULL`, which is never true |
| AM07 | A `UNION` of queries with different numbers of columns |
| AM08 | An implicit cross join, often a missing join condition |
| AM09 | `LIMIT` or `OFFSET` with no `ORDER BY`, so the rows are not stable |
| RF01 | A reference to a table that is not in `FROM` |
| RF07 | A column alias used inside its own `OVER` clause |
| ST10 | A redundant constant expression, such as `WHERE 1 = 1 AND …` |
| ST11 | A joined table that the query never uses |
| AL04, AL08 | A table alias or a column alias used twice |
| AM01 | `DISTINCT` together with `GROUP BY` |
| ST03 | A common table expression that the query never uses |

Both tools parse the PostgreSQL dialect. Neither checks the body of a
PL/pgSQL function, which is a string to them. plpgsql_check does, but it runs
inside PostgreSQL. ForePass would start a database in a container, apply the
target's schema files in order, and call the check on each function. That runs
the target's SQL in a throwaway database. It needs the migration order, which
depends on the target's framework, and a PostgreSQL base image.

Image options:

| Option | Source | Notes |
|---|---|---|
| Q1 | SQLFluff 4.6.0, self-built from binary wheels on the Bandit base | No new base image. The same pattern as Bandit and Ruff |
| Q2 | SQLFluff 4.6.0, the official image `sqlfluff/sqlfluff` on Docker Hub, pinned by digest | Published by the project's workflow, `publish-sqlfluff-docker-image-to-dockerhub.yaml`. It needs one pull |
| Q3 | sqruff v0.44.0, the release binary checked against its `.sha256` file, on the Bandit base | Faster. Younger, so its PostgreSQL grammar may parse fewer files |
| Q4 | sqruff v0.44.0, the official image `ghcr.io/quarylabs/sqruff`, pinned by digest | Published by the project's release workflow. It needs one pull |
| Q5 | plpgsql_check, self-built on the official `postgres` image with the PGDG package | Covers the 25 function files. It needs a new base image and a step that applies the schema |

Neither SQLFluff nor sqruff has run on the user's SQL. The first step of #429,
after the choice, is a noise run on the 245 SQL files in the sample application, like step 4.

The noise run of #429, on 17 December 2026, used SQLFluff 4.6.0 with the
`postgres` dialect and the raw templater. With every rule on, it checked 218
files, because SQLFluff skips a file over 20,000 bytes by default, and gave
8,548 results. LT02, indentation, gave 4,357 of them, and the layout, case, and
alias style rules most of the rest. Of the 12 logic rules above, three fired.
AM09 gave 29 results, and each one read was a real defect, such as
`COALESCE(created_by, (SELECT id FROM users LIMIT 1))`, which records an
arbitrary user. AM01 gave one, a redundant `DISTINCT`. RF01 gave one, a false
result on a correlated subquery in an `ON` clause, and AL08 flagged
`INSERT ... SELECT a.id, b.id`, where the column names do not matter. ST08,
not in the list, flagged `count(DISTINCT (a, b))`, also false. So the runner
keeps AL04, AM07, AM08, AM09, CV05, RF07, ST10, and ST11 in category 19, AM01
and ST03 as notes in category 6, and leaves out RF01, AL08, and ST08. RF07 is
off in SQLFluff by default and needs `force_enable`. With the byte limit off,
the runner checked all 245 files and gave the same 29 AM09 results and one
AM01 note.

### PL/pgSQL: plpgsql_check (#432)

PGDG publishes `postgresql-<16|17|18>-plpgsql-check` 2.12.1 for Debian 12 and
13, the bases of the official `postgres` images. The user's database runs on
`pgvector/pgvector:pg17`, which is built on that image, with Debian 12 and
PostgreSQL 17.11. So one Dockerfile adds the signed package to any such image.

The first run, on 17 December 2026, used the user's schema script in the sample application
through `sql_schema_command`. It checked 24 functions, and the whole code track
took 40 seconds. The script
stopped at a migration that needs seed data, so the schema was partial, and
the runner said so. An order file of the baseline and the 91 later migrations
reached 33 functions. Two results were real defects:

- `user_has_tenant_access` sets `search_path` to an empty value, then names
  `users` and `tenant_memberships` without a schema, so it fails each time
  it runs. A call in a throwaway database built from the baseline failed with
  `relation "users" does not exist`.
- `audit_logs_prevent_mutation` is a trigger function that no trigger uses,
  since a later migration dropped its table.

Two kinds of result were false, and each is a known limit of plpgsql_check.
A function that creates a temporary table cannot have it checked, which gave
9 results in one function. A trigger function on two tables chose its branch
by `TG_TABLE_NAME`, and the check against one table reported the other
table's branch. The runner now checks a trigger function against each table,
and makes each such result a note that says why.

## Compose files

The tier table in `02-languages.md` lists `compose.yaml` and
`docker-compose.yml` in the Dockerfiles row. hadolint does not read them. Of
the user's repositories, only `rapid` holds one, a vendored copy in
`local/tools/bats-core`, so the evidence below comes from planted files.

`docker compose config`, from Docker Compose v5.5.0 on this machine, found
each of these, with exit code 1:

- A `depends_on` entry that names no service.
- A misspelled key, such as `enviroment`, which Compose would otherwise reject at start.
- A key given twice in one mapping.
- A network that no top-level `networks` entry declares.
- Two services with the same `container_name`.
- A value of the wrong type, such as `interval: 10` in a health check.
- A variable with no value and no default, such as `${TAG}`, as a warning.

It stops at the first error of a file, so one run reports one error a file.
A missing `env_file`, which is often ignored by git, also fails the run.
`--no-env-resolution` turns that off. It does not find two services that
publish the same host port, which fails when the second one starts.

| # | Option | Notes |
|---|---|---|
| C1 | Docker Compose v5.8.1, `docker compose config --quiet --no-env-resolution`, self-built from the release binary, checked against its `.sha256` file | Apache-2.0, class A. Released on 27 November 2026. It is the reference parser, so it finds what Compose itself rejects |
| C2 | dclint 3.1.0, the official image `zavoloklom/dclint`, pinned by digest | MIT, class A. Released on 24 July 2025. The last change other than CI was in 2025. One logic rule that C1 lacks, `no-duplicate-exported-ports`. `no-build-and-image` is a style choice, since Compose allows both. The rest are order and quoting rules |
| C3 | A ForePass check of the normalized model that C1 prints with `--format json`: two services that publish the same host port and interface | No new tool. It covers the one logic gap of C1 |
| K1 | KICS v2.2.3, the official image `checkmarx/kics`, pinned by digest, its 21 Docker Compose queries | Apache-2.0, class A. Released on 4 December 2026. Security posture, such as a privileged container or a mounted Docker socket, not logic. No taxonomy row held such checks, so rows T02-17, T08-13, and T16-11 were added |

Markdown is in tier 1 for the documentation rows, such as T10-07. A
Markdown file holds no program logic, so row T19-01 does not apply to it. The
user decided this on 17 December 2026.

## Template files (#443)

The tier table in `02-languages.md` lists template files as sources of tier 1
languages: Razor for C#, Nunjucks, Handlebars, and EJS for JavaScript, and
Jinja for Python. ESLint and Ruff do not read them. The user's repositories
hold five `.njk` files in `blog` and one Jinja template, the same file in
`instructions`, `forepass`, and `workspace`. None holds Razor, Handlebars, or
EJS, so the evidence below comes from planted files. The research ran on 18
December 2026.

A template defect shows when the page renders, not when the code builds. The
planted files held an unclosed block, two crossed blocks, `=` in place of `==`,
an unknown filter, an unclosed `{{ }}`, a reversed `}%`, and a block name used
twice. Each tool ran offline in a container, as a user that is not root.

| Tool | What it found | What it missed |
|---|---|---|
| Jinja 3.1.6, `Environment().compile` | Each syntax error, the crossed blocks, a duplicate block, and an unknown filter, each at its line. It compiles and never renders, so no template code runs | An unknown test, such as `is evenn`, and an unknown filter or test inside an `if`, which Jinja checks only at render. The shipped check reads each name from the parsed tree, so it finds them |
| Nunjucks 3.2.4, `compiler.compile` | Each syntax error and the crossed blocks | An unknown filter, which Nunjucks checks only at render |
| Handlebars 4.7.10, `precompile` | An unclosed block, crossed blocks, and an unclosed `{{ }}` | Nothing that was planted |
| ejs-lint 2.0.1 | An unclosed `if` and a broken expression in the embedded JavaScript | A logic defect in the JavaScript, such as `a == a` |
| djLint 1.54.8, its template rules | An unclosed block (T038), an unclosed tag (T039), a reversed `}%` (T034), and a duplicate block (T043), in Jinja, Nunjucks, and Handlebars. Also four defects that no parser finds: content outside a block in a child template (T042), a template tag in an HTML comment, which still runs (T045), an empty include name (T040), and `extends` after other content (T041) | `=` in place of `==`, and an unknown filter |
| j2lint 1.3.0 | The Jinja syntax errors, through Jinja's own parser, and style rules | The duplicate block and the unknown filter |
| ember-template-lint 7.9.4 | The Handlebars parse errors, through the same parser | It is built for Ember. Its rule `no-implicit-this` flagged the valid file |

djLint's template rules split into defects, T027, T034, and T038 to T045, and
style, T001, T002, T003, T028, and T032. Its HTML rules, such as H021 for an
inline style, are style too.

The real templates gave no defect. Jinja compiled the report template, and
Nunjucks compiled the five blog templates. djLint found only H021, a style rule.

A parser does not know the tags and filters that an application adds. Jinja and
Nunjucks each stopped at `{% image %}`, an Eleventy shortcode, and at
`{% trans %}`, a tag of Jinja's i18n extension. Jinja also rejects an unknown
filter. djLint reported neither.

Razor needs no new tool. The .NET SDK compiles `.razor` and `.cshtml` files at
build time. In an offline build of a planted project, the .NET runner reported
`CS1718`, a comparison of a variable with itself, at line 3 of `Counter.razor`,
in category 19. The build also reported `RZ1027` and `CS0029` at their Razor
lines. The runner drops plain compiler errors by design, because a compile
error already fails the user's own build. One gap showed: when a project fails
to build but others give findings, the run message does not say so.

| # | Option | Notes |
|---|---|---|
| T1 | A ForePass check with Jinja 3.1.6 that compiles each `.j2` and `.jinja` file | BSD-3-Clause, class A. Released on 5 March 2025. It is the reference parser |
| T2 | A ForePass check with Nunjucks 3.2.4 that compiles each `.njk` file | BSD-2-Clause, class A. Released on 13 April 2023. The repository had commits in October 2026. Eleventy uses this version |
| T3 | A ForePass check with Handlebars 4.7.10 that precompiles each `.hbs` file | MIT, class A. Released on 5 October 2026 |
| T4 | ejs-lint 2.0.1 for each `.ejs` file | MIT, class A. Released on 6 November 2024. The repository had commits in December 2026 |
| T5 | djLint 1.54.8, its template defect rules only, for Jinja, Nunjucks, and Handlebars | GPL-3.0-or-later, which the Open Source Initiative approves, so class A. Released on 8 December 2026. Version 1.54.9 is newer than seven days. It has no official image, so ForePass builds one |
| T6 | j2lint 1.3.0 | MIT, class A. Released on 30 July 2026. Of its 10 rules, only `jinja-syntax-error` finds defects, and it runs Jinja's own parser, as T1 does. The other 9 are style, such as spacing, indentation, and lower-case names |
| T7 | ember-template-lint 7.9.4 | MIT. It is for Ember templates and flags valid plain Handlebars. Not proposed |

T1 and T5 come from different projects and find different defects, so both run
per decision D40. The same holds for T2, T3, and T5. T2, T3, and T4 share one
self-built Node image. T1 and T5 each have their own Python image, so each can
move to a new version alone.

The checks shipped on 18 December 2026, with three images: `forepass/jinja`,
`forepass/template-js` for T2, T3, and T4, and `forepass/djlint`. Building them
showed three things the trials did not:

- djLint 1.54.8 has a Python interface, and `load_config(python_rules=False)`
  never loads a custom rule's module. A target's `.djlint_rules.yaml` named a
  module that would exit, and the run went on with the pattern rule beside it.
- ejs-lint checks JavaScript with `eval`, after a `throw` statement. JavaScript
  parses the whole text, then throws before any of it runs.
- A parser and djLint often report one defect at one line. The group
  `template-does-not-compile` of `SAME_ISSUE_RULES` merges them, per D40.

## Decisions

The user decided each question on 17 December 2026.

| # | Question | Decision |
|---|---|---|
| Q1 | Which ShellCheck image? | S2, the self-built image from the v0.12.0 release binary. The actionlint image uses the same ShellCheck. hadolint builds ShellCheck in as a library, so it keeps its own |
| Q2 | Does the ShellCheck runner bring its category 1 and 2 checks in the same step as its logic checks? | Yes. One runner reports each error and warning, and the category map sorts them |
| Q3 | Which hadolint image? | H1, the official image `hadolint/hadolint:v2.16.1`, pinned by digest |
| Q4 | Which actionlint image? | A2, self-built with the shared ShellCheck and pyflakes from a pinned wheel |
| Q5 | Which SQL tool and image? | Q2, the official SQLFluff 4.6.0 image, pinned by digest, after a noise run. SQLFluff and sqruff share one rule set. sqruff is younger, so its PostgreSQL grammar may parse fewer files |
| Q6 | When does plpgsql_check come in? | As its own Task under #429. #429 stays open until it ships |
| Q7 | Which PostgreSQL image does plpgsql_check run on? | The user names it in the setting `postgres_image`, so it matches the user's own database, such as `pgvector/pgvector:pg17`. `containers/plpgsql_check/build.sh` adds the PGDG package to it, pinned by its digest. Decided on 17 December 2026 |
| Q8 | How does the runner know the order of the schema files? | The user sets `sql_schema_order`, a file that lists them, or `sql_schema_command`, a command that builds the schema in the container. With neither, the runner skips. The documentation shows how to generate the list. Decided on 17 December 2026 |
| Q9 | Which Compose checkers run? | All four: C1, C3, C2, and K1. Where tools of different origin check the same issue, each runs its check, so another tool still reports the issue if one stops. The merged view of a run counts it once, per decision D40. Only a fork of a tool, which does the same thing, is left out. The dclint style rules stay off. Decided on 17 December 2026 |
| Q10 | Which template checkers run? | T1, T2, T3, T4, and T5: the Jinja, Nunjucks, and Handlebars parsers, ejs-lint, and djLint's template defect rules. Razor needs no new tool. j2lint, T6, is out of this work. Its one defect rule runs Jinja's own parser, as T1 does, and its other nine rules are style, which belong to the taste checks of category 12, Epic #55. Decided on 18 December 2026 |
| Q11 | How does a check treat a tag or filter that the application adds? | The settings `template_tags` and `template_filters` list the application's own names, which the check accepts. Each other unknown name is a warning under its own rule, so the user sees it and can add it. Decided on 18 December 2026 |

## Sources

- The GitHub repositories of each tool, read with `gh` on 16 December 2026
- ShellCheck source at v0.12.0: `src/ShellCheck/Analytics.hs`, `Checks/Commands.hs`, `Checks/ShellSupport.hs`, and `Checks/ControlFlow.hs`
- hadolint source at v2.16.1: `src/Hadolint/Rule/DL*.hs`
- actionlint at v1.7.12: `docs/checks.md` and `Dockerfile`
- SQLFluff at 4.6.0: `src/sqlfluff/rules/`
- sqruff at v0.44.0: `docs/reference/rules.md` and `docs/reference/dialects.md`
- Step 4 noise results: `specs/research/04-verification-and-fuzz.md`
