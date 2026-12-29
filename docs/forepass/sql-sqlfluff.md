<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 2fcfeeab-76fc-4889-9ac4-4e3c83e0bdf3
Created: 2026
-->

<!-- AGENT: User documentation for the SQLFluff SQL runner. -->

# SQL with SQLFluff

SQLFluff checks SQL. ForePass runs it for queries that do not do what they read as. An example is `WHERE deleted_at = NULL`, which is never true. Another is `LIMIT 1` with no `ORDER BY`, which returns an arbitrary row. These findings
are in category 19, "Logic correctness".

SQLFluff's other rules check layout, case, naming, and style. ForePass does
not run them. With every rule on, a noise run on 218 SQL files of one
repository gave 8,548 results. Most were layout and case rules, such as LT02
for indentation, with 4,357.

## The image

ForePass runs the official image, `sqlfluff/sqlfluff` version 4.6.0, pinned by
its digest in `tools.lock`. The digest covers both amd64 and arm64. SQLFluff
is MIT, so it is class A. Version 4.6.0 was released on 3 December 2026. A
scan never pulls an image, so pull it once yourself:

```bash
docker pull sqlfluff/sqlfluff@sha256:1b2922dfbca4b62ab7a560af69e9691abb2c120edd2832d724370bae18451dfa
```

## Which files it checks

The runner checks each file in the scan scope whose name ends in `.sql`, in
any case. It copies them to a scratch folder in the run and scans the copy, so
it can apply the settings below. The copy is removed after the scan. A file
over 2 MB is not checked, and the runner's message in `summary.md` counts it.
A target with no SQL file skips the runner.

A part of a file that SQLFluff cannot parse, such as a statement that the
dialect does not know, is not a finding. SQLFluff checks the rest of the file,
and the runner's message counts such files.

## The rules

Each rule was listed from the pinned image, and kept after the noise run.

| Rule | Defect | Level |
|---|---|---|
| AL04 | A table alias used twice in one clause | Error |
| AM07 | A `UNION` of queries with different numbers of columns | Error |
| AM08 | A join with no condition, which is a cross join | Warning |
| AM09 | `LIMIT` or `OFFSET` with no `ORDER BY`, so the rows are not stable | Warning |
| CV05 | `= NULL` or `<> NULL`, which is never true | Error |
| RF07 | A column alias used inside its own `OVER` clause, where it names a different column | Error |
| ST10 | A redundant constant expression, such as `a.col = a.col` | Warning |
| ST11 | A joined table that the query never uses | Warning |
| AM01 | `DISTINCT` together with `GROUP BY`, which is redundant | Note, category 6 |
| ST03 | A common table expression that the query never uses | Note, category 6 |

A finding's rule takes the form `sqlfluff.AM09`. RF07 is off in SQLFluff by
default, and ForePass enables it.

The noise run omitted three rules that the research had listed. RF01, a
reference to a table that is not in `FROM`, flagged a valid correlated
subquery. AL08, a column alias used twice, flagged `INSERT ... SELECT a.id,
b.id`. ST08 flagged `count(DISTINCT (a, b))`. None of them found a defect.

## The dialect

SQLFluff needs to know the SQL dialect. A folder's own SQLFluff settings name
it, as the next section describes. A folder whose settings name none uses the
setting `sql_dialect`, which is `postgres` by default:

```toml
sql_dialect = "mysql"
```

A file can also name its dialect with `-- sqlfluff:dialect:tsql`, which applies.

## The SQLFluff settings of a target

SQLFluff reads its settings from `.sqlfluff`, `setup.cfg`, `tox.ini`,
`pep8.ini`, or `pyproject.toml` in each folder, and the nearer folder wins.
ForePass writes a copy of each such file beside the copied SQL, with only:

- `dialect`.
- The `placeholder` templater, with a `param_style` that SQLFluff knows, such
  as `colon` for `:name`, and the value of each named parameter. SQLFluff takes the templater only from the folder where it runs. So ForePass takes it only from the target root's settings, as SQLFluff does when you run it there. A
  custom `param_regex` is dropped, because one that does not compile stops
  SQLFluff.

It drops `rules`, `exclude_rules`, and `ignore`, because each one hides
findings. Such a file is a note of rule `forepass.suppression-file`. It also
drops the `jinja` and `python` templaters, because they run template code
from the target. ForePass reads SQL as it is written. A file with Jinja in it
then has parts that SQLFluff cannot parse.

A `.sqlfluffignore` file is not copied, so it hides nothing. It is a note of
the same rule. If SQLFluff still rejects the kept settings, the runner scans
again with the ForePass defaults alone, and its message says so.

## Suppression comments

SQLFluff honors `-- noqa`, `-- noqa: AM09`, and `-- noqa: disable=AM09` on a
line, and a directive in a file, such as `-- sqlfluff:exclude_rules:AM09`. A
directive can set nearly any setting: `-- sqlfluff:disable_noqa:False` turns
`noqa` back on, and `-- sqlfluff:large_file_skip_char_limit:1` skips the whole
file. The setting `inline_suppressions` decides whether they apply. The
default, `always`, honors them. The modes `forepass` and `never` run SQLFluff
with `--disable-noqa`, and remove each directive but `dialect` from the copy.
In every mode, each `noqa` comment and each directive but `dialect` is a
finding of rule `forepass.suppression-comment`.

SQLFluff has no place for a reason. A `noqa` comment with any words after its
rule codes is one that SQLFluff does not apply. To give a reason, use the
ForePass comment, or the [accepted-risk register](accepted-risks.md).

## Run it

```bash
forepass code <FOLDER>
```

SQLFluff is part of the code track. Suppress a noisy rule in
`forepass.toml`, or accept a finding in the
[accepted-risk register](accepted-risks.md).
