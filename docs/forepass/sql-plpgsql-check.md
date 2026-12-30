<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 5ffb9c47-6a98-4e9b-aa6d-817efcf1a785
Created: 2026
-->

<!-- AGENT: User documentation for the plpgsql_check runner for PL/pgSQL functions. -->

# PL/pgSQL functions with plpgsql_check

plpgsql_check checks the body of each PL/pgSQL function and procedure in a
PostgreSQL database. Other SQL tools, such as SQLFluff, read a function body
as a string, so they cannot see inside it. plpgsql_check finds:

- A table or a column that does not exist, such as a misspelled column name.
- A field that a trigger's `NEW` or `OLD` row does not have.
- A value of the wrong type, such as text assigned to an integer variable.
- A function that can reach its end without `RETURN`.
- Code that can never run.
- A variable or a parameter that the function never uses.
- A text value in `EXECUTE` that is not quoted, which allows SQL injection.

An unknown name, a missing field, a wrong type, and a missing `RETURN` are in
category 19, "Logic correctness". Code that can never run and an unused
variable or parameter are dead code, in category 6, so they are notes. SQL
injection is in category 1.

plpgsql_check works inside PostgreSQL, so it needs your schema in a database.
For each run, ForePass starts a new, empty database in a container, builds
your schema in it, checks each function, and stops. The database lives only
in the container's memory. ForePass never connects to your own database.

## Set it up

### 1. Choose the PostgreSQL image

Use the same PostgreSQL version and extensions as your database. If your
database uses an extension such as pgvector, a schema file with
`CREATE EXTENSION vector` fails on an image without it. Name the image in the
setting `postgres_image`. The default is `postgres:17`.

```toml
postgres_image = "pgvector/pgvector:pg17"
```

The image must come from the official `postgres` image, as most PostgreSQL
images do. ForePass never pulls an image. Pull it yourself first:

```bash
docker pull pgvector/pgvector:pg17
```

### 2. Build the plpgsql_check image

ForePass adds plpgsql_check to that image with a build script:

```bash
containers/plpgsql_check/build.sh pgvector/pgvector:pg17
```

The script builds from the exact image on your machine, by its digest, and
installs the package `postgresql-<version>-plpgsql-check` from the PostgreSQL
apt repository (PGDG). apt checks the package's signature with the key that
the base image holds. The build needs the network. The checks do not.

The build adds only that package, so the check runs your server's own version.
A PGDG build of plpgsql_check can need a newer PostgreSQL server than your
image holds. apt would then upgrade the server, so the build fails instead, and
names the version that the package needs. For example, plpgsql_check 2.12.1
for PostgreSQL 17 needs a server newer than 17.12. Pull a base image whose
server meets that need, and build again.

The image is tagged `forepass/plpgsql-check:2.12.1-<image ID>`, where the ID
is that of the base image. When you pull a new base image, build again.
plpgsql_check is MIT, so it is class A. Version 2.12.1 was released on
8 December 2026.

### 3. Tell ForePass how to build your schema

ForePass does not guess the order of your schema files, because it depends on
your migration tool. Set one of two settings in the target's own
`forepass.toml`. They are permissions, because they let ForePass run your SQL
and a command, so a global or per-folder file may not set them. With one, the
runner runs, even when no SQL file shows a PL/pgSQL function, since a command
can create one.

With neither, the runner skips and says so. A target with a PL/pgSQL function
then exits with status 4, since the check waits for the order. To disable
plpgsql_check and exit 0, set `plpgsql_check = false`. See
[Checks that wait for a setting](configuration.md#checks-that-wait-for-a-setting).

## The order file

The setting `sql_schema_order` names a file in the target that lists the
schema files, one per line, in the order to apply them:

```toml
sql_schema_order = "db/schema-order.txt"
```

```text
# Apply the schema in this order.
db/migrations/20260101_0001_tables.sql
db/migrations/20260102_0001_functions.sql
```

Each path is relative to the target root. A blank line and a line that starts
with `#` are skipped. psql applies each file, and stops a file at its first
error. A file that fails is a note of rule
`plpgsql_check.schema-file-failed`, at the line of the error. The run then
applies the next file.

Commit the order file, and update it with each new migration, or generate it
in a step before the run. Each command below writes the file from the target
root.

Your file names can sort in the order to apply them, such as with a date or a zero-padded number at the start. Then sort the names:

```bash
find db/migrations -name '*.sql' | sort > db/schema-order.txt
```

For migrations with an up file and a down file, such as `000001_init.up.sql`,
list only the up files:

```bash
find migrations -name '*.up.sql' | sort > db/schema-order.txt
```

When the numbers are not zero-padded, such as `V2__users.sql` and
`V10__late.sql`, sort them as versions:

```bash
find db/migrations -name 'V*__*.sql' | sort -V > db/schema-order.txt
```

A version sort puts `V1_1__patch.sql` before `V1__init.sql`, so check the
order when a version has more than one part.

Your migration tool can run migrations in code, such as an ORM does. Then use the tool to build a database. Dump its schema into one file, and list that file:

```bash
pg_dump --schema-only --no-owner --no-privileges --file=db/schema.sql "$DATABASE_URL"
echo db/schema.sql > db/schema-order.txt
```

A schema dump also works for any other tool, and it applies faster than a
long list of migrations.

## The schema command

The setting `sql_schema_command` is a shell command that builds the schema,
such as your own script:

```toml
sql_schema_command = "bash scripts/apply-schema.sh"
```

The command runs inside the container, in the target folder, which is read
only. Write a temporary file under `/tmp`. The container has `sh`, `bash`,
and `psql`, and the environment already names the database, so a plain `psql`
call reaches it:

| Variable | Value |
|---|---|
| `PGHOST` | The socket folder of the database |
| `PGUSER` | `postgres` |
| `PGDATABASE` | `forepass` |

A script that sets these variables only when they are empty, such as
`: "${PGHOST:=localhost}"`, works as it is. The command has 20 minutes. The
container stops itself after 1,700 seconds in all, so it never outlives the
run. When it exits with an error, the run checks the functions that the schema holds so far. The runner message shows the last lines of its error output.

When the schema command fails, the summary gives its exit status, and not its
output, which can quote your schema. Run the command yourself to see its error.

## What the check covers

ForePass checks each PL/pgSQL function and procedure outside the system
schemas, except the functions of an extension. It reads plpgsql_check's
errors, warnings, extra warnings, and security warnings. It does not read the
performance warnings.

Each finding points at the line in your file. PostgreSQL keeps the exact text of each function body. So ForePass finds the file whose body matches, and counts lines from its opening dollar quote, such as `AS $$`. When two files
define the same function, the one applied last wins, as in the database.

A trigger function is checked against each table whose trigger uses it. Some
cases cannot be checked, and each is a note, never dropped:

- A trigger function that no trigger uses has no table to check against. It
  is a note of rule `plpgsql_check.function-not-checked`. Such a function is
  often left behind when its table is dropped.
- When a trigger function serves several tables and an issue shows for only
  some of them, the function may choose its branch by `TG_TABLE_NAME`. The
  issue is a note that names those tables.
- plpgsql_check cannot see a temporary table that the function creates
  itself. A missing table that the body creates with `CREATE TEMP TABLE` is a
  note. To check the statements that use it, declare the table with a pragma,
  such as `PERFORM plpgsql_check_pragma('table: chosen(id int)');`.

When a schema file fails, the functions after its error are not created, so
they are not checked. The runner message counts the files that applied and
names the first one that failed.

Each rule name starts with `plpgsql_check.`. An error is named by its
PostgreSQL error condition, so the name holds none of your names. For
example, `column u.emial does not exist` has the code 42703, so its rule is
`plpgsql_check.undefined-column`. A warning of plpgsql_check's own is named by
its message without the names in quotes, such as
`plpgsql_check.unused-variable`. A security warning starts with `security-`.

A message can hold text from your SQL, such as the message of an exception
that a schema file raises. ForePass masks each value in it that has the shape
of a key or a token, so a report holds no secret.

A schema file that did not apply, and a function that plpgsql_check could not
check, are each a note. The note names a known cause in fixed words, such as "a
syntax error". It never copies the database's error, which can quote your SQL.

## Suppression comments

plpgsql_check reads options from a comment in a function body, such as
`-- @plpgsql_check_options: without_warnings` or
`-- @plpgsql_check_options: extra_warnings = false`, and a pragma statement,
such as `PERFORM plpgsql_check_pragma('disable:check');`. The setting
`inline_suppressions` decides whether they apply. The default, `always`,
honors them. The modes `forepass` and `never` disable the comment options.

ForePass cannot disable a pragma, because plpgsql_check reads it as a
statement of the function. In every mode, each comment option and each
pragma that turns a check off is a finding of rule
`forepass.suppression-comment`. A pragma that declares a type or a table hides
nothing, so it is not one. A SQL comment after the pragma, on its line, is its
reason.

## Security

Building the schema runs your SQL, and `sql_schema_command` runs a command.
Each runs only inside the container:

- The container has no network.
- Its file system is read only, except a memory folder at `/tmp`.
- It runs as the image's `postgres` user, with no Linux capabilities.
- The target is mounted read only.
- The database is gone when the container stops.

Your SQL runs as a database superuser in that container, so it can change what
the check reports about the target. It cannot reach your machine.

## Run it

```bash
forepass code <FOLDER>
```

plpgsql_check is part of the code track. Suppress a noisy rule in
`forepass.toml`, or accept a finding in the
[accepted-risk register](accepted-risks.md).
