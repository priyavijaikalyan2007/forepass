# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 92b3153e-0696-44a7-a47f-d89d0752a322
# Created: 2026

# COMPONENT: ForePassPlpgsqlCheckRunner
# PURPOSE: Builds the target's schema in a throwaway database and checks each PL/pgSQL function with plpgsql_check.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassPlpgsqlCheckConverter]] [[ForePassConfiguration]]
# FLOW: code track -> PlpgsqlCheckRunner.run -> image check -> container: initdb, schema, check -> converter -> SARIF
# SECURITY: The target's SQL, and the setting sql_schema_command, run only inside a hardened container with no
#           network, a read-only root, no capabilities, and the target mounted read-only. The database lives
#           in the container's tmpfs and is gone when the container stops. ForePass never pulls the image.

"""The plpgsql_check runner for PL/pgSQL functions.

SQLFluff and Opengrep read the body of a PL/pgSQL function as a string, so they
cannot check it. plpgsql_check can, inside PostgreSQL. It finds an unknown
table or column, a type that does not match, a missing `RETURN`, unreachable
code, an unused variable, and a text value in `EXECUTE` that allows SQL
injection. ForePass runs it for row T19-01.

The check needs the target's schema in a database. The runner starts a new
PostgreSQL server in a container, builds the schema, checks each PL/pgSQL
function, and stops. The user tells ForePass how to build the schema, with one
of two settings:

- `sql_schema_order` names a file in the target that lists the schema files,
  one per line, in the order to apply them. psql applies each one.
- `sql_schema_command` is a shell command that builds the schema, such as the
  target's own script. It runs in the container, in the target folder, with
  psql on the path and the connection set in the environment.

With neither setting, the runner does not guess an order. It skips, and says
how to set one.

The image is the one that the setting `postgres_image` names, with
plpgsql_check added by `containers/plpgsql_check/build.sh`, so the check runs
on the PostgreSQL version and extensions of the user's own database.
"""

import re
from pathlib import Path

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_inputs
from forepass.runners.code_security import plpgsql_check_report
from forepass.runners.code_security.sqlfluff import sql_files

_ORDER_INPUT = "plpgsql-schema-order.txt"
_CHECK_INPUT = "plpgsql-check.sql"
_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_ORDER_ENTRIES = 5000
_PLPGSQL = re.compile(r"\bLANGUAGE\s+'?plpgsql\b", re.IGNORECASE)
_MOUNT_TARGET = "/scan"

# The script that runs in the container. It takes four arguments: the mode,
# "order" or "command", the schema command, the order file's path, and
# "true" or "false", whether plpgsql_check reads the options in comments. Each
# event is one line with a marker, so the runner reads only those lines. Each
# psql call reads no psqlrc, and a schema file stops at its first error.
_SCRIPT = r"""
set -u
W=/tmp/forepass
mkdir -p "$W"
one_line() { tr '\t\r\n' '   ' | head -c 1500; }
fail() { printf '@@fail\t%s\t%s\n' "$1" "$(tail -c 1500 "$2" 2>/dev/null | one_line)"; exit 0; }
export PGDATA="$W/data" PGHOST="$W" PGUSER=postgres PGDATABASE=forepass
initdb -D "$PGDATA" -U postgres --auth=trust -E UTF8 --no-sync >"$W/initdb.log" 2>&1 || fail initdb "$W/initdb.log"
pg_ctl -D "$PGDATA" -w -t 120 -l "$W/server.log" \
  -o "-c listen_addresses= -k $W -c fsync=off -c full_page_writes=off" start >/dev/null 2>&1 \
  || fail start "$W/server.log"
createdb forepass >"$W/createdb.log" 2>&1 || fail createdb "$W/createdb.log"
psql -X -q -c 'CREATE EXTENSION plpgsql_check' >"$W/extension.log" 2>&1 || fail extension "$W/extension.log"
export PGOPTIONS="-c statement_timeout=300s"
if [ "$1" = order ]; then
  i=0
  while IFS= read -r path; do
    i=$((i + 1))
    psql -X -q -v ON_ERROR_STOP=1 -f "/scan/$path" </dev/null >/dev/null 2>"$W/apply.err"
    rc=$?
    printf '@@apply\t%s\t%s\t%s\n' "$i" "$rc" "$(grep -m 1 -E 'ERROR|FATAL' "$W/apply.err" | one_line)"
  done <"$3"
else
  (cd /scan && timeout 1200 sh -c "$2") </dev/null >"$W/command.out" 2>"$W/command.err"
  rc=$?
  printf '@@command\t%s\t%s\n' "$rc" "$(tail -c 1500 "$W/command.err" | one_line)"
fi
export PGOPTIONS="-c forepass.honor_comments=$4"
psql -X -q -At -f /forepass-inputs/plpgsql-check.sql >"$W/check.out" 2>"$W/check.err" || fail check "$W/check.err"
printf '@@check\t%s\n' "$(tail -n 1 "$W/check.out")"
pg_ctl -D "$PGDATA" -m immediate stop >/dev/null 2>&1
exit 0
"""


# The SQL that checks each PL/pgSQL function and prints one JSON line.
#
# The check skips the system schemas and each function that an extension owns.
# A trigger function is checked against each table whose trigger uses it, and
# each issue names its table. A function that plpgsql_check cannot check is
# recorded with the reason, never dropped. The target's event triggers are off
# for the check, so none can stop it. The session setting
# forepass.honor_comments, which the script sets from the inline mode, decides
# whether plpgsql_check reads its options from a function's comments.
CHECK_SQL = """\\set ON_ERROR_STOP on
SET session_replication_role = replica;
SET client_min_messages = warning;
DO $ensure$
BEGIN
    -- A schema that drops the public schema drops the extension too.
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'plpgsql_check') THEN
        CREATE SCHEMA IF NOT EXISTS forepass_check;
        CREATE EXTENSION plpgsql_check SCHEMA forepass_check;
    END IF;
END
$ensure$;
CREATE TEMP TABLE forepass_result (
    oid oid, schema text, name text, args text, kind text, prosrc text, tables int, issues jsonb, error text
);
DO $forepass$
DECLARE
    r record;
    rels oid[];
    rel oid;
    found jsonb;
    one jsonb;
    ext text;
    honor boolean := current_setting('forepass.honor_comments')::boolean;
BEGIN
    -- The check calls the extension by its schema, whatever search_path the target set.
    SELECT n.nspname INTO ext
    FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
    WHERE e.extname = 'plpgsql_check';
    FOR r IN
        SELECT p.oid, n.nspname, p.proname, pg_get_function_identity_arguments(p.oid) AS args,
               p.prokind::text AS kind, p.prosrc, p.prorettype
        FROM pg_proc p
        JOIN pg_language l ON l.oid = p.prolang
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE l.lanname = 'plpgsql'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg\\_%'
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e'
          )
        ORDER BY n.nspname, p.proname, p.oid
    LOOP
        rels := ARRAY[0::oid];
        IF r.prorettype = 'trigger'::regtype THEN
            SELECT array_agg(DISTINCT t.tgrelid ORDER BY t.tgrelid) INTO rels FROM pg_trigger t WHERE t.tgfoid = r.oid;
            IF rels IS NULL THEN
                INSERT INTO forepass_result VALUES (r.oid, r.nspname, r.proname, r.args, r.kind, r.prosrc, 0, NULL,
                    'no trigger uses this trigger function, so plpgsql_check has no table to check it against.');
                CONTINUE;
            END IF;
        END IF;
        BEGIN
            found := '[]'::jsonb;
            FOREACH rel IN ARRAY rels LOOP
                EXECUTE format(
                    'SELECT coalesce(jsonb_agg(to_jsonb(c) || jsonb_build_object(''table'', $3)), ''[]''::jsonb)'
                    ' FROM %I.plpgsql_check_function_tb($1, $2, fatal_errors => false, other_warnings => true,'
                    ' extra_warnings => true, performance_warnings => false, security_warnings => true,'
                    ' use_incomment_options => $4) c', ext)
                    INTO one
                    USING r.oid::regprocedure, rel::regclass,
                          CASE WHEN rel = 0 THEN NULL ELSE rel::regclass::text END, honor;
                found := found || one;
            END LOOP;
            INSERT INTO forepass_result VALUES (r.oid, r.nspname, r.proname, r.args, r.kind, r.prosrc,
                CASE WHEN rels = ARRAY[0::oid] THEN 0 ELSE cardinality(rels) END, found, NULL);
        EXCEPTION WHEN OTHERS THEN
            INSERT INTO forepass_result VALUES (r.oid, r.nspname, r.proname, r.args, r.kind, r.prosrc,
                0, NULL, SQLERRM);
        END;
    END LOOP;
END
$forepass$;
SELECT coalesce(jsonb_agg(to_jsonb(f) - 'oid' ORDER BY f.schema, f.name, f.oid), '[]'::jsonb)::text
FROM forepass_result f;
"""


def plpgsql_files(target: Path, files: list[str]) -> list[str]:
    """Returns the SQL files that define a PL/pgSQL function."""
    found = []
    for relative in files:
        text = _read(target / relative)
        if text is not None and _PLPGSQL.search(text):
            found.append(relative)
    return found


def read_order_file(target: Path, relative: str) -> list[str]:
    """Reads the order file: one target-relative SQL path per line, in the order to apply them.

    A blank line and a line that starts with "#" are skipped. A leading "./" is
    dropped.

    Raises:
        ForePassError: If the file cannot be read, or an entry is not a file inside the target.
    """
    root = target.resolve()
    path = root / relative
    text = _read(path) if path.is_file() and path.resolve().is_relative_to(root) else None
    if text is None:
        raise ForePassError(
            f"The setting 'sql_schema_order' names '{relative}', which is not a readable file in the target.")
    entries: list[str] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        entry = raw.strip()
        if not entry or entry.startswith("#"):
            continue
        while entry.startswith("./"):
            entry = entry[2:]
        candidate = (root / entry).resolve()
        if entry.startswith("/") or "\\" in entry or not candidate.is_relative_to(root) or not candidate.is_file():
            raise ForePassError(f"Line {number} of {relative} names '{entry}', which is not a file inside the target.")
        entries.append(candidate.relative_to(root).as_posix())
        if len(entries) > _MAX_ORDER_ENTRIES:
            raise ForePassError(f"{relative} lists more than {_MAX_ORDER_ENTRIES} files.")
    if not entries:
        raise ForePassError(f"{relative} lists no schema file.")
    return entries


class PlpgsqlCheckRunner:
    """Checks each PL/pgSQL function of the target with plpgsql_check, in a throwaway database."""

    _TOOL_ID = "plpgsql_check"
    _INFO_URI = "https://github.com/okbob/plpgsql_check"
    _TIMEOUT_SECONDS = 1800.0
    # The container stops itself after this many seconds, before the run's limit.
    _CONTAINER_SECONDS = 1700
    _INSPECT_TIMEOUT_SECONDS = 60.0
    _BUILD_SCRIPT = "containers/plpgsql_check/build.sh"

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return self._TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return self._TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Builds the schema in a throwaway database, checks each PL/pgSQL function, and returns the result."""
        target = context.target_path.resolve()
        try:
            locked = self._lock.get(self._TOOL_ID)
            base_image = self._config.postgres_image()
            order = self._config.sql_schema_order()
            command = self._config.sql_schema_command()
            wanted = self._config.plpgsql_check()
        except ForePassError as error:
            return self._failed(f"plpgsql_check did not run: {error}")

        scanned = sql_files(target, context.scope)
        defining = plpgsql_files(target, scanned)
        if not wanted:
            return base.optional(self._skipped(
                "plpgsql_check did not run, because the setting plpgsql_check = false skips it."
            ), declined=True)
        if order and command:
            return self._failed(
                "Set only one of sql_schema_order and sql_schema_command, so the schema is built one way.")
        if not order and not command:
            # A set schema setting always runs, since a schema can define a
            # function that no SQL file shows, such as through a command.
            if not defining:
                return base.no_input(self._skipped(
                    "The target has no SQL file that defines a PL/pgSQL function, so plpgsql_check did not run."
                ))
            # plpgsql_check needs the user's schema order and a PostgreSQL image of their choice, so it runs only
            # once the user sets it up.
            return base.optional(self._skipped(
                f"{len(defining)} SQL file(s) define PL/pgSQL functions, but ForePass does not know the order to"
                " apply the schema in. Set sql_schema_order or sql_schema_command, as the plpgsql_check page of"
                " the ForePass documentation describes."
            ))
        try:
            entries = read_order_file(target, order) if order else []
        except ForePassError as error:
            return self._failed(str(error))

        try:
            base_id = self._image_id(base_image)
            if base_id is None:
                return self._skipped(
                    f"The PostgreSQL image {base_image} is not on this machine, and ForePass never pulls it."
                    f" Pull it yourself, then run {self._BUILD_SCRIPT} {base_image}."
                )
            image = f"{locked.source}-{base_id[:12]}"
            if self._image_id(image) is None:
                return self._skipped(
                    f"The plpgsql_check image for {base_image} is not built. Run {self._BUILD_SCRIPT} {base_image}."
                )
            argv = self._build_argv(context, image, entries, command)
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        output = plpgsql_check_report.parse(result.stdout)
        if output.failure is not None:
            stage, log = output.failure
            if stage == "extension":
                return self._failed(
                    f"The image {image} has no plpgsql_check extension. Run {self._BUILD_SCRIPT} {base_image}."
                )
            # The database's log can quote the target's SQL, so no report repeats it (#513).
            del log
            if stage == "check":
                return self._failed("plpgsql_check did not finish its check.")
            return self._failed(f"The throwaway database did not start, at the step {stage}.")
        if not output.checked:
            detail = base.exit_detail(result.exit_code)
            return self._failed(f"plpgsql_check did not run: {detail}")

        sources = self._sources(target, entries, scanned)
        category_map = categories.CategoryMap()
        findings = plpgsql_check_report.to_findings(
            output,
            files=sources,
            applied_files=entries,
            source_root=target,
            category_of=lambda rule_id: category_map.category_of(self._TOOL_ID, rule_id),
            note_categories=self._config.note_categories(),
        )
        message = self._message(output, findings, base_image, base_id, entries)
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        # A file with a function that the check could not check, or a schema file that stopped at an error, may still
        # hold an earlier finding, so it is not fixed.
        unchecked = frozenset(
            finding.uri
            for finding in findings
            if finding.rule_id in (plpgsql_check_report.NOT_CHECKED_RULE, plpgsql_check_report.SCHEMA_FILE_FAILED_RULE)
            and finding.uri
        )
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=unchecked)

    def _build_argv(
        self, context: base.RunnerContext, image: str, entries: list[str], command: str | None
    ) -> list[str]:
        """Builds the hardened, offline container command that builds the schema and runs the check.

        The container runs as the image's postgres user, because initdb needs a
        named user. The database lives in the tmpfs at /tmp.
        """
        honor = "true" if base.honors_tool_comments(context) else "false"
        scan_inputs.write(context.layout, _ORDER_INPUT, "".join(f"{entry}\n" for entry in entries))
        inputs = scan_inputs.write(context.layout, _CHECK_INPUT, CHECK_SQL)
        mode = "command" if command else "order"
        # timeout is the first process of the container. It kills the script
        # and the database before the run's own limit, so the container stops
        # by itself, even when the run gives up on it.
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=image,
            command=[
                "-s",
                "KILL",
                str(self._CONTAINER_SECONDS),
                "sh",
                "-c",
                _SCRIPT,
                "sh",
                mode,
                command or "",
                scan_inputs.container_path(_ORDER_INPUT),
                honor,
            ],
            mounts=[container.Mount(source=context.target_path.resolve(), target=_MOUNT_TARGET), inputs],
            network=container.NETWORK_NONE,
            user="postgres",
            entrypoint="timeout",
        )

    def _image_id(self, image: str) -> str | None:
        """Returns the hex ID of a local image, or None when the image is not on this machine."""
        argv = [self._config.container_runtime(), "image", "inspect", "--format", "{{.Id}}", image]
        try:
            result = self._command_runner.run(argv, timeout=self._INSPECT_TIMEOUT_SECONDS)
        except process.CommandTimeoutError:
            return None
        image_id = result.stdout.strip().removeprefix("sha256:")
        if result.exit_code != 0 or not re.fullmatch(r"[0-9a-f]{12,64}", image_id):
            return None
        return image_id

    def _sources(self, target: Path, entries: list[str], scanned: list[str]) -> list[plpgsql_check_report.SourceFile]:
        """Returns the SQL files that may define a function, the one applied last first.

        The order file's entries come first, last to first, because a later
        `CREATE OR REPLACE` wins. The other SQL files of the scope follow, by
        path from last to first, because a schema command usually applies
        dated files in that order.
        """
        ordered = list(reversed(entries)) + [path for path in sorted(scanned, reverse=True) if path not in entries]
        sources = []
        for relative in ordered:
            text = _read(target / relative)
            if text is not None:
                sources.append(plpgsql_check_report.SourceFile(uri=relative, text=text))
        return sources

    def _message(
        self,
        output: plpgsql_check_report.Output,
        findings: list[sarif.Finding],
        base_image: str,
        base_id: str,
        entries: list[str],
    ) -> str:
        """Builds the runner message: what was checked, how the schema was built, and what was not checked."""
        functions = len(output.functions)
        unchecked = sum(1 for function in output.functions if function.get("error"))
        message = (
            f"plpgsql_check checked {functions - unchecked} PL/pgSQL function(s) on {base_image}"
            f" (image {base_id[:12]}) and reported {len(findings)} finding(s)."
        )
        if unchecked:
            message += f" {unchecked} function(s) could not be checked, and each is a note."
        if entries:
            failed = [
                entries[item.index - 1] for item in output.applied if item.exit_code != 0 and item.index <= len(entries)
            ]
            message += f" {len(entries) - len(failed)} of {len(entries)} schema file(s) applied."
            if failed:
                message += f" The first that failed is {failed[0]}."
        elif output.command is not None:
            exit_code, error = output.command
            if exit_code == 0:
                message += " The schema command succeeded."
            else:
                # The command's error can quote the schema, so the message does not repeat it (#513).
                del error
                message += (f" The schema command exited with code {exit_code}, so the schema may be partial. Run it"
                            " yourself to see its error.")
        return message

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _read(path: Path) -> str | None:
    """Reads a regular file of at most 8 MB as text, or returns None."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None
