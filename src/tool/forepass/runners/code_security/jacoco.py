# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: fa0e0167-56ab-49db-a1bb-1b50acc6e711
# Created: 2026

# COMPONENT: ForePassJaCoCoImport
# PURPOSE: Reads the JaCoCo XML reports that the target's own build wrote, and reports line coverage below the limit
#   of the setting coverage_minimum, for row T10-04.
# RELATES: [[ForePassRunner]] [[ForePassJavaBuildStage]] [[ForePassCategories]]
# FLOW: code track -> JaCoCoRunner.run -> find jacoco.xml reports -> stream each with expat -> SARIF
# SECURITY: Reads the reports as data, in-process, and runs nothing. The parser fetches no DTD and refuses a report
#           that declares an entity.

"""The JaCoCo import.

JaCoCo measures which lines a test run executes. Its report goal writes
`jacoco.xml`, by default at `target/site/jacoco/jacoco.xml` in a Maven module.
Gradle's JaCoCo plugin writes its reports in `build/reports/jacoco/<task>/`. The
report's root element `report` ends with one `counter` element for each
counter type. The `LINE` counter gives the missed and covered lines of the
whole report.

The import finds each such report in the target folder, and in the build's
copy when the target's own build command ran. The setting `jacoco_reports`
names more. The note always gives each report's line coverage. Row T10-04 is a
taste check, so the import reports a finding only when the setting
`coverage_minimum` sets a limit, as the user decided on 22 December 2026. A
finding names the module whose report is below the limit.

A report reflects the last build that wrote it, so the note gives the time of
its last session.
"""

import datetime
import os
from dataclasses import dataclass
from pathlib import Path
from xml.parsers import expat

from forepass.core import prose, sarif
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "jacoco"
RULE_ID = "jacoco.coverage-below-minimum"
_INFO_URI = "https://www.jacoco.org/jacoco/trunk/doc/report-mojo.html"

# The folders that a walk for reports never enters: the default exclusions of ForePass, but the build output folders,
# which hold the reports.
_SKIP_DIRS = frozenset({".forepass", ".git", "node_modules", ".venv", "venv", ".tox", "vendor", ".gradle", ".m2"})
_OUTPUT_DIRS = ("target", "build")
_BUILD_FILES = ("pom.xml", "build.gradle", "build.gradle.kts")
_MAX_NOTED = 10


@dataclass(frozen=True)
class Coverage:
    """The line coverage of one report.

    Attributes:
        path: The report's path, relative to the target root.
        module: The module folder whose build wrote the report, relative to the target root, "" for the root.
        name: The report's name, which JaCoCo takes from the project.
        covered: The covered lines.
        missed: The missed lines.
        last_dump: The time of the report's last session, or None when the report has none.
    """

    path: str
    module: str
    name: str
    covered: int
    missed: int
    last_dump: datetime.datetime | None

    @property
    def percent(self) -> float:
        """Returns the share of covered lines, from 0 to 100. A report with no lines has 100."""
        total = self.covered + self.missed
        return 100.0 * self.covered / total if total else 100.0


class NotJaCoCo(ValueError):
    """Raised when a file is not a JaCoCo XML report that the import can read."""


def read_report(path: Path, relative: str) -> Coverage:
    """Reads the report-level line counter of a JaCoCo XML report, with a streaming parser.

    Raises:
        NotJaCoCo: If the file is not a JaCoCo report, declares an entity, or is not well-formed XML.
    """
    state = {"depth": 0, "root": None, "name": "", "line": None, "dumps": []}

    def start(tag: str, attrs: dict[str, str]) -> None:
        depth = state["depth"]
        if depth == 0:
            state["root"] = tag
            state["name"] = attrs.get("name", "")
        elif depth == 1 and tag == "counter" and attrs.get("type") == "LINE":
            state["line"] = (attrs.get("covered", ""), attrs.get("missed", ""))
        elif depth == 1 and tag == "sessioninfo":
            state["dumps"].append(attrs.get("dump", ""))
        state["depth"] = depth + 1

    def end(_tag: str) -> None:
        state["depth"] -= 1

    def refuse_entity(*_args: object) -> None:
        raise NotJaCoCo("it declares an entity")

    parser = expat.ParserCreate()
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.EntityDeclHandler = refuse_entity
    try:
        with path.open("rb") as handle:
            parser.ParseFile(handle)
    except expat.ExpatError as error:
        raise NotJaCoCo(f"it is not well-formed XML: {error}") from error
    except OSError as error:
        raise NotJaCoCo(f"it cannot be read: {error.strerror or error}") from error
    if state["root"] != "report" or state["line"] is None:
        raise NotJaCoCo("it has no JaCoCo report element with a line counter")
    covered, missed = state["line"]
    if not covered.isdigit() or not missed.isdigit():
        raise NotJaCoCo("its line counter is not a pair of counts")
    return Coverage(
        path=relative,
        module=module_of(relative),
        name=state["name"],
        covered=int(covered),
        missed=int(missed),
        last_dump=_latest(state["dumps"]),
    )


def module_of(relative: str) -> str:
    """Returns the module folder of a report: the folder above its last build output folder, or its own folder."""
    parts = relative.split("/")
    for index in range(len(parts) - 2, -1, -1):
        if parts[index] in _OUTPUT_DIRS:
            return "/".join(parts[:index])
    return "/".join(parts[:-1])


def find_reports(root: Path) -> list[str]:
    """Returns each JaCoCo XML report under a folder, as a sorted path relative to it.

    A report is a `jacoco.xml` file, or an XML file in a `reports/jacoco` folder, where Gradle writes its reports.
    """
    found: list[str] = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(name for name in dirs if name not in _SKIP_DIRS and not Path(folder, name).is_symlink())
        relative_folder = Path(folder).relative_to(root).as_posix()
        for name in files:
            relative = name if relative_folder == "." else f"{relative_folder}/{name}"
            if name == "jacoco.xml" or (name.endswith(".xml") and "/reports/jacoco/" in f"/{relative}"):
                if not Path(folder, name).is_symlink():
                    found.append(relative)
    return sorted(found)


class JaCoCoRunner:
    """Reads the target's JaCoCo XML reports in-process."""

    def __init__(self, config: Configuration, build: object | None = None) -> None:
        self._config = config
        self._build = build

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads each report, and reports each module whose line coverage is below the limit."""
        try:
            limit = self._config.coverage_minimum()
            named = self._config.jacoco_reports()
        except ForePassError as error:
            return _result(base.RunnerStatus.FAILED, f"The JaCoCo import did not run: {error}")
        root = context.target_path.resolve()
        sources = {relative: root / relative for relative in find_reports(root)}
        copy_root = self._copy_root(context)
        if copy_root is not None:
            # The target's own build wrote these in the copy during this run, so they replace older ones.
            sources.update({relative: copy_root / relative for relative in find_reports(copy_root)})
        missing: list[str] = []
        for relative in named:
            for base_root in (copy_root, root):
                if base_root is not None and (base_root / relative).is_file():
                    sources[relative] = base_root / relative
                    break
            else:
                missing.append(relative)
        if not sources:
            message = (
                "The JaCoCo import found no JaCoCo XML report, so it did not run. The report goal of"
                " jacoco-maven-plugin writes target/site/jacoco/jacoco.xml, and the setting jacoco_reports names"
                " others."
            )
            if missing:
                # A report that the setting names and the target lacks is a check that did not complete.
                message += f" The setting names {len(missing)} report(s) that do not exist, such as {missing[0]}."
                return _result(base.RunnerStatus.SKIPPED, message)
            return base.no_input(_result(base.RunnerStatus.SKIPPED, message))

        reports: list[Coverage] = []
        unreadable: list[str] = []
        unread: set[str] = set()
        out_of_scope: list[str] = []
        for relative, path in sorted(sources.items()):
            module = module_of(relative)
            # A report that the setting names is read even in a folder that git ignores, since the user asked for it.
            if relative not in named and module and context.scope.excludes(f"{module}/"):
                out_of_scope.append(relative)
                continue
            try:
                reports.append(read_report(path, relative))
            except NotJaCoCo as error:
                unreadable.append(f"{relative}, because {error}")
                unread.add(relative)
        findings: list[sarif.Finding] = []
        unplaced: list[str] = []
        for report in reports:
            if limit is None or report.percent >= limit:
                continue
            anchor = _anchor(root, report, context.scope)
            if anchor is None:
                unplaced.append(report.path)
                continue
            findings.append(_finding(report, limit, anchor))
        message = _message(reports, unreadable, missing, limit, len(findings))
        if out_of_scope:
            message += (
                f" It skipped {len(out_of_scope)} report(s) of modules outside the scan scope, such as"
                f" {out_of_scope[0]}."
            )
        if unplaced:
            message += (
                f" {len(unplaced)} report(s) below the limit have no build file or report path in the scan scope to"
                f" hold the finding, such as {unplaced[0]}. Name the module's build file, or put the report in a"
                " folder that the scan reads."
            )
        # A report that JaCoCo could not read may still be below the limit, so its earlier finding is not fixed.
        return _result(base.RunnerStatus.RAN, message, findings, frozenset(unread))

    def _copy_root(self, context: base.RunnerContext) -> Path | None:
        """Returns the build's copy of the target when the target's own build command wrote it, or None."""
        if self._build is None:
            return None
        build = self._build.result(context)
        if build.path != "command" or build.workdir is None:
            return None
        copy_root = build.workdir / "src"
        return copy_root if copy_root.is_dir() else None


def _anchor(root: Path, report: Coverage, scope: ScanScope) -> tuple[str, int | None] | None:
    """Returns the file and line that hold a finding: the nearest build file at or above the module, or the report.

    The track drops a finding whose path the scan scope excludes, and git often ignores the build output folder that
    holds the report. So a build file comes first, and the report itself only when the scope reads it.
    """
    parts = report.module.split("/") if report.module else []
    for depth in range(len(parts), -1, -1):
        folder = "/".join(parts[:depth])
        prefix = f"{folder}/" if folder else ""
        for name in _BUILD_FILES:
            uri = prefix + name
            if (root / uri).is_file() and not scope.excludes(uri):
                return uri, 1
    return (report.path, None) if not scope.excludes(report.path) else None


def _finding(report: Coverage, limit: float, anchor: tuple[str, int | None]) -> sarif.Finding:
    uri, line = anchor
    if not any(part in _OUTPUT_DIRS for part in report.path.split("/")[:-1]):
        # A report outside a build output folder, which the setting jacoco_reports named, has no module of its own.
        where = "the code that the report counts"
    elif "/jacoco-aggregate/" in f"/{report.path}":
        where = f"the modules that the aggregate report of {_module_name(report.module)} covers"
    else:
        where = _module_name(report.module)
    return sarif.Finding(
        rule_id=RULE_ID,
        message=(
            f"The tests cover {_percent(report.percent)} of the lines of {where}, {report.covered} of"
            f" {report.covered + report.missed}, below the limit of {_percent(limit)} that coverage_minimum sets."
            f" JaCoCo report {report.path}."
        ),
        uri=uri,
        start_line=line,
        level="warning",
        properties={"forepass/row": "T10-04", "forepass/unit": report.path},
    )


def _message(
    reports: list[Coverage], unreadable: list[str], missing: list[str], limit: float | None, findings: int
) -> str:
    noted = prose.sentences(
        f"{report.path} covers {_percent(report.percent)} of {report.covered + report.missed} lines"
        + (f", and its last session ended at {report.last_dump:%Y-%m-%d %H:%M} UTC" if report.last_dump else "")
        for report in reports[:_MAX_NOTED]
    )
    message = f"The JaCoCo import read {len(reports)} report(s) of line coverage"
    message += f". {noted}" if noted else "."
    if len(reports) > _MAX_NOTED:
        message += f" It read {len(reports) - _MAX_NOTED} more."
    if limit is None:
        message += " It reports no finding, because the setting coverage_minimum sets no limit."
    else:
        message += f" {findings} report(s) are below the limit of {_percent(limit)}."
    if unreadable:
        message += f" It could not read {len(unreadable)} file(s), such as {unreadable[0]}."
    if missing:
        message += (
            f" The setting jacoco_reports names {len(missing)} report(s) that do not exist, such as {missing[0]}."
        )
    return message


def _module_name(module: str) -> str:
    return f"module {module}" if module else "the root module"


def _percent(value: float) -> str:
    return f"{value:.1f}%".replace(".0%", "%")


def _latest(dumps: list[str]) -> datetime.datetime | None:
    times = [int(value) for value in dumps if value.isdigit()]
    if not times:
        return None
    return datetime.datetime.fromtimestamp(max(times) / 1000, tz=datetime.timezone.utc)


def _result(
    status: base.RunnerStatus,
    message: str,
    findings: list[sarif.Finding] | None = None,
    unchecked: frozenset[str] = frozenset(),
) -> base.RunnerResult:
    log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI) if findings is not None else None
    return base.RunnerResult(tool_id=TOOL_ID, status=status, sarif=log, message=message, unchecked_units=unchecked)

