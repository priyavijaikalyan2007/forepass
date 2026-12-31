# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 69daf75f-4a21-4a16-b383-c9e15b14f8c3
# Created: 2026

# COMPONENT: ForePassJaCoCoImportTests
# PURPOSE: Tests the JaCoCo import: where it finds reports, how it reads them, and when it reports a finding.
# RELATES: [[ForePassJaCoCoImport]] [[ForePassConfiguration]] [[ForePassCategories]]

from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import jacoco, java_build


def _report(name: str, covered: int, missed: int, dump: str = "1797950816794") -> str:
    """Returns a JaCoCo XML report in the form that jacoco-maven-plugin 0.8.16 writes."""
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">'
        f'<report name="{name}"><sessioninfo id="host-1" start="1797950816313" dump="{dump}"/>'
        '<package name="demo"><class name="demo/Calc" sourcefilename="Calc.java">'
        '<method name="add" desc="(II)I" line="5"><counter type="LINE" missed="9" covered="9"/></method>'
        '<counter type="LINE" missed="9" covered="9"/></class>'
        '<sourcefile name="Calc.java"><line nr="5" mi="0" ci="4" mb="0" cb="0"/>'
        '<counter type="LINE" missed="9" covered="9"/></sourcefile>'
        '<counter type="LINE" missed="9" covered="9"/></package>'
        '<counter type="INSTRUCTION" missed="6" covered="15"/>'
        f'<counter type="LINE" missed="{missed}" covered="{covered}"/></report>'
    )


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text, encoding="utf-8")


def _run(tmp_path: Path, raw: dict | None = None, build: object | None = None,
         scope: scan_scope.ScanScope | None = None) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=tmp_path / "t", layout=layout, scope=scope or scan_scope.ScanScope())
    return jacoco.JaCoCoRunner(Configuration(raw=raw or {}), build=build).run(context)


def _rows(result: base.RunnerResult) -> list[tuple[str, int | None, str, str]]:
    return [
        (item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"].get("region", {}).get("startLine"),
         item["level"], item["message"]["text"])
        for item in result.sarif["runs"][0]["results"]
    ]


def test_the_import_finds_maven_and_gradle_reports_and_skips_dependency_folders(tmp_path: Path) -> None:
    _write(tmp_path, {
        "target/site/jacoco/jacoco.xml": "x",
        "core/target/site/jacoco-aggregate/jacoco.xml": "x",
        "app/build/reports/jacoco/test/jacocoTestReport.xml": "x",
        "node_modules/p/target/site/jacoco/jacoco.xml": "x",
        "core/target/site/jacoco/index.html": "x",
    })
    assert jacoco.find_reports(tmp_path) == [
        "app/build/reports/jacoco/test/jacocoTestReport.xml",
        "core/target/site/jacoco-aggregate/jacoco.xml",
        "target/site/jacoco/jacoco.xml",
    ]
    assert jacoco.module_of("core/target/site/jacoco/jacoco.xml") == "core"
    assert jacoco.module_of("app/build/reports/jacoco/test/jacocoTestReport.xml") == "app"
    assert jacoco.module_of("target/site/jacoco/jacoco.xml") == ""
    assert jacoco.module_of("coverage/jacoco.xml") == "coverage"


def test_a_report_gives_its_line_counter_name_and_last_session(tmp_path: Path) -> None:
    _write(tmp_path, {"r.xml": _report("pitplant", 4, 2)})
    coverage = jacoco.read_report(tmp_path / "r.xml", "r.xml")
    assert (coverage.name, coverage.covered, coverage.missed) == ("pitplant", 4, 2)
    assert round(coverage.percent, 1) == 66.7
    assert coverage.last_dump is not None and coverage.last_dump.year == 2026


@pytest.mark.parametrize("text, reason", [
    ('<!DOCTYPE report [<!ENTITY a "aaaa">]><report name="x">&a;</report>', "declares an entity"),
    ('<coverage line-rate="0.5"/>', "no JaCoCo report element"),
    ("<report name='x'><counter type='LINE'", "not well-formed"),
    ('<report name="x"><counter type="LINE" missed="a" covered="1"/></report>', "not a pair of counts"),
])
def test_a_file_that_is_not_a_readable_report_is_refused(tmp_path: Path, text: str, reason: str) -> None:
    _write(tmp_path, {"r.xml": text})
    with pytest.raises(jacoco.NotJaCoCo, match=reason):
        jacoco.read_report(tmp_path / "r.xml", "r.xml")


def test_without_a_report_the_import_skips(tmp_path: Path) -> None:
    (tmp_path / "t").mkdir()
    result = _run(tmp_path)
    assert result.status is base.RunnerStatus.SKIPPED
    assert "found no JaCoCo XML report" in result.message


def test_without_a_limit_the_note_gives_the_coverage_and_no_finding(tmp_path: Path) -> None:
    _write(tmp_path / "t", {"pom.xml": "<project/>", "target/site/jacoco/jacoco.xml": _report("app", 62, 38)})
    result = _run(tmp_path)
    assert result.status is base.RunnerStatus.RAN
    assert _rows(result) == []
    expected = "target/site/jacoco/jacoco.xml covers 62% of 100 lines, and its last session ended at 2026-12-22"
    assert expected in result.message
    assert "coverage_minimum sets no limit" in result.message


def test_a_module_below_the_limit_is_a_finding_at_its_build_file(tmp_path: Path) -> None:
    _write(tmp_path / "t", {
        "core/pom.xml": "<project/>",
        "core/target/site/jacoco/jacoco.xml": _report("core", 62, 38),
        "web/target/site/jacoco/jacoco.xml": _report("web", 90, 10),
        "lib/target/site/jacoco/jacoco.xml": _report("lib", 1, 3),
    })
    result = _run(tmp_path, {"coverage_minimum": 80})
    assert _rows(result) == [
        ("core/pom.xml", 1, "warning",
         "The tests cover 62% of the lines of module core, 62 of 100, below the limit of 80% that coverage_minimum"
         " sets. JaCoCo report core/target/site/jacoco/jacoco.xml."),
        ("lib/target/site/jacoco/jacoco.xml", None, "warning",
         "The tests cover 25% of the lines of module lib, 1 of 4, below the limit of 80% that coverage_minimum"
         " sets. JaCoCo report lib/target/site/jacoco/jacoco.xml."),
    ]
    assert result.sarif["runs"][0]["results"][0]["properties"]["forepass/row"] == "T10-04"
    assert categories.CategoryMap().category_of("jacoco", jacoco.RULE_ID) == "10"
    assert "2 report(s) are below the limit of 80%" in result.message


def test_a_named_report_an_excluded_module_and_a_bad_file_are_handled(tmp_path: Path) -> None:
    _write(tmp_path / "t", {
        "coverage/all.xml": _report("all", 50, 50),
        "old/target/site/jacoco/jacoco.xml": _report("old", 0, 10),
        "bad/target/site/jacoco/jacoco.xml": "<html/>",
    })
    scope = scan_scope.ScanScope(exclude_paths=("old",))
    result = _run(tmp_path, {"coverage_minimum": 60, "jacoco_reports": ["coverage/all.xml", "nope.xml"]}, scope=scope)
    assert [uri for uri, *_ in _rows(result)] == ["coverage/all.xml"]
    assert "could not read 1 file(s), such as bad/target/site/jacoco/jacoco.xml" in result.message
    assert "names 1 report(s) that do not exist, such as nope.xml" in result.message
    assert "skipped 1 report(s) of modules outside the scan scope, such as old/target" in result.message


def test_a_finding_moves_off_a_folder_that_git_ignores(tmp_path: Path) -> None:
    _write(tmp_path / "t", {
        "pom.xml": "<project/>",
        "core/target/site/jacoco/jacoco.xml": _report("core", 1, 9),
        "core/target/site/jacoco-aggregate/jacoco.xml": _report("core", 2, 8),
        "coverage/all.xml": _report("all", 3, 7),
    })
    ignored = scan_scope.ScanScope(ignored_paths=("core/target", "coverage"))
    result = _run(tmp_path, {"coverage_minimum": 50, "jacoco_reports": ["coverage/all.xml"]}, scope=ignored)
    rows = _rows(result)
    # No core/pom.xml exists, so each finding climbs to the root pom.xml, which the scope reads.
    assert [(uri, line) for uri, line, *_ in rows] == [("pom.xml", 1)] * 3
    texts = [text for *_, text in rows]
    assert sum("the aggregate report of module core covers" in text for text in texts) == 1
    assert sum("lines of the code that the report counts," in text for text in texts) == 1
    (tmp_path / "t" / "pom.xml").unlink()
    result = _run(tmp_path, {"coverage_minimum": 50}, scope=ignored)
    assert _rows(result) == []
    assert "2 report(s) below the limit have no build file or report path in the scan scope" in result.message


class _Stage:
    def __init__(self, build: java_build.JavaBuild) -> None:
        self.build = build

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


def test_a_report_that_the_target_command_wrote_in_the_copy_replaces_the_older_one(tmp_path: Path) -> None:
    _write(tmp_path / "t", {"target/site/jacoco/jacoco.xml": _report("app", 10, 90)})
    _write(tmp_path / "work" / "src", {"target/site/jacoco/jacoco.xml": _report("app", 95, 5)})
    build = java_build.JavaBuild(path="command", status=base.RunnerStatus.RAN, message="built",
                                 workdir=tmp_path / "work")
    result = _run(tmp_path, {"coverage_minimum": 80}, build=_Stage(build))
    assert _rows(result) == []
    assert "95% of 100 lines" in result.message
    own = java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="built",
                               workdir=tmp_path / "work")
    assert len(_rows(_run(tmp_path, {"coverage_minimum": 80}, build=_Stage(own)))) == 1


def test_the_settings_reject_values_of_the_wrong_kind(tmp_path: Path) -> None:
    for raw, message in (
        ({"coverage_minimum": "80"}, "expects a number"),
        ({"coverage_minimum": 120}, "from 0 to 100"),
        ({"jacoco_reports": ["/abs/jacoco.xml"]}, "relative to the target root"),
        ({"jacoco_reports": ["../up.xml"]}, "relative to the target root"),
    ):
        with pytest.raises(ForePassError, match=message):
            config = Configuration(raw=raw)
            config.coverage_minimum()
            config.jacoco_reports()
    (tmp_path / "t").mkdir()
    assert _run(tmp_path, {"coverage_minimum": True}).status is base.RunnerStatus.FAILED
