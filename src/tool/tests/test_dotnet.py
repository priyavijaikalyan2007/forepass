# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 040349ee-02fd-4828-9792-cdd86fd1a4ec
# Created: 2026

# COMPONENT: ForePassDotnetTests
# PURPOSE: Verifies the .NET runner, its SARIF converter, and the disabled-analyzer reader.
# RELATES: [[ForePassDotnetRunner]]
# FLOW: pytest -> DotnetRunner.run with a fake command runner that writes SARIF -> RunnerResult

"""Tests for the .NET code-security runner and its helpers.

The runner is unlike the other runners. It copies the target to a writable
scratch, restores with the network, then builds offline, and it reads the
compiler's SARIF from files on the scratch, not from standard output. The fake
command runner below mimics that: on the build call it writes a canned compiler
SARIF to the output mount, as a real build would.

The canned SARIF carries a secret in a result region snippet, as the Roslyn
compiler can. The converter never reads the snippet, so the no-leak test is
meaningful.
"""

import json
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core.errors import ForePassError
from forepass.core import configuration, output_layout, process, tool_lock
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import dotnet, dotnet_sarif, dotnet_suppressions

_LOCK = tool_lock.loads(
    '[tools.dotnet]\nversion = "10.0"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/dotnet:10.0"\n'
)

_GRANTED = configuration.Configuration(raw={"network": {"dotnet": "restore"}})

# A compiler ErrorLog SARIF in the Roslyn 2.1.0 shape. One built-in security CA
# finding, one Security Code Scan finding, one Roslynator quality finding, and
# one plain compiler diagnostic. The first result's region snippet embeds a
# secret, as Roslyn can, so the no-leak test is meaningful.
# The rules of the image's baseline in these tests: each rule that ForePass's configuration reports, and its level.
_BASELINE_RULES = [
    {"id": "CA3001", "defaultConfiguration": {"level": "note"}},
    {"id": "SCS0002"},
    {"id": "RCS1021", "defaultConfiguration": {"level": "note"}},
]
_BASELINE = json.dumps({"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "csc", "rules": _BASELINE_RULES}},
    "invocations": [{"ruleConfigurationOverrides": [
        {"descriptor": {"id": "CA3001", "index": 0}, "configuration": {"level": "warning"}}]}],
    "results": []}]})
_DEFAULTS = "CA3001\tHidden\tTrue\nRCS1021\tInfo\tTrue\nSCS0002\tWarning\tTrue\n"

_COMPILER_SARIF = json.dumps(
    {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Microsoft.CodeAnalysis.CSharp", "rules": _BASELINE_RULES}},
                "invocations": [{"ruleConfigurationOverrides": [
                    {"descriptor": {"id": "CA3001", "index": 0}, "configuration": {"level": "warning"}}]}],
                "results": [
                    {
                        "ruleId": "CA3001",
                        "level": "warning",
                        "message": {"text": "Review code for SQL injection vulnerabilities."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "file:///work/src/Data/Db.cs"},
                                    "region": {
                                        "startLine": 12,
                                        "snippet": {"text": 'var c = "pwd=SUPERSECRET_abc123";'},
                                    },
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "SCS0002",
                        "level": "warning",
                        "message": {"text": "SQL injection possible in the query."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "file:///work/src/Data/Db.cs"},
                                    "region": {"startLine": 20},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "RCS1021",
                        "level": "note",
                        "message": {"text": "Simplify lambda expression."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "file:///work/src/Util.cs"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "CS0168",
                        "level": "warning",
                        "message": {"text": "The variable is declared but never used."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "file:///work/src/Util.cs"},
                                    "region": {"startLine": 7},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
)


class _FakeCommandRunner:
    """A command runner that records calls and writes SARIF on the build call.

    It mimics the real build: when it sees the "build" verb, it finds the
    writable work mount in the argument vector and writes the canned compiler
    SARIF into that mount's output folder, as a real build would.
    """

    def __init__(
        self,
        *,
        sarif_text: str = _COMPILER_SARIF,
        build_exit: int = 0,
        build_stdout: str = "",
        restore_exit: int = 0,
        restore_stdout: str = "",
        restore_fails_for: str | None = None,
        raises: Exception | None = None,
        baseline: str = _BASELINE,
    ) -> None:
        self._sarif_text = sarif_text
        self._baseline = baseline
        self._build_exit = build_exit
        self._build_stdout = build_stdout
        self._restore_exit = restore_exit
        self._restore_stdout = restore_stdout
        # A project path: only its restore fails, when set.
        self._restore_fails_for = restore_fails_for
        self._raises = raises
        self.calls: list[list[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        argv = list(args)
        self.calls.append(argv)
        if self._raises is not None:
            raise self._raises
        # The image's table of rule defaults and its baseline, which the runner reads with cat (#540, #541).
        if argv[-1] == dotnet.RULE_DEFAULTS:
            return process.CommandResult(exit_code=0, stdout=_DEFAULTS, stderr="")
        if argv[-1] == dotnet.BASELINE:
            return process.CommandResult(exit_code=0, stdout=self._baseline, stderr="")
        if "build" in argv:
            if self._build_exit == 0:
                self._write_sarif(argv)
            return process.CommandResult(exit_code=self._build_exit, stdout=self._build_stdout, stderr="")
        if self._restore_fails_for is not None:
            failed = any(arg.endswith(self._restore_fails_for) for arg in argv)
            return process.CommandResult(exit_code=1 if failed else 0, stdout=self._restore_stdout if failed else "",
                                         stderr="")
        return process.CommandResult(exit_code=self._restore_exit, stdout=self._restore_stdout, stderr="")

    def _write_sarif(self, argv: Sequence[str]) -> None:
        work_host = _work_mount_source(argv)
        if work_host is None:
            return
        # The image writes each log into a folder that names its project file (#542).
        out_dir = work_host / "out" / "App.csproj"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "net10.0.sarif").write_text(self._sarif_text, encoding="utf-8")


def _work_mount_source(argv: Sequence[str]) -> Path | None:
    """Returns the host source of the writable /work mount from an argv."""
    for index, token in enumerate(argv):
        if token == "--volume" and index + 1 < len(argv):
            value = argv[index + 1]
            source, _, rest = value.partition(":")
            if rest.startswith("/work:"):
                return Path(source)
    return None


def _context(tmp_path: Path, target: Path) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout)


def _project_target(tmp_path: Path) -> Path:
    """Creates a minimal .NET project tree for the runner to copy and scan."""
    target = tmp_path / "target"
    (target / "Data").mkdir(parents=True)
    (target / "App.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n", encoding="utf-8")
    (target / "Data" / "Db.cs").write_text("// code with a secret SUPERSECRET_abc123\n", encoding="utf-8")
    (target / "Util.cs").write_text("// util\n", encoding="utf-8")
    return target


def _runner(command_runner: _FakeCommandRunner, config: configuration.Configuration = _GRANTED) -> dotnet.DotnetRunner:
    return dotnet.DotnetRunner(lock=_LOCK, config=config, command_runner=command_runner)


# ---- The converter ----

def test_the_enabled_rules_follow_the_overrides_of_the_build_and_keep_only_reported_prefixes() -> None:
    log = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "csc", "rules": [
            {"id": "CA5351", "defaultConfiguration": {"level": "note"}},
            {"id": "CA1000", "defaultConfiguration": {"level": "note"}},
            {"id": "CA1001", "defaultConfiguration": {"enabled": False}},
            {"id": "SCS0005"},
            {"id": "RCS1001", "defaultConfiguration": {"enabled": False, "level": "note"}},
            {"id": "RCS1077", "defaultConfiguration": {"level": "note"}},
            {"id": "RCS1005", "defaultConfiguration": {"level": "note"}},
            {"id": "RCS1006", "defaultConfiguration": {"level": "note"}},
            {"id": "SYSLIB1045", "defaultConfiguration": {"level": "note"}},
            {"id": "SYSLIB1057", "defaultConfiguration": {"level": "note"}},
            {"id": "ROS0003", "defaultConfiguration": {"enabled": False, "level": "note"}},
            {"id": "RCS1080", "defaultConfiguration": {"enabled": False, "level": "note"}},
        ]}},
        "invocations": [{"executionSuccessful": True, "ruleConfigurationOverrides": [
            {"descriptor": {"id": "CA1000", "index": 1}, "configuration": {"enabled": False}},
            {"descriptor": {"id": "CA1001", "index": 2}, "configuration": {"level": "warning"}},
            {"descriptor": {"id": "RCS1077", "index": 5}, "configuration": {"level": "none"}},
            {"descriptor": {"id": "RCS1006", "index": 7}, "configuration": {"level": "warning"}},
            # An Info rule that is off by default, which a config turns on as a suggestion (#546).
            {"descriptor": {"id": "RCS1080", "index": 11}, "configuration": {"level": "note"}},
        ]}],
        "results": [],
    }]}
    defaults = dotnet_sarif.read_rule_defaults(
        "CA5351\tInfo\tTrue\nCA1000\tInfo\tTrue\nCA1001\tWarning\tFalse\nSCS0005\tWarning\tTrue\n"
        "RCS1001\tInfo\tFalse\nRCS1077\tInfo\tTrue\nRCS1005\tHidden\tTrue\nRCS1006\tHidden\tTrue\n"
        # Two of the SDK's generators give one rule two rows, and the rows that fit the log count (#546).
        "SYSLIB1045\tInfo\tTrue\nSYSLIB1057\tInfo\tTrue\nSYSLIB1057\tError\tTrue\nROS0003\tInfo\tFalse\n"
        "RCS1080\tInfo\tFalse\n")
    enabled = dotnet_sarif.enabled_rules(json.dumps(log), defaults)
    # A build's override wins over a rule's default, and the SDK's generator rules are reported too (#546).
    # The log writes a Hidden rule as "note", and the build never reports it, unless an override raises it (#540).
    assert enabled == {"CA5351", "CA1001", "SCS0005", "RCS1006", "RCS1080", "SYSLIB1045", "SYSLIB1057",
                       "CS0472", "CS1717", "CS1718", *categories.DOTNET_COMPILER_MAINTAINABILITY}
    # The settings drop each taste rule by default, and each Hidden rule only when hidden_rules says so (#546).
    assert "RCS1001" in categories.DOTNET_TASTE_RULES
    assert dotnet_sarif.dropped_rules(defaults) == categories.DOTNET_TASTE_RULES
    assert dotnet_sarif.dropped_rules(defaults, taste="report", hidden="drop") == {"RCS1005", "RCS1006"}
    assert dotnet_sarif.reported_levels(json.dumps(log), defaults)["SYSLIB1057"] == "note"
    with pytest.raises(base.UnreadableOutput):
        dotnet_sarif.enabled_rules("{}", defaults)


@pytest.mark.parametrize("table", [
    # A reported rule with no row leaves its default unknown.
    "CA5351\tInfo\tTrue\n",
    # A row that disagrees with the log belongs to another image.
    "CA5351\tWarning\tTrue\nSCS0005\tWarning\tTrue\n",
    "CA5351\tInfo\tFalse\nSCS0005\tWarning\tTrue\n",
])
def test_the_enabled_rules_fail_when_the_table_of_defaults_does_not_fit_the_log(table: str) -> None:
    log = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "csc", "rules": [
        {"id": "CA5351", "defaultConfiguration": {"level": "note"}}, {"id": "SCS0005"}]}}, "results": []}]}
    with pytest.raises(base.UnreadableOutput):
        dotnet_sarif.enabled_rules(json.dumps(log), dotnet_sarif.read_rule_defaults(table))


@pytest.mark.parametrize("table", ["", "\n", "CA5351\tInfo\n", "CA5351\tSilent\tTrue\n", "CA5351\tInfo\tyes\n"])
def test_the_table_of_rule_defaults_holds_only_rules(table: str) -> None:
    with pytest.raises(base.UnreadableOutput):
        dotnet_sarif.read_rule_defaults(table)


def test_a_web_config_finding_at_no_location_takes_the_file_and_line_from_its_message() -> None:
    def result(rule: str, text: str) -> dict:
        return {"ruleId": rule, "level": "warning", "message": {"text": text}}

    log = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "csc"}}, "results": [
        result("SCS0021", 'Request validation has been disabled in /work/src/Site/Web.config(4): '
                          '<pages validateRequest="false" connection="secret-value" />.'),
        result("SCS0021", 'Request validation has been disabled in /work/src/Site/Default.aspx(1): '
                          '<%@ Page ValidateRequest="false".'),
        # A message that names no file of the target gives no finding, as before.
        result("SCS0023", "View state is not encrypted in C:/elsewhere/Web.config(2): <pages />."),
        result("SCS0023", "View state is not encrypted in /other/Web.config(2): <pages />."),
        result("SCS0024", "View state mac is disabled."),
    ]}]}
    findings = dotnet_sarif.to_findings(json.dumps(log))
    # Security Code Scan names the file in its message only, so ForePass reads it from there (#538).
    assert [(item.rule_id, item.uri, item.start_line) for item in findings] == [
        ("SCS0021", "Site/Web.config", 4), ("SCS0021", "Site/Default.aspx", 1)]
    # The quoted line can hold a value of the file, so the message keeps only the text before the file.
    assert [item.message for item in findings] == ["Request validation has been disabled."] * 2
    escape = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "csc"}}, "results": [
        result("SCS0022", "Event validation is disabled in /work/src/../etc/Web.config(3): <pages />.")]}]}
    with pytest.raises(base.UnreadableOutput):
        dotnet_sarif.to_findings(json.dumps(escape))


def test_each_log_names_its_project_file_by_its_folder_so_two_projects_with_one_name_keep_their_findings(
        tmp_path: Path) -> None:
    def log(rule: str, uri: str | None = None) -> str:
        result = {"ruleId": rule, "level": "warning", "message": {"text": "Mark assemblies with a neutral language."}}
        if uri is not None:
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 5}}}]
        return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "csc"}}, "results": [result]}]})

    target = tmp_path / "target"
    for project in ("A/App.csproj", "B/App.csproj", "Web.App/Web.App.csproj"):
        (target / project).parent.mkdir(parents=True, exist_ok=True)
        (target / project).write_text("<Project />\n", encoding="utf-8")
    out = tmp_path / "out"
    logs = {
        # Two projects with one name write two logs, each under its own project file (#542).
        "A/App.csproj/net10.0.sarif": log("CA5351", "file:///work/src/A/Digest.cs"),
        "B/App.csproj/net10.0.sarif": log("CA5351", "file:///work/src/B/Digest.cs"),
        # A result with no location names the project file of its log, with no line (#539).
        "Web.App/Web.App.csproj/net10.0.sarif": log("CA1824"),
        # A log at the top, under a folder that is no project file, or under a project the target lacks, has none.
        "Flat.net10.0.sarif": log("CA1001"),
        "Web.App/net10.0.sarif": log("CA2000"),
        "Gone/Gone.csproj/net10.0.sarif": log("CA2213"),
    }
    for relative, text in logs.items():
        (out / relative).parent.mkdir(parents=True, exist_ok=True)
        (out / relative).write_text(text, encoding="utf-8")
    findings = dotnet_sarif.to_findings_from_dir(out, source_root=target)
    assert sorted((item.rule_id, item.uri, item.start_line) for item in findings) == [
        ("CA1824", "Web.App/Web.App.csproj", None), ("CA5351", "A/Digest.cs", 5), ("CA5351", "B/Digest.cs", 5)]


def test_converter_keeps_each_analyzer_rule_and_compiler_warning() -> None:
    findings = dotnet_sarif.to_findings(_COMPILER_SARIF, mount_prefix="/work/src")
    by_rule = {f.rule_id: f for f in findings}
    assert "CA3001" in by_rule  # built-in security CA rule
    assert "SCS0002" in by_rule  # Security Code Scan
    assert "RCS1021" in by_rule  # Roslynator, kept as a note
    # Each compiler warning is reported, as a compiler runs with its warnings on (#546). An unused variable is
    # maintainability, so it is a note.
    assert by_rule["CS0168"].level == "note"


def test_converter_maps_roslynator_to_note() -> None:
    findings = dotnet_sarif.to_findings(_COMPILER_SARIF, mount_prefix="/work/src")
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["RCS1021"].level == "note"
    assert by_rule["CA3001"].level == "warning"


def test_converter_maps_performance_rules_to_note_even_at_warning() -> None:
    # A performance rule (the CA18xx range) belongs to the performance category,
    # not security, so it is a note even when the build raises it as a warning.
    log = json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "CA1822",
                            "level": "warning",
                            "message": {"text": "Member can be marked as static."},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "file:///work/src/Util.cs"},
                                        "region": {"startLine": 3},
                                    }
                                }
                            ],
                        }
                    ]
                }
            ],
        }
    )
    findings = dotnet_sarif.to_findings(log, mount_prefix="/work/src")
    assert [f.level for f in findings] == ["note"]


def test_converter_lowers_the_dispose_rules_to_a_note() -> None:
    # The dispose rules serve taxonomy row T08-12, in category 8, so they are
    # notes, like each finding in that category.
    results = [
        {
            "ruleId": rule,
            "level": "warning",
            "message": {"text": "Dispose the object."},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/Leak.cs"},
                                                "region": {"startLine": line}}}],
        }
        for line, rule in enumerate(("CA2000", "CA2213", "CA1001"), start=1)
    ]
    log = json.dumps({"version": "2.1.0", "runs": [{"results": results}]})
    findings = dotnet_sarif.to_findings(log, mount_prefix="/work/src")
    assert {(f.rule_id, f.level) for f in findings} == {
        ("CA2000", "note"),
        ("CA2213", "note"),
        ("CA1001", "note"),
    }


@pytest.mark.parametrize(("rule", "category"), [("CA2000", "8"), ("RCS1021", "6"), ("CA1822", "8")])
def test_a_category_off_the_note_list_keeps_the_compiler_level(rule: str, category: str) -> None:
    result = {
        "ruleId": rule,
        "level": "warning",
        "message": {"text": "m"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/A.cs"},
                                            "region": {"startLine": 1}}}],
    }
    log = json.dumps({"version": "2.1.0", "runs": [{"results": [result]}]})
    others = frozenset({"6", "8"}) - {category}
    findings = dotnet_sarif.to_findings(log, mount_prefix="/work/src", note_categories=others)
    assert [(f.rule_id, f.level) for f in findings] == [(rule, "warning")]


def test_rule_selection_file_turns_on_the_dispose_rules() -> None:
    # The image applies forepass.globalconfig to every scan build. It must stay
    # global and name each T08-12 rule, and analyzers.props must add it.
    image = Path(__file__).resolve().parents[3] / "containers" / "dotnet"
    selection = (image / "forepass.globalconfig").read_text(encoding="utf-8")
    assert "is_global = true" in selection
    for rule in ("CA2000", "CA2213", "CA1001"):
        assert f"dotnet_diagnostic.{rule}.severity = warning" in selection
    props = (image / "analyzers.props").read_text(encoding="utf-8")
    assert '<GlobalAnalyzerConfigFiles Include="/forepass/forepass.globalconfig" />' in props


def test_converter_strips_the_file_scheme_and_mount_prefix() -> None:
    findings = dotnet_sarif.to_findings(_COMPILER_SARIF, mount_prefix="/work/src")
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["CA3001"].uri == "Data/Db.cs"
    assert by_rule["CA3001"].start_line == 12


def test_converter_never_reads_the_region_snippet() -> None:
    findings = dotnet_sarif.to_findings(_COMPILER_SARIF, mount_prefix="/work/src")
    for finding in findings:
        assert "SUPERSECRET" not in finding.message
        assert "SUPERSECRET" not in finding.uri


def test_converter_reads_a_directory_of_sarif_files(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "App.net10.0.sarif").write_text(_COMPILER_SARIF, encoding="utf-8")
    (out / "App.net9.0.sarif").write_text(_COMPILER_SARIF, encoding="utf-8")
    findings = dotnet_sarif.to_findings_from_dir(out, mount_prefix="/work/src")
    # The same finding from two frameworks collapses to one per rule and line.
    rule_ids = sorted({f.rule_id for f in findings})
    assert rule_ids == ["CA3001", "CS0168", "RCS1021", "SCS0002"]


# ---- The disabled-analyzer reader ----

def test_disabled_reader_finds_editorconfig_none_severity(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / ".editorconfig").write_text(
        "[*.cs]\ndotnet_diagnostic.CA3001.severity = none\ndotnet_diagnostic.CS0168.severity = none\n",
        encoding="utf-8",
    )
    notes = dotnet_suppressions.disabled_notes(target)
    rules_mentioned = " ".join(n.message for n in notes)
    assert "CA3001" in rules_mentioned  # a security rule disabled is reported
    assert "CS0168" in rules_mentioned  # each compiler warning is reported, so hiding one is noted (#546)
    assert all(n.level == "note" for n in notes)


def test_disabled_reader_finds_nowarn_in_a_project(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "App.csproj").write_text(
        "<Project><PropertyGroup><NoWarn>SCS0002;CA5350;CS1591</NoWarn></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    notes = dotnet_suppressions.disabled_notes(target)
    mentioned = " ".join(n.message for n in notes)
    assert "SCS0002" in mentioned
    assert "CA5350" in mentioned
    assert "CS1591" in mentioned


def test_disabled_reader_finds_a_disabled_logic_warning(tmp_path: Path) -> None:
    # NoWarn takes a compiler warning with or without its prefix. The SDK's own default, CS1701 and CS1702, stays
    # off, so it gets no note (#546).
    target = tmp_path / "t"
    target.mkdir()
    (target / "App.csproj").write_text(
        "<Project><PropertyGroup><NoWarn>1701;1702;1718;CS0472;1591</NoWarn></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    (target / ".editorconfig").write_text("[*.cs]\ndotnet_diagnostic.CS1717.severity = none\n", encoding="utf-8")
    mentioned = " ".join(n.message for n in dotnet_suppressions.disabled_notes(target))
    assert "CS1718" in mentioned
    assert "CS0472" in mentioned
    assert "CS1717" in mentioned
    assert "CS1591" in mentioned
    assert "CS1701" not in mentioned and "CS1702" not in mentioned


@pytest.mark.parametrize(("rule", "level"), [
    ("CA2242", "warning"), ("RCS1215", "warning"), ("CS1718", "warning"), ("CS0168", "note"), ("CS8602", "warning"),
    ("CS0618", "note"), ("CS1591", "note"),
])
def test_a_logic_rule_keeps_the_compiler_level_and_other_compiler_warnings_take_their_category(
        rule: str, level: str | None) -> None:
    result = {
        "ruleId": rule,
        "level": "warning",
        "message": {"text": "m"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/A.cs"},
                                            "region": {"startLine": 1}}}],
    }
    log = json.dumps({"version": "2.1.0", "runs": [{"results": [result]}]})
    findings = dotnet_sarif.to_findings(log, mount_prefix="/work/src")
    assert [f.level for f in findings] == ([level] if level else [])


@pytest.mark.parametrize(("rule", "category"), [
    # A SYSLIB0 ID marks an API that the runtime made obsolete, as CS0618 does for any API (#546).
    ("SYSLIB0011", "6"), ("SYSLIB0014", "6"), ("CS0618", "6"),
    # A SYSLIB1 rule comes from a source generator's analyzer, and takes its analyzer's category.
    ("SYSLIB1045", "8"), ("SYSLIB1099", "19"),
])
def test_an_obsolete_runtime_api_is_maintainability(rule: str, category: str) -> None:
    assert categories.CategoryMap().category_of("dotnet", rule) == category


@pytest.mark.parametrize(("settings", "expected"), [
    # By default, a taste rule is dropped and a Hidden rule is a note, per decision D49 (#546).
    ({}, {"CA3001", "CS0168", "RCS1021", "SCS0002"}),
    ({"taste_rules": "report"}, {"CA3001", "CS0168", "RCS1021", "SCS0002", "RCS1001"}),
    # CA3001 is Hidden in the image's table, which these tests fake.
    ({"hidden_rules": "drop"}, {"CS0168", "RCS1021", "SCS0002"}),
])
def test_the_settings_drop_taste_and_hidden_rules(tmp_path: Path, settings: dict, expected: set[str]) -> None:
    log = json.loads(_COMPILER_SARIF)
    taste = json.loads(json.dumps(log["runs"][0]["results"][2]))
    taste["ruleId"] = "RCS1001"
    log["runs"][0]["results"].append(taste)
    config = configuration.Configuration(raw={"network": {"dotnet": "restore"}, **settings})
    result = _runner(_FakeCommandRunner(sarif_text=json.dumps(log)), config).run(
        _context(tmp_path, _project_target(tmp_path)))
    assert {item["ruleId"] for item in result.sarif["runs"][0]["results"]} == expected


def test_rule_selection_file_sets_each_rule_of_the_list_at_its_authors_severity() -> None:
    image = Path(__file__).resolve().parents[3] / "containers" / "dotnet"
    selection = (image / "forepass.globalconfig").read_text(encoding="utf-8")
    assert "is_global = true" in selection
    set_to = dict(re.findall(r"^dotnet_diagnostic\.(\w+)\.severity = (\w+)$", selection, flags=re.MULTILINE))
    # Each rule of the list has one line, and nothing else has one (#546).
    assert set(set_to) == set(categories.DOTNET_RULES)
    expected = {"Hidden": "suggestion", "Info": "suggestion", "Warning": "warning", "Error": "error"}
    for rule, item in categories.DOTNET_RULES.items():
        if item.decision == "off":
            assert set_to[rule] == "none", rule
        elif rule in categories.DOTNET_LOGIC_RULES or rule in categories.DOTNET_DISPOSE_RULES:
            assert set_to[rule] in ("warning", "error"), rule
        else:
            assert set_to[rule] == expected[item.severity], rule
    # A rule stays off only for a recorded reason, per decision D49.
    assert {item.reason for item in categories.DOTNET_RULES.values() if item.decision == "off"} <= {
        "fadeout", "configuration", "release-disabled", "release-obsolete"}
    assert {item.reason for item in categories.DOTNET_RULES.values() if item.decision == "taste"} <= {
        "naming", "style", "formatting"}


@pytest.mark.parametrize(("name", "nowarn", "expected"), [
    # A Visual Basic project names its compiler's warnings by number, and its SDK's defaults stay off (#551).
    ("App.vbproj", "41999,42016,42017,42018,42019,42020,42021,42022,42032,42036;BC41997;42104;BC42024",
     {"BC42104", "BC42024"}),
    # A number of an F# project names an F# warning, which no analyzer of the image reports.
    ("App.fsproj", "3370;1182", set()),
    # A props file can apply to either language: four digits name a C# warning, and five a Visual Basic one.
    ("Directory.Build.props", "1718;42104;01718", {"CS1718", "BC42104"}),
    ("App.csproj", "1718;42104", {"CS1718"}),
])
def test_a_nowarn_number_names_the_warning_of_its_project_s_language(
        tmp_path: Path, name: str, nowarn: str, expected: set[str]) -> None:
    (tmp_path / name).write_text(f"<Project><PropertyGroup><NoWarn>{nowarn}</NoWarn></PropertyGroup></Project>\n",
                                 encoding="utf-8")
    found = {(note.fingerprint_key or "").split(":", 1)[0] for note in dotnet_suppressions.disabled_notes(tmp_path)}
    assert found == expected


@pytest.mark.parametrize(("rule", "category"), [
    # A Visual Basic compiler warning takes the category of its C# counterpart (#551).
    ("BC42104", "19"), ("BC42024", "6"), ("BC40000", "6"), ("BC42309", "6"), ("BC42311", "19"),
    # An error of the Visual Basic compiler fails the build, and is no finding.
    ("BC30451", None),
])
def test_a_visual_basic_compiler_warning_takes_its_category(rule: str, category: str | None) -> None:
    assert categories.CategoryMap().category_of("dotnet", rule) == category


def test_disabled_reader_quiet_when_nothing_disabled(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "App.csproj").write_text("<Project></Project>\n", encoding="utf-8")
    assert dotnet_suppressions.disabled_notes(target) == []


# ---- The runner ----

def test_runner_identity() -> None:
    runner = _runner(_FakeCommandRunner())
    assert runner.name == "dotnet"
    assert isinstance(runner, base.Runner)


def test_run_converts_the_build_sarif_and_reports_ran(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    fake = _FakeCommandRunner()
    result = _runner(fake).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    rule_ids = {r["ruleId"] for r in result.sarif["runs"][0]["results"]}
    # A compiler warning is reported too, in its category (#546).
    assert {"CA3001", "SCS0002", "RCS1021", "CS0168"} <= rule_ids
    # The secret from the region snippet reaches no result.
    assert "SUPERSECRET" not in json.dumps(result.sarif)


def test_run_restores_with_network_then_builds_offline(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path, target))
    restore_calls = [c for c in fake.calls if "restore" in c]
    build_calls = [c for c in fake.calls if "build" in c]
    assert restore_calls and build_calls
    # The restore omits the network flag, so the runtime opens its default network.
    assert "--network" not in restore_calls[0]
    # The build runs with no network at all.
    build = build_calls[0]
    assert build[build.index("--network") + 1] == "none"
    # The self-built image is a local tag. Neither step may pull it from a registry.
    assert build[build.index("--pull") + 1] == "never"
    assert restore_calls[0][restore_calls[0].index("--pull") + 1] == "never"
    assert "--no-restore" in build
    # Both steps pass the image's response file, and no Directory.Build.rsp of the target (#542).
    assert build[-2:] == restore_calls[0][-2:] == ["-noAutoResponse", "@/forepass/scan.rsp"]
    assert "forepass/dotnet:10.0" in build


def test_the_response_file_imports_both_hooks_and_only_the_targets_file_sets_the_log_path() -> None:
    image = Path(__file__).resolve().parents[3] / "containers" / "dotnet"
    switches = [line for line in (image / "scan.rsp").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")]
    assert switches[:2] == ["-p:CustomAfterMicrosoftCommonProps=/forepass/analyzers.props",
                            "-p:CustomAfterMicrosoftCommonTargets=/forepass/analyzers.targets"]
    # The switches that run the analyzers are global properties, which a project body cannot change (#541).
    for switch in ("RunAnalyzers=true", "RunAnalyzersDuringBuild=true", "EnableNETAnalyzers=true",
                   "AnalysisLevel=latest", "AnalysisMode=None", "TreatWarningsAsErrors=false",
                   "MSBuildTreatWarningsAsErrors=false", "CodeAnalysisTreatWarningsAsErrors=false",
                   "WarningsAsErrors="):
        assert f"-p:{switch}" in switches
    props = (image / "analyzers.props").read_text(encoding="utf-8")
    assert "<RunAnalyzers>" not in props and "<AnalysisModeSecurity>" not in props
    # The log path is set after the project body, under the project's own folder, so no project overrides it and
    # two projects with one name never share a log (#542).
    assert "<ErrorLog>" not in (image / "analyzers.props").read_text(encoding="utf-8")
    targets = (image / "analyzers.targets").read_text(encoding="utf-8")
    assert 'BeforeTargets="CoreCompile"' in targets
    assert "<ErrorLog>$(ForePassLogFolder)/$(TargetFramework).sarif,version=2.1</ErrorLog>" in targets
    assert "<ForePassLogFolder>/work/out/$(ForePassProject)</ForePassLogFolder>" in targets
    # A warning level below 4 hides analyzer findings, so the compile never runs below it (#541).
    assert "<WarningLevel Condition=\"'$(WarningLevel)' != '' and $(WarningLevel) &lt; 4\">4</WarningLevel>" in targets


_OFFLINE = configuration.Configuration(raw={"network": {"dotnet": "offline"}})
_NU1301 = "/work/src/App.csproj : error NU1301: Unable to load the service index for source.\n"


def test_the_grant_offline_restores_and_builds_with_the_network_off(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    fake = _FakeCommandRunner()
    result = _runner(fake, config=_OFFLINE).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    # The user consented to the build, not to the network (#537).
    for call in fake.calls:
        assert call[call.index("--network") + 1] == "none"
    assert [call for call in fake.calls if "restore" in call] and [call for call in fake.calls if "build" in call]


def test_an_offline_restore_that_needs_the_network_asks_for_the_grant_restore(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    fake = _FakeCommandRunner(restore_exit=1, restore_stdout=_NU1301)
    result = _runner(fake, config=_OFFLINE).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED
    assert base.awaits_setting(result) and 'dotnet = "restore"' in result.message
    # Another failed restore is no question of the network, so the skip names the failed build.
    other = _runner(_FakeCommandRunner(restore_exit=1, restore_stdout="App.csproj : error MSB4025: The file is bad."),
                    config=_OFFLINE)
    other_result = other.run(_context(tmp_path / "other", _project_target(tmp_path / "other")))
    assert not base.awaits_setting(other_result)
    assert other_result.message.startswith("The .NET build did not complete")
    assert other_result.message.endswith("The errors were MSB4025.")
    # Under the grant "restore", the same failure is no question of the grant.
    online = _runner(_FakeCommandRunner(restore_exit=1, restore_stdout=_NU1301)).run(
        _context(tmp_path / "online", _project_target(tmp_path / "online")))
    assert not base.awaits_setting(online)


def test_a_project_that_needs_the_network_is_named_when_another_project_builds(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    (target / "Web").mkdir()
    (target / "Web" / "Web.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n", encoding="utf-8")
    fake = _FakeCommandRunner(restore_fails_for="Web/Web.csproj", restore_stdout=_NU1301)
    result = _runner(fake, config=_OFFLINE).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    assert "1 project(s) need packages from the network" in result.message
    assert result.unchecked_paths == frozenset({"Web/"})


def test_run_cleans_up_the_scratch_copy(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    fake = _FakeCommandRunner()
    context = _context(tmp_path, target)
    _runner(fake).run(context)
    # The whole scratch directory is removed, not only this runner's folder.
    assert not (context.layout.run_dir / "scratch").exists()


def test_run_does_not_recurse_into_an_output_folder_inside_the_target(tmp_path: Path) -> None:
    # The output folder sits inside the target, under a name that is not a
    # default skip directory. The scratch copy must skip it by resolved path, so
    # it does not recurse into its own destination and overflow the path.
    target = _project_target(tmp_path)
    layout = output_layout.OutputLayout(output_root=target / "reports", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout)
    result = _runner(_FakeCommandRunner()).run(context)
    assert result.status is base.RunnerStatus.RAN
    assert not (layout.run_dir / "scratch").exists()


def test_run_skips_when_the_scratch_copy_fails(tmp_path: Path, monkeypatch) -> None:
    target = _project_target(tmp_path)

    def boom(*args, **kwargs):
        raise OSError("a file could not be read")

    monkeypatch.setattr(dotnet.shutil, "copytree", boom)
    result = _runner(_FakeCommandRunner()).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED


def test_run_skips_when_the_network_is_not_granted(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    fake = _FakeCommandRunner()
    result = _runner(fake, config=configuration.Configuration(raw={})).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "network" in result.message.lower()
    assert not fake.calls  # it never ran a container
    assert base.awaits_setting(result)
    off = _runner(fake, config=configuration.Configuration(raw={"network": {"dotnet": "none"}}))
    assert off.run(_context(tmp_path, target)).declined


def test_run_skips_when_there_is_no_dotnet_project(tmp_path: Path) -> None:
    target = tmp_path / "python-only"
    target.mkdir()
    (target / "app.py").write_text("print(1)\n", encoding="utf-8")
    result = _runner(_FakeCommandRunner()).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED
    assert ".net" in result.message.lower() or "project" in result.message.lower()


def test_run_skips_with_a_build_hint_when_the_image_is_missing(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    # Make the restore look like a missing image through its stderr markers.
    fake_missing = _FakeCommandRunner()

    def run_missing(args, *, timeout=None):
        fake_missing.calls.append(list(args))
        return process.CommandResult(
            exit_code=125, stdout="", stderr="docker: Error response from daemon: No such image: forepass/dotnet:10.0"
        )

    fake_missing.run = run_missing  # type: ignore[method-assign]
    result = _runner(fake_missing).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "build" in result.message.lower()


def test_run_skips_when_the_build_fails_without_sarif(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    fake = _FakeCommandRunner(build_exit=1, sarif_text="",
                              build_stdout='/work/src/Types.cs(3,14): error CS0101: The namespace "N" already has "S"\n'
                                           "/work/src/App.csproj : error MSB4018: The task failed.\n")
    result = _runner(fake).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED
    # The message names the codes of the errors, and never their text, which can quote the target's code. Only a
    # project for the .NET Framework gets the hint about the Linux SDK.
    assert result.message.endswith("The errors were CS0101, MSB4018.")
    framework = _FakeCommandRunner(build_exit=1, sarif_text="",
                                   build_stdout="App.csproj : error MSB3644: The reference assemblies were not found.")
    framework_result = _runner(framework).run(_context(tmp_path / "f", _project_target(tmp_path / "f")))
    assert framework_result.message.endswith(
        "The errors were MSB3644. A .NET Framework project does not build on the Linux SDK.")


class _PartlyFailingRunner(_FakeCommandRunner):
    """A build that fails but still writes SARIF for the code that compiled, as a Razor error does."""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        argv = list(args)
        if "build" in argv:
            self.calls.append(argv)
            self._write_sarif(argv)
            return process.CommandResult(exit_code=1, stdout="", stderr="")
        return super().run(args, timeout=timeout)


def test_a_failed_build_with_findings_is_named_in_the_message(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    result = _runner(_PartlyFailingRunner()).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    assert result.sarif["runs"][0]["results"]
    assert "did not complete, so the findings cover only the code that compiled" in result.message
    # The project did not build, so its earlier findings are not fixed (#503).
    assert result.unchecked_paths == frozenset({"/"}) and base.incomplete(result)


def test_a_build_that_writes_no_sarif_log_did_not_check(tmp_path: Path) -> None:
    # Each project that builds writes a SARIF log, even with no finding, so none is no clean check (#503).
    for index, text in enumerate(("", "{")):
        root = tmp_path / str(index)
        result = _runner(_FakeCommandRunner(sarif_text=text)).run(_context(root, _project_target(root)))
        assert result.status is base.RunnerStatus.FAILED and "could not read" in result.message


def test_one_broken_sarif_log_keeps_the_others_and_checks_nothing_for_sure(tmp_path: Path) -> None:
    class _TwoLogs(_FakeCommandRunner):
        def _write_sarif(self, argv: Sequence[str]) -> None:
            super()._write_sarif(argv)
            (_work_mount_source(argv) / "out" / "Other.net10.0.sarif").write_text("{", encoding="utf-8")

    result = _runner(_TwoLogs()).run(_context(tmp_path, _project_target(tmp_path)))
    assert result.status is base.RunnerStatus.RAN and result.sarif["runs"][0]["results"]
    assert result.unchecked_paths == frozenset({"/"}) and "1 SARIF log(s) did not parse" in result.message


def test_a_broken_log_under_its_project_leaves_only_that_project_unchecked(tmp_path: Path) -> None:
    class _ProjectLog(_FakeCommandRunner):
        def _write_sarif(self, argv: Sequence[str]) -> None:
            super()._write_sarif(argv)
            log = _work_mount_source(argv) / "out" / "Lib" / "Lib.csproj" / "net10.0.sarif"
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text("{", encoding="utf-8")

    target = _project_target(tmp_path)
    (target / "Lib").mkdir()
    (target / "Lib" / "Lib.csproj").write_text("<Project />\n", encoding="utf-8")
    result = _runner(_ProjectLog()).run(_context(tmp_path, target))
    # The log's folder names its project, so the rest of the target stays checked (#542).
    assert result.status is base.RunnerStatus.RAN and result.unchecked_paths == frozenset({"Lib/"})


def test_run_skips_when_the_runtime_is_absent(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    fake = _FakeCommandRunner(raises=process.CommandNotFoundError("docker not found"))
    assert _runner(fake).run(_context(tmp_path, target)).status is base.RunnerStatus.SKIPPED


def test_run_reports_disabled_analyzers_as_notes(tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    (target / ".editorconfig").write_text(
        "[*.cs]\ndotnet_diagnostic.CA5350.severity = none\n", encoding="utf-8"
    )
    fake = _FakeCommandRunner()
    result = _runner(fake).run(_context(tmp_path, target))
    messages = " ".join(r["message"]["text"] for r in result.sarif["runs"][0]["results"])
    assert "CA5350" in messages


_SUPPRESSED_SARIF = json.dumps({
    "version": "2.1.0",
    "runs": [{"results": [
        {"ruleId": "CA5351", "level": "warning", "message": {"text": "MD5"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/Hash.cs"},
                                             "region": {"startLine": 8}}}]},
        {"ruleId": "CA5351", "level": "warning", "message": {"text": "MD5"},
         "suppressions": [{"kind": "inSource", "properties": {"suppressionType": "Pragma Directive"}}],
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/Hash.cs"},
                                             "region": {"startLine": 11}}}]},
        {"ruleId": "CA5351", "level": "warning", "message": {"text": "MD5"},
         "suppressions": [{"kind": "inSource", "justification": "A cache key only"}],
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/Hash.cs"},
                                             "region": {"startLine": 15}}}]},
    ]}],
})


def test_the_default_mode_drops_a_result_that_the_source_suppressed() -> None:
    findings = dotnet_sarif.to_findings(_SUPPRESSED_SARIF, mount_prefix="/work/src")
    assert [finding.start_line for finding in findings] == [8]


def test_a_strict_mode_keeps_a_result_that_the_source_suppressed() -> None:
    findings = dotnet_sarif.to_findings(_SUPPRESSED_SARIF, mount_prefix="/work/src", honor_in_source=False)
    assert [finding.start_line for finding in findings] == [8, 11, 15]



def test_a_dotnet_result_without_a_level_takes_the_level_of_its_rule() -> None:
    log = json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "csc", "rules": [{"id": "CA5351", "defaultConfiguration": {"level": "error"}}]}},
        "results": [{"ruleId": "CA5351", "message": {"text": "m"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/Program.cs"},
                                  "region": {"startLine": 8}}}]}],
    }]})
    assert [finding.level for finding in dotnet_sarif.to_findings(log)] == ["error"]


# ---- Settings of the target that hide findings (#541) ----

def _log_with(rules: list[dict], results: list[dict] | None = None) -> str:
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "csc", "rules": rules}},
                                                     "results": results or []}]})


_HIDDEN = {"isEverSuppressed": "true", "suppressionKinds": ["external"]}


class _Logs(_FakeCommandRunner):
    """Writes one log for each project that the test names, under the folder that names its project file."""

    def __init__(self, logs: dict[str, str], inputs: dict[str, str] | None = None, **kwargs) -> None:
        super().__init__(**kwargs)
        self.logs = logs
        self.inputs = inputs or {}
        self.editorconfigs: dict[str, str] = {}

    def _write_sarif(self, argv: Sequence[str]) -> None:
        work = _work_mount_source(argv)
        for project, text in self.logs.items():
            (work / "out" / project).mkdir(parents=True, exist_ok=True)
            (work / "out" / project / "net10.0.sarif").write_text(text, encoding="utf-8")
        # The build's record of the compiler's inputs sits beside the log.
        for project, text in self.inputs.items():
            (work / "out" / project / "net10.0.inputs").write_text(text, encoding="utf-8")
        self.editorconfigs = {path.relative_to(work / "src").as_posix(): path.read_text(encoding="utf-8")
                              for path in (work / "src").rglob(".editorconfig")}


def _two_projects(tmp_path: Path) -> Path:
    target = _project_target(tmp_path)
    (target / "Lib").mkdir()
    (target / "Lib" / "Lib.csproj").write_text("<Project />\n", encoding="utf-8")
    return target


def test_a_rule_that_a_project_configuration_hides_gets_a_note_unless_a_static_note_names_it(tmp_path: Path) -> None:
    hidden = [dict(rule, properties=_HIDDEN) if rule["id"] != "RCS1021" else rule for rule in _BASELINE_RULES]
    target = _two_projects(tmp_path)
    # The static reader names CA3001 as off for Lib, so only the rules that it cannot see get a note from the log.
    (target / "Lib" / ".editorconfig").write_text("[*.cs]\ndotnet_diagnostic.CA3001.severity = none\n",
                                                  encoding="utf-8")
    fake = _Logs({"App.csproj": _log_with(hidden), "Lib/Lib.csproj": _log_with(hidden)})
    result = _runner(fake).run(_context(tmp_path, target))
    notes = sorted((item["message"]["text"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
                   for item in result.sarif["runs"][0]["results"] if item["ruleId"] == "dotnet.analyzer-disabled")
    assert notes == [
        ("Analyzer CA3001 is disabled in Lib/.editorconfig, so this scan could not report it.", "Lib/.editorconfig"),
        ("The build configuration of App.csproj lowers or disables analyzer CA3001, so this scan may not report all "
         "of its findings.", "App.csproj"),
        ("The build configuration of App.csproj lowers or disables analyzer SCS0002, so this scan may not report all "
         "of its findings.", "App.csproj"),
        ("The build configuration of Lib/Lib.csproj lowers or disables analyzer SCS0002, so this scan may not report "
         "all of its findings.", "Lib/Lib.csproj"),
    ]
    assert result.unchecked_paths == frozenset()


def test_a_project_whose_log_lacks_a_rule_of_the_baseline_or_that_wrote_no_log_was_not_checked(
        tmp_path: Path) -> None:
    target = _two_projects(tmp_path)
    (target / "Web").mkdir()
    (target / "Web" / "Web.vbproj").write_text("<Project />\n", encoding="utf-8")
    (target / "Tool").mkdir()
    (target / "Tool" / "Tool.vbproj").write_text("<Project />\n", encoding="utf-8")
    (target / "Fun").mkdir()
    (target / "Fun" / "Fun.fsproj").write_text("<Project />\n", encoding="utf-8")
    (target / "Extra").mkdir()
    (target / "Extra" / "Extra.csproj").write_text("<Project />\n", encoding="utf-8")
    vb = [rule for rule in _BASELINE_RULES if not rule["id"].startswith("RCS")]
    fake = _Logs({
        "App.csproj": _COMPILER_SARIF,
        # A project that kept the analyzers out of its build, such as with TreatAsLocalProperty, has no descriptor.
        "Lib/Lib.csproj": _log_with([]),
        # Roslynator reads only C#, so a Visual Basic log needs the Security Code Scan rules and some CA rule.
        "Web/Web.vbproj": _log_with(vb),
        "Tool/Tool.vbproj": _log_with([rule for rule in vb if not rule["id"].startswith("CA")]),
    })
    result = _runner(fake).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    # Extra and the F# project wrote no log, such as a project outside each solution, so they were not checked.
    assert result.unchecked_paths == frozenset({"Lib/", "Tool/", "Extra/", "Fun/"})
    assert "did not run in full in 2 project(s), so this scan did not check them: Lib/Lib.csproj, Tool/Tool.vbproj." \
        in result.message
    assert ("2 project(s) wrote no SARIF log, so the analyzers did not check them: Extra/Extra.csproj, "
            "Fun/Fun.fsproj.") in result.message


def test_a_finding_keeps_the_level_of_the_baseline_when_the_target_lowers_it(tmp_path: Path) -> None:
    lowered = json.loads(_log_with(_BASELINE_RULES, [
        {"ruleId": "CA3001", "level": "note", "message": {"text": "Review code for SQL injection."},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/Data/Db.cs"},
                                             "region": {"startLine": 3}}}]},
        {"ruleId": "CS1718", "level": "note", "message": {"text": "Comparison made to the same variable."},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/Data/Db.cs"},
                                             "region": {"startLine": 5}}}]}]))
    # The severity suggestion on a rule that is Hidden by default writes an override of "note".
    lowered["runs"][0]["invocations"] = [{"ruleConfigurationOverrides": [
        {"descriptor": {"id": "CA3001", "index": 0}, "configuration": {"level": "note"}}]}]
    result = _runner(_Logs({"App.csproj": json.dumps(lowered)})).run(_context(tmp_path, _project_target(tmp_path)))
    # The baseline reports CA3001 as a warning, and the compiler's logic warnings stay warnings (#541).
    assert sorted((item["ruleId"], item["level"]) for item in result.sarif["runs"][0]["results"]) == [
        ("CA3001", "warning"), ("CS1718", "warning"), ("dotnet.analyzer-disabled", "note")]


@pytest.mark.parametrize(("baseline", "status", "text"), [
    ("", base.RunnerStatus.FAILED, "could not read"),
    (_log_with([]), base.RunnerStatus.FAILED, "reports no rule"),
])
def test_an_image_with_no_readable_baseline_does_not_run(tmp_path: Path, baseline: str, status: base.RunnerStatus,
                                                         text: str) -> None:
    fake = _FakeCommandRunner(baseline=baseline)
    result = _runner(fake).run(_context(tmp_path, _project_target(tmp_path)))
    assert result.status is status and text in result.message
    assert not any("build" in call for call in fake.calls)


def test_the_build_always_compiles(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(tmp_path, _project_target(tmp_path)))
    build = next(call for call in fake.calls if "build" in call)
    # A target can hold build output that looks current, which would skip the compile and its log (#541).
    assert build[build.index("build"):build.index("build") + 3] == ["build", "--no-restore", "--no-incremental"]


@pytest.mark.parametrize("mode", ["check", "skip"])
def test_the_setting_dotnet_generated_code_decides_whether_the_copy_overrides_each_marker(
        tmp_path: Path, mode: str) -> None:
    target = _two_projects(tmp_path)
    (target / "Lib" / ".editorconfig").write_text("[*.cs]\ngenerated_code = true\n", encoding="utf-8")
    (target / "Lib" / "Digest.g.cs").write_text("namespace Lib;\n", encoding="utf-8")
    (target / "Lib" / "Tool.cs").write_text(
        "namespace Lib;\n\n[System.CodeDom.Compiler.GeneratedCode(\"tool\", \"1\")]\npublic class Tool\n{\n}\n",
        encoding="utf-8")
    outside = tmp_path / "outside.editorconfig"
    outside.write_text("root = true\n", encoding="utf-8")
    (target / "Data" / ".editorconfig").symlink_to(outside)
    # A project's folder with no .editorconfig gets one, so its own obj stays generated.
    (target / "Extra").mkdir()
    (target / "Extra" / "Extra.csproj").write_text("<Project />\n", encoding="utf-8")
    fake = _Logs({"App.csproj": _COMPILER_SARIF, "Lib/Lib.csproj": _COMPILER_SARIF,
                  "Extra/Extra.csproj": _COMPILER_SARIF})
    config = configuration.Configuration(raw={"network": {"dotnet": "offline"}, "dotnet_generated_code": mode})
    result = _runner(fake, config).run(_context(tmp_path, target))
    notes = sorted((item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                    item["locations"][0]["physicalLocation"].get("region", {}).get("startLine"))
                   for item in result.sarif["runs"][0]["results"] if item["ruleId"] == "dotnet.generated-code")
    section = "[*.{cs,vb}]\ngenerated_code = false\n"
    output = "\n# ForePass: a source generator writes the code under obj.\n[obj/**]\ngenerated_code = true\n"
    if mode == "check":
        # Each .editorconfig of the copy ends with a section that marks no file generated, and the root gets one.
        assert set(fake.editorconfigs) == {".editorconfig", "Lib/.editorconfig", "Data/.editorconfig",
                                           "Extra/.editorconfig"}
        # The folder of each project keeps its own obj generated, for a source generator's output.
        assert fake.editorconfigs[".editorconfig"].endswith(section + output)
        assert fake.editorconfigs["Lib/.editorconfig"].endswith(section + output)
        assert fake.editorconfigs["Extra/.editorconfig"] == section.join(["\n\n# ForePass: check code that a marker "
                                                                          "calls generated (#541).\n", output])
        assert fake.editorconfigs["Data/.editorconfig"].endswith(section)
        assert fake.editorconfigs["Lib/.editorconfig"].startswith("[*.cs]\ngenerated_code = true\n")
        # A link is replaced, not written through, so nothing outside the scratch changes.
        assert outside.read_text(encoding="utf-8") == "root = true\n"
        # No setting reaches the attribute, so it alone gets a note.
        assert notes == [("Lib/Tool.cs", 3)]
    else:
        assert set(fake.editorconfigs) == {"Lib/.editorconfig", "Data/.editorconfig"}
        assert not any(section in text for text in fake.editorconfigs.values())
        assert notes == [("Lib/.editorconfig", None), ("Lib/Digest.g.cs", None), ("Lib/Tool.cs", 3)]


def test_the_generated_code_reader_follows_the_markers_of_roslyn(tmp_path: Path) -> None:
    files = {
        "A.Designer.cs": "class A {}\n", "B.generated.vb": "Class B\nEnd Class\n", "C.g.i.cs": "class C {}\n",
        "TemporaryGeneratedFile_1.cs": "class D {}\n", "E.cs": "// <autogenerated>\n// tool\nclass E {}\n",
        "F.cs": "/* <auto-generated/> */\nclass F {}\n",
        "G.vb": "<GeneratedCode(\"tool\", \"1\")>\nClass G\nEnd Class\n",
        "H.cs": "[assembly: global::System.CodeDom.Compiler.GeneratedCodeAttribute(\"tool\", \"1\")]\n",
        # A header after code, a word in a comment, and a plain name are not markers.
        "I.cs": "class I {}\n// <auto-generated/>\n", "J.cs": "// GeneratedCode( is a word here\nclass J {}\n",
        "Digest.cs": "class K {}\n", "Notes.txt": "<auto-generated/>\n",
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    found = {(item.uri, item.start_line) for item in dotnet_suppressions.generated_notes(tmp_path, check=False)}
    assert found == {("A.Designer.cs", None), ("B.generated.vb", None), ("C.g.i.cs", None),
                     ("TemporaryGeneratedFile_1.cs", None), ("E.cs", None), ("F.cs", None), ("G.vb", 1),
                     ("H.cs", 1)}
    assert {item.uri for item in dotnet_suppressions.generated_notes(tmp_path, check=True)} == {"G.vb", "H.cs"}


def test_the_log_evidence_counts_only_a_suppression_of_the_configuration_as_hidden() -> None:
    evidence = dotnet_sarif.log_evidence(_log_with([
        {"id": "CA5351", "properties": {"isEverSuppressed": "true", "suppressionKinds": ["external"]}},
        {"id": "CA5350", "properties": {"isEverSuppressed": "true", "suppressionKinds": ["inSource", "external"]}},
        # A SuppressMessage attribute or a pragma is a suppression in source, which ForePass reports on its own.
        {"id": "SCS0005", "properties": {"isEverSuppressed": "true", "suppressionKinds": ["inSource"]}},
        {"id": "RCS1033", "properties": {"suppressionKinds": ["external"]}},
        {"id": "CA2100"},
    ]))
    assert evidence.descriptors == {"CA5351", "CA5350", "SCS0005", "RCS1033", "CA2100"}
    assert evidence.hidden == {"CA5351", "CA5350"}


def test_the_static_reader_finds_silent_rule_sets_and_global_configs_of_any_name(tmp_path: Path) -> None:
    (tmp_path / ".editorconfig").write_text(
        "[*.cs]\ndotnet_diagnostic.CS1718.severity = silent\ndotnet_diagnostic.CA5350.severity = silentish\n",
        encoding="utf-8")
    (tmp_path / "quiet.globalconfig").write_text("is_global = true\ndotnet_diagnostic.CA5351.severity = none\n",
                                                 encoding="utf-8")
    (tmp_path / "all.globalconfig").write_text(
        "is_global = true\ndotnet_analyzer_diagnostic.category-Security.severity = silent\n", encoding="utf-8")
    (tmp_path / "r.ruleset").write_text(
        '<RuleSet><Rules AnalyzerId="x" RuleNamespace="x"><Rule Id="CS1717" Action="Hidden" />'
        '<Rule Id="SCS0005" Action="None" /><Rule Id="CA2100" Action="Warning" /></Rules></RuleSet>\n',
        encoding="utf-8")
    found = sorted(note.fingerprint_key for note in dotnet_suppressions.disabled_notes(tmp_path))
    # The compiler's log keeps no trace of its own hidden warnings, so the reader is their only check (#541).
    assert found == ["CA5351:quiet.globalconfig", "CS1717:r.ruleset", "CS1718:.editorconfig", "SCS0005:r.ruleset",
                     "all-analyzers:all.globalconfig"]


def test_the_attribute_of_generated_code_matches_each_namespace_and_place(tmp_path: Path) -> None:
    files = {
        "A.vb": "<Global.System.CodeDom.Compiler.GeneratedCodeAttribute(\"t\", \"1\")>\nClass A\nEnd Class\n",
        "B.cs": "[System.Serializable, System.CodeDom.Compiler.GeneratedCode(\"t\", \"1\")]\nclass B {}\n",
        "C.cs": "using System.CodeDom.Compiler;\n\n[\n    GeneratedCode(\"t\", \"1\")]\nclass C {}\n",
        "D.cs": "class D {}\n// [GeneratedCode(\"t\", \"1\")]\n",
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    found = {(item.uri, item.start_line) for item in dotnet_suppressions.generated_notes(tmp_path, check=True)}
    assert found == {("A.vb", 1), ("B.cs", 1), ("C.cs", 4)}


@pytest.mark.parametrize("order", [1, -1])
def test_a_rule_that_two_analyzers_describe_is_reported_at_the_higher_level(order: int) -> None:
    # In a project that allows unsafe code, two of the SDK's generators describe SYSLIB1061, one as an error and one
    # as a warning. The log lists no override for either, and the build reports the rule as an error (#546).
    descriptors = [{"id": "SYSLIB1061", "defaultConfiguration": {"level": "error"}}, {"id": "SYSLIB1061"}][::order]
    log = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "csc", "rules": descriptors}}, "results": []}]}
    defaults = dotnet_sarif.read_rule_defaults("SYSLIB1061\tError\tTrue\nSYSLIB1061\tWarning\tTrue\n")
    assert dotnet_sarif.reported_levels(json.dumps(log), defaults) == {"SYSLIB1061": "error"}


def test_the_reported_levels_read_an_override_by_the_rules_default_and_can_skip_an_unknown_rule() -> None:
    log = json.loads(_log_with([
        {"id": "RCS1033", "defaultConfiguration": {"level": "note"}},
        {"id": "RCS1032", "defaultConfiguration": {"level": "note"}},
        {"id": "CA5351", "defaultConfiguration": {"level": "note"}},
        {"id": "RCS9999", "defaultConfiguration": {"level": "note"}},
    ]))
    # The log writes an override only when the severity differs from the default (#541).
    log["runs"][0]["invocations"] = [{"ruleConfigurationOverrides": [
        {"descriptor": {"id": "RCS1033", "index": 0}, "configuration": {"level": "note"}},
        {"descriptor": {"id": "CA5351", "index": 2}, "configuration": {"level": "note"}}]}]
    defaults = dotnet_sarif.read_rule_defaults("RCS1033\tInfo\tTrue\nRCS1032\tInfo\tTrue\nCA5351\tHidden\tTrue\n")
    # An Info rule with an override of "note" is Hidden, and a Hidden rule with one is Info. A rule that the table
    # does not place keeps the log's level, so a target's own version of an analyzer gets no untrue note.
    assert dotnet_sarif.reported_levels(json.dumps(log), defaults, known_only=True) == {
        "RCS1032": "note", "CA5351": "note", "RCS9999": "note"}
    # A target's own analyzer can describe a rule that the table lacks, which only a project's log may hold.
    with pytest.raises(base.UnreadableOutput):
        dotnet_sarif.reported_levels(json.dumps(log), defaults)


def test_a_rule_that_a_project_lowers_gets_a_note_even_when_it_hides_no_finding(tmp_path: Path) -> None:
    log = json.loads(_COMPILER_SARIF)
    log["runs"][0]["results"] = []
    # The severity silent on SCS0002 writes an override of "note", and no finding is hidden yet.
    log["runs"][0]["invocations"][0]["ruleConfigurationOverrides"].append(
        {"descriptor": {"id": "SCS0002", "index": 1}, "configuration": {"level": "note"}})
    result = _runner(_Logs({"App.csproj": json.dumps(log)})).run(_context(tmp_path, _project_target(tmp_path)))
    assert [(item["ruleId"], item["message"]["text"]) for item in result.sarif["runs"][0]["results"]] == [
        ("dotnet.analyzer-disabled", "The build configuration of App.csproj lowers or disables analyzer SCS0002, so "
                                     "this scan may not report all of its findings.")]


def test_an_analyzer_that_throws_gets_a_note_that_quotes_no_stack_trace(tmp_path: Path) -> None:
    log = json.loads(_COMPILER_SARIF)
    crash = ("Analyzer 'SecurityCodeScan.Analyzers.AthorizationAttributeDiagnosticAnalyzer' threw an exception of type "
             "'System.NullReferenceException' with message 'Object reference not set to an instance of an object.'."
             "\nException occurred with following context:\nCompilation: App\n   at /work/src/Secret.cs:line 4")
    # The compiler writes AD0001 once for each symbol where an analyzer threw, with no location (#549).
    log["runs"][0]["results"] = [
        {"ruleId": "AD0001", "level": "warning", "message": {"text": crash}},
        {"ruleId": "AD0001", "level": "warning", "message": {"text": crash}},
        {"ruleId": "AD0001", "level": "warning", "message": {"text": "Something else went wrong."}},
    ]
    result = _runner(_Logs({"App.csproj": json.dumps(log)})).run(_context(tmp_path, _project_target(tmp_path)))
    # Two results of one analyzer give one note, and a message of another form names no analyzer.
    assert sorted((item["ruleId"], item["message"]["text"]) for item in result.sarif["runs"][0]["results"]) == [
        ("dotnet.analyzer-failed", "An analyzer failed with an exception while it checked App.csproj, so this scan "
                                   "may not report all of its findings."),
        ("dotnet.analyzer-failed", "Analyzer SecurityCodeScan.Analyzers.AthorizationAttributeDiagnosticAnalyzer "
                                   "failed with System.NullReferenceException while it checked App.csproj, so this "
                                   "scan may not report all of its findings."),
    ]
    assert categories.CategoryMap().category_of("dotnet", "dotnet.analyzer-failed") == "1"
    # The project was not checked in full, so a later run does not read its earlier findings as fixed.
    assert result.unchecked_paths == frozenset({"/"})
    assert "An analyzer or a source generator failed in 1 project(s)" in result.message


# The compiler's text of AD0001, from Roslyn's AnalyzerExecutor.cs at the image's compiler: the analyzer, the
# exception, its message, the context, and the rules of the analyzer (#550).
def _analyzer_crash(analyzer: str, rules: str) -> str:
    return (f"Analyzer '{analyzer}' threw an exception of type 'System.InvalidOperationException' with message "
            "'secret-looking text'.\nException occurred with following context:\nCompilation: App\n"
            f"   at /work/src/Secret.cs:line 4\nSuppress the following diagnostics to disable this analyzer: {rules}")


@pytest.mark.parametrize(("rules", "own"), [
    # Security Code Scan's rules are ForePass's, so the scan can miss a finding of the analyzer.
    ("SCS0012, SCS0023", True),
    # An analyzer that the target adds, whose rules ForePass never reports, loses no finding of the scan.
    ("MYA0001, MYA0002", False),
    # One rule that ForePass reports is enough.
    ("MYA0001, CA2100", True),
    # A list that is not one of IDs is not read, so the failure counts as the image's own.
    ("MYA0001, <b>", True),
])
def test_only_an_analyzer_with_a_rule_that_forepass_reports_leaves_the_project_not_checked(
        tmp_path: Path, rules: str, own: bool) -> None:
    log = json.loads(_COMPILER_SARIF)
    log["runs"][0]["results"] = [{"ruleId": "AD0001", "level": "warning",
                                  "message": {"text": _analyzer_crash("Some.Analyzer", rules)}}]
    result = _runner(_Logs({"App.csproj": json.dumps(log)})).run(_context(tmp_path, _project_target(tmp_path)))
    messages = [item["message"]["text"] for item in result.sarif["runs"][0]["results"]]
    tail = ("so this scan may not report all of its findings." if own
            else "ForePass reports none of its rules, so this scan lost no finding.")
    assert messages == [f"Analyzer Some.Analyzer failed with System.InvalidOperationException while it checked "
                        f"App.csproj{',' if own else '.'} {tail}"]
    assert result.unchecked_paths == (frozenset({"/"}) if own else frozenset())


_GENERATED = ("Generator 'Gen' failed to generate source. It will not contribute to the output and compilation errors "
              "may occur as a result. Exception was of type 'InvalidOperationException'.")
_STARTED = ("Generator 'Gen' failed to initialize. It will not contribute to the output and compilation errors may "
            "occur as a result. Exception was of type 'TypeLoadException'.")
_NEWER = ("cannot be used because it references version '5.10.0.0' of the compiler, which is newer than the currently "
          "running version '5.9.0.0'.")


@pytest.mark.parametrize(("rule", "text", "message", "gap"), [
    # Each text is the compiler's format, from the resources of the image's compilers (#550). A generator's failure
    # is a gap in the scan, whoever added it, per decision D50.
    ("CS8785", _GENERATED[:-1] + " with message 'secret-looking text'.\n   at Gen.Execute() in /work/src/Gen.cs:line 9",
     _GENERATED, True),
    ("BC42502", _GENERATED[:-1] + " with message 'secret-looking text'.\n   at Gen.Execute()", _GENERATED, True),
    ("CS8784", _STARTED[:-1] + " with message 'secret-looking text'.\n   at Gen.Initialize()", _STARTED, True),
    ("BC42501", _STARTED[:-1] + " with message 'secret-looking text'.", _STARTED, True),
    # An analyzer assembly of the target loses no finding that ForePass reports.
    ("CS8032", "An instance of analyzer My.Analyzer cannot be created from /work/nuget/my/1.0/My.Analyzers.dll : "
               "secret-looking text.",
     "An instance of analyzer My.Analyzer cannot be created from My.Analyzers.dll.", False),
    ("BC42376", "An instance of analyzer My.Analyzer cannot be created from /work/src/tools/My.Analyzers.dll : "
                "secret-looking text.",
     "An instance of analyzer My.Analyzer cannot be created from My.Analyzers.dll.", False),
    ("CS8034", "Unable to load Analyzer assembly /work/src/tools/My.Analyzers.dll : secret-looking text",
     "Unable to load Analyzer assembly My.Analyzers.dll.", False),
    ("BC42378", "Unable to load analyzer assembly /work/src/tools/My.Analyzers.dll : secret-looking text.",
     "Unable to load analyzer assembly My.Analyzers.dll.", False),
    ("CS9057", f"Analyzer assembly '/work/nuget/my/1.0/My.Analyzers.dll' {_NEWER}",
     f"Analyzer assembly '/work/nuget/my/1.0/My.Analyzers.dll' {_NEWER}", False),
    # An assembly of the image, even through a path with "..", is a gap.
    ("CS8034", "Unable to load Analyzer assembly /usr/share/dotnet/sdk/10.0.403/Sdks/Microsoft.NET.Sdk/targets/../"
               "analyzers/Microsoft.CodeAnalysis.NetAnalyzers.dll : secret-looking text",
     "Unable to load Analyzer assembly Microsoft.CodeAnalysis.NetAnalyzers.dll.", True),
    ("BC42506", f"Analyzer assembly '/forepass/fallback/securitycodescan.vs2019/5.6.7/analyzers/dotnet/"
                f"SecurityCodeScan.VS2019.dll' {_NEWER}",
     f"Analyzer assembly '/forepass/fallback/securitycodescan.vs2019/5.6.7/analyzers/dotnet/"
     f"SecurityCodeScan.VS2019.dll' {_NEWER}", True),
    # A path that leaves an image folder through ".." is the target's.
    ("CS8034", "Unable to load Analyzer assembly /forepass/../work/nuget/my/1.0/My.Analyzers.dll : secret-looking text",
     "Unable to load Analyzer assembly My.Analyzers.dll.", False),
    # A text of another form keeps only the warning's ID, and names no path, so it is a gap.
    ("CS8785", "Something else: secret-looking text", "The compiler reported CS8785, a tool that did not run.", True),
    ("CS8032", "Something else: secret-looking text", "The compiler reported CS8032, a tool that did not run.", True),
])
def test_a_tool_that_did_not_run_keeps_its_warning_without_the_exception(
        tmp_path: Path, rule: str, text: str, message: str, gap: bool) -> None:
    log = json.loads(_COMPILER_SARIF)
    # The compiler writes each with no location, and it lands on the project file (#549).
    log["runs"][0]["results"] = [{"ruleId": rule, "level": "warning", "message": {"text": text}}]
    result = _runner(_Logs({"App.csproj": json.dumps(log)})).run(_context(tmp_path, _project_target(tmp_path)))
    found = [(item["ruleId"], item["message"]["text"]) for item in result.sarif["runs"][0]["results"]]
    assert found == [(rule, message)]
    assert result.unchecked_paths == (frozenset({"/"}) if gap else frozenset())


def test_a_tool_failure_message_drops_the_exception_of_a_visual_basic_warning_too() -> None:
    text = "Unable to load analyzer assembly /work/src/tools/My.Analyzers.dll : secret-looking text."
    assert dotnet_sarif.tool_failure_message("BC42378", text) == "Unable to load analyzer assembly My.Analyzers.dll."


def test_the_compiler_inputs_name_each_logic_warning_that_the_build_hid() -> None:
    files = {
        "/work/src/P/r.ruleset": "<RuleSet><Include Path='base.ruleset' Action='Default' />"
                                 "<Include Path=\"off.ruleset\" Action=\"None\" /><Rules>"
                                 "<Rule Action='Hidden' Id='CA5350' /></Rules></RuleSet>",
        "/work/src/P/base.ruleset": "<RuleSet><Rules><Rule Action=\"None\"\n Id=\"SCS0005\" /></Rules></RuleSet>",
        "/work/src/P/off.ruleset": "<RuleSet><Rules><Rule Id=\"CA2100\" Action=\"Warning\" /></Rules></RuleSet>",
        "/work/src/P/q.rsp": '/nowarn:CS0472 "@/work/src/P/more.rsp"\n',
        "/work/src/P/more.rsp": "-ruleset:none.ruleset /analyzerconfig:quiet.txt\n",
        "/work/src/P/quiet.txt": "is_global = true\ndotnet_diagnostic.CA5394.severity = silent\n",
        "/work/src/P/rules.txt": "is_global = true\ndotnet_diagnostic.cs1717.severity = none\n",
    }
    record = ("project\t/work/src/P\nnowarn\t1701;1702;CA5351\nwarn\t4\nruleset\tr.ruleset\nrsp\tq.rsp\n"
              "config\t/work/src/P/rules.txt\nconfig\t/forepass/forepass.globalconfig\n")
    found = dotnet_suppressions.compiler_input_rules(record, files.get, csharp=True)
    # NoWarn, a rule set and the ones it includes, nested response files, and a global config of any name (#541).
    # The SDK's own NoWarn, CS1701 and CS1702, stays off, so it names no rule (#546).
    assert found == {"CA5351", "CA5350", "SCS0005", "CA2100", "CS0472", "CA5394", "CS1717", "warning-level:4"}
    # A level below all the warning waves hides some compiler warnings, and NoWarn names only a C# warning by number.
    assert dotnet_suppressions.compiler_input_rules("warn\t2\nnowarn\t1718\n", files.get, csharp=True) == {
        "warning-level:2", "CS1718"}
    assert dotnet_suppressions.compiler_input_rules("warn\t9999\n", files.get, csharp=True) == set()
    assert dotnet_suppressions.compiler_input_rules("warn\t1\nnowarn\t1718\n", files.get, csharp=False) == set()
    # A number of a Visual Basic project names a BC warning, and the VB SDK's own NoWarn names none (#551).
    vb_record = "nowarn\t41999,42016,42017,42018,42019,42020,42021,42022,42032,42036;BC41997;42104;BC42024\n"
    assert dotnet_suppressions.compiler_input_rules(vb_record, files.get, csharp=False) == {"BC42104", "BC42024"}


def test_the_runner_notes_the_rules_that_the_compiler_inputs_hide_and_reads_only_the_build_s_own_files(
        tmp_path: Path) -> None:
    target = _project_target(tmp_path)
    (target / "quiet.txt").write_text("dotnet_diagnostic.CS1718.severity = none\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("dotnet_diagnostic.CS0472.severity = none\n", encoding="utf-8")
    (target / "link.txt").symlink_to(outside)
    record = ("project\t/work/src\nnowarn\t\nwarn\t2\nruleset\t\nrsp\t\nconfig\t/work/src/quiet.txt\n"
              "config\t/work/src/link.txt\nconfig\t/work/src/../../etc/passwd\n")
    fake = _Logs({"App.csproj": _COMPILER_SARIF}, inputs={"App.csproj": record})
    result = _runner(fake).run(_context(tmp_path, target))
    notes = sorted(item["message"]["text"] for item in result.sarif["runs"][0]["results"]
                   if item["ruleId"] == "dotnet.analyzer-disabled")
    # The warning level 2 hides the compiler warnings above it, and the config hides CS1718. A link out of the copy
    # reads as missing, so CS0472 gets no note.
    assert notes == [
        "The build configuration of App.csproj lowers or disables analyzer CS1718, so this scan may not report all"
        " of its findings.",
        "The build configuration of App.csproj sets the compiler's warning level to 2, so this scan may not report"
        " the compiler warnings above that level."]


def test_each_error_about_the_rule_table_fits_a_summary_line(tmp_path: Path) -> None:
    from test_report_language import _problems

    log = _log_with([{"id": "CA5351", "defaultConfiguration": {"level": "note"}}])
    errors = []
    for action in (lambda: dotnet_sarif.read_rule_defaults("CA5351\tInfo\n"),
                   lambda: dotnet_sarif.read_rule_defaults(""),
                   lambda: dotnet_sarif.reported_levels(log, dotnet_sarif.read_rule_defaults(
                       "CA5352\tInfo\tTrue\n")),
                   lambda: dotnet_sarif.reported_levels(
                       log, dotnet_sarif.read_rule_defaults("CA5351\tWarning\tTrue\n"))):
        with pytest.raises(base.UnreadableOutput) as caught:
            action()
        errors.append(caught.value)
    # The run summary puts the tool and its status before the message, so each error must leave room for them (#540).
    result = [base.unreadable("dotnet", "The .NET image's baseline", error) for error in errors]
    report = tmp_path / "summary.md"
    report.write_text("\n\n".join(f"- {item.tool_id} ({item.status.name}): {item.message}" for item in result) + "\n",
                      encoding="utf-8")
    assert len(errors) == 4 and _problems(report) == []


# ---- File-based programs (#548) ----

@pytest.mark.parametrize(("text", "program"), [
    ("#!/usr/bin/env dotnet\nConsole.WriteLine(1);\n", True),
    ("\ufeff#!/usr/bin/env dotnet\n", True),
    # A directive can follow comments, such as a license header.
    ("// SPDX-License-Identifier: MIT\n\n#:package Humanizer@2.14.1\nConsole.WriteLine(1);\n", True),
    ("/* A header\n   on two lines. */\n#:include Helper.cs\n", True),
    ("/* one line */\n#:property Nullable=enable\n", True),
    # A directive after code is no directive of a program, and a file with neither is a plain C# file.
    ("using System;\n#:package Humanizer@2.14.1\n", False),
    ("namespace A;\npublic class B { }\n", False),
    ("// #:package only in a comment\nclass C { }\n", False),
    ("#region A\n", False),
])
def test_a_file_based_program_has_a_shebang_or_a_directive_before_its_code(
        tmp_path: Path, text: str, program: bool) -> None:
    path = tmp_path / "app.cs"
    path.write_text(text, encoding="utf-8")
    assert dotnet._is_program(path) is program


def test_the_runner_finds_each_program_and_the_ones_the_setting_names(tmp_path: Path) -> None:
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "report.cs").write_text("#!/usr/bin/env dotnet\n", encoding="utf-8")
    (tmp_path / "tools" / "plain.cs").write_text("Console.WriteLine(1);\n", encoding="utf-8")
    (tmp_path / "tools" / "twin.cs").write_text("#:include a.cs\n", encoding="utf-8")
    (tmp_path / "tools" / "twin.cs.csproj").write_text("<Project />\n", encoding="utf-8")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "copy.cs").write_text("#!/usr/bin/env dotnet\n", encoding="utf-8")
    # A program beside a project file of its name is returned apart, and build output is skipped.
    assert dotnet._file_programs(tmp_path, None, ()) == (["tools/report.cs"], ["tools/twin.cs"])
    # The setting names a program with no marker.
    assert dotnet._file_programs(tmp_path, None, ("tools/plain.cs",)) == (
        ["tools/plain.cs", "tools/report.cs"], ["tools/twin.cs"])
    with pytest.raises(ForePassError, match="no file of the target"):
        dotnet._file_programs(tmp_path, None, ("tools/missing.cs",))


@pytest.mark.parametrize(("value", "valid"), [
    (["tools/report.cs"], True), (["./a.cs"], True), (["../a.cs"], False), (["/a.cs"], False),
    (["a.txt"], False), ("a.cs", False), (["a\\b.cs"], False),
])
def test_the_setting_dotnet_file_programs_takes_relative_paths_of_c_sharp_files(value: object, valid: bool) -> None:
    config = configuration.Configuration(raw={"dotnet_file_programs": value})
    if valid:
        assert config.dotnet_file_programs() in (("tools/report.cs",), ("a.cs",))
    else:
        with pytest.raises(ForePassError, match="dotnet_file_programs"):
            config.dotnet_file_programs()


def test_a_program_s_log_folder_names_the_program(tmp_path: Path) -> None:
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "app.cs").write_text("#!/usr/bin/env dotnet\n", encoding="utf-8")
    assert dotnet_sarif.project_of_log("tools/app.cs.csproj/net10.0.sarif", tmp_path) == "tools/app.cs"
    # A folder that names no file of the target names no project.
    assert dotnet_sarif.project_of_log("tools/gone.cs.csproj/net10.0.sarif", tmp_path) is None


def _program_target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "tools").mkdir(parents=True)
    (target / "tools" / "App.cs").write_text("#:include Helper.cs\nConsole.WriteLine(1);\n", encoding="utf-8")
    (target / "tools" / "Helper.cs").write_text("static class Helper { }\n", encoding="utf-8")
    return target


def test_the_runner_builds_a_program_with_no_project_and_reads_its_log(tmp_path: Path) -> None:
    log = json.loads(_COMPILER_SARIF)
    log["runs"][0]["results"] = [
        {"ruleId": "CA2266", "level": "warning", "message": {"text": "File-based program entry point should start"
                                                                    " with '#!'"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/tools/App.cs"},
                                             "region": {"startLine": 1}}}]},
        # A finding about the whole assembly names the program, as it names a project file (#539).
        {"ruleId": "CA1014", "level": "warning", "message": {"text": "Mark assemblies with CLSCompliant"}},
    ]
    runner_calls = _Logs({"tools/App.cs.csproj": json.dumps(log)})
    result = _runner(runner_calls).run(_context(tmp_path, _program_target(tmp_path)))
    found = [(item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
             for item in result.sarif["runs"][0]["results"]]
    assert sorted(found) == [("CA1014", "tools/App.cs"), ("CA2266", "tools/App.cs")]
    assert result.status == base.RunnerStatus.RAN and result.unchecked_paths == frozenset()
    builds = [call for call in runner_calls.calls if "restore" in call or "build" in call]
    # The SDK refuses -noAutoResponse for a program, and the switches turn off the AOT compiler's package.
    assert [call[call.index("/work/src/tools/App.cs"):] for call in builds] == [
        ["/work/src/tools/App.cs", *dotnet.PROGRAM_ARGS]] * 2
    assert all("-noAutoResponse" not in call for call in builds)
    assert "--no-restore" in builds[1]


def test_a_program_that_writes_no_log_or_sits_beside_its_project_name_is_not_checked(tmp_path: Path) -> None:
    target = _program_target(tmp_path)
    (target / "other").mkdir()
    (target / "other" / "Twin.cs").write_text("#!/usr/bin/env dotnet\n", encoding="utf-8")
    (target / "other" / "Twin.cs.csproj").write_text("<Project />\n", encoding="utf-8")
    # A project beside them writes its log, so the scan ran.
    (target / "App.csproj").write_text("<Project />\n", encoding="utf-8")
    result = _runner(_Logs({"App.csproj": _COMPILER_SARIF})).run(_context(tmp_path, target))
    assert result.unchecked_paths == frozenset({"tools/", "other/"})
    assert "1 file-based program(s) sit beside a project file of the same name" in result.message
    assert "tools/App.cs" in result.message


def test_a_file_that_two_programs_include_gives_one_finding(tmp_path: Path) -> None:
    target = _program_target(tmp_path)
    (target / "tools" / "Other.cs").write_text("#:include Helper.cs\n", encoding="utf-8")
    log = json.loads(_COMPILER_SARIF)
    log["runs"][0]["results"] = [{
        "ruleId": "CA5351", "level": "warning", "message": {"text": "weak"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/src/tools/Helper.cs"},
                                            "region": {"startLine": 1}}}]}]
    # Each program's log holds the finding in the file that both include (#548).
    logs = {"tools/App.cs.csproj": json.dumps(log), "tools/Other.cs.csproj": json.dumps(log)}
    result = _runner(_Logs(logs)).run(_context(tmp_path, target))
    found = [(item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
             for item in result.sarif["runs"][0]["results"]]
    assert found == [("CA5351", "tools/Helper.cs")]
