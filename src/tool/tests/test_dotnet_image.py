# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: bf2f770b-79d2-4b79-a429-80e1f16a3c8f
# Created: 2026

# COMPONENT: ForePassDotnetImageTests
# PURPOSE: Runs the .NET runner on the pinned image under the grant "offline", which builds with the network off (#537).
# RELATES: [[ForePassDotnetRunner]]
# FLOW: pytest -> planted projects under a temporary target -> DotnetRunner.run -> restore and build offline -> SARIF
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1, on planted code under pytest's temporary folder, with no network.

import os
import uuid
from pathlib import Path

import pytest

from forepass.core import container, output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import dotnet
from forepass.tracks import corpus_inventory

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_ROOT = Path(__file__).resolve().parents[3]
_LOCK = tool_lock.load(_ROOT / "tools.lock")
_PROJECT = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework>' \
    "</PropertyGroup>{items}</Project>\n"
_OUTSIDE_PACKAGE = '<ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup>'
# The project-type identifiers that a solution file names for C#, Visual Basic, and F#.
_CSHARP = "FAE04EC0-301F-11D3-BF4B-00C04F79EFBC"
_BASIC = "F184B08F-C81C-45F6-A57F-5ABD9991F28F"
_FSHARP = "F2A71F9B-5D33-465A-A702-920D77279786"


def test_the_grant_offline_builds_a_project_with_no_outside_package_and_names_one_that_needs_the_network(
        tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "Hashing").mkdir(parents=True)
    (target / "Hashing" / "Hashing.csproj").write_text(_PROJECT.format(items=""), encoding="utf-8")
    (target / "Hashing" / "Hashing.cs").write_text(
        "namespace Hashing;\n\npublic static class Digest\n{\n"
        "    public static byte[] Weak(byte[] data) => System.Security.Cryptography.MD5.HashData(data);\n}\n",
        encoding="utf-8")
    (target / "Json").mkdir()
    (target / "Json" / "Json.csproj").write_text(_PROJECT.format(items=_OUTSIDE_PACKAGE), encoding="utf-8")
    (target / "Json" / "Json.cs").write_text("namespace Json;\n\npublic static class Empty\n{\n}\n", encoding="utf-8")

    runner = dotnet.DotnetRunner(lock=_LOCK, config=Configuration(raw={"network": {"dotnet": "offline"}}),
                                 command_runner=process.SubprocessRunner())
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = runner.run(base.RunnerContext(target_path=target, layout=layout))

    assert result.status is base.RunnerStatus.RAN, result.message
    found = {(item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
             for item in result.sarif["runs"][0]["results"]}
    # The image holds the analyzer packages, so the project with none of its own builds with the network off.
    assert ("CA5351", "Hashing/Hashing.cs") in found
    # The project that needs a package from the network is named as not checked.
    assert "1 project(s) need packages from the network" in result.message
    assert result.unchecked_paths == frozenset({"Json/"})


def test_the_image_table_of_rule_defaults_fits_the_build_and_drops_each_hidden_rule() -> None:
    inventory = corpus_inventory.Inventory(_LOCK, process.SubprocessRunner(), "docker")
    rules = inventory("csharp", "dotnet")
    # The table has one row for each rule that the stub's log reports, so the inventory reads (#540).
    assert rules is not None
    assert {"CA5351", "SCS0005", "RCS1032"} <= rules
    # RCS1005 is Hidden by default, and the image runs it as a suggestion, per decision D49. Its FadeOut descriptor
    # marks characters inside its findings, so it stays off (#546).
    assert "RCS1005" in rules and "RCS1005FadeOut" not in rules
    # Each rule runs, per decision D49, so each Roslynator rule of the performance category does (#544, #546).
    assert categories.DOTNET_ROSLYNATOR_PERFORMANCE_RULES <= rules
    # A taste rule runs in the build, but the default settings keep it out of the inventory.
    assert not categories.DOTNET_TASTE_RULES & rules


def test_the_list_of_dotnet_rules_matches_the_image() -> None:
    argv = container.build_run_command(runtime="docker", image=_LOCK.get("dotnet").source,
                                       command=[dotnet.RULE_DEFAULTS], network=container.NETWORK_NONE,
                                       entrypoint="cat")
    table = process.SubprocessRunner().run(argv, timeout=120).stdout
    rank = {"Hidden": 0, "Info": 1, "Warning": 2, "Error": 3}
    image: dict[str, tuple[str, bool]] = {}
    for line in table.splitlines():
        rule, severity, enabled = line.split("\t")
        before = image.get(rule, ("Hidden", False))
        image[rule] = (max(before[0], severity, key=rank.__getitem__), before[1] or enabled == "True")
    # scripts/refresh_dotnet_rules.py wrote the list from this image, so each rule and its default match (#546).
    listed = {rule: (item.severity, item.enabled) for rule, item in categories.DOTNET_RULES.items()}
    assert listed == image


def test_two_projects_with_one_name_keep_their_own_findings(tmp_path: Path) -> None:
    target = tmp_path / "target"
    for folder in ("A", "B"):
        (target / folder).mkdir(parents=True)
        (target / folder / "App.csproj").write_text(_PROJECT.format(items=""), encoding="utf-8")
        (target / folder / "Digest.cs").write_text(
            f"namespace {folder};\n\npublic static class Digest\n{{\n"
            "    public static byte[] Weak(byte[] data) => System.Security.Cryptography.MD5.HashData(data);\n}\n",
            encoding="utf-8")
    runner = dotnet.DotnetRunner(lock=_LOCK, config=Configuration(raw={"network": {"dotnet": "offline"}}),
                                 command_runner=process.SubprocessRunner())
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = runner.run(base.RunnerContext(target_path=target, layout=layout))

    assert result.status is base.RunnerStatus.RAN, result.message
    found = {(item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
             for item in result.sarif["runs"][0]["results"]}
    # Each project writes its log into a folder that names its project file, so neither log replaces the other (#542).
    assert {("CA5351", "A/Digest.cs"), ("CA5351", "B/Digest.cs")} <= found


_CODE = ("namespace P;\n\npublic static class Digest\n{\n"
         "    public static byte[] Weak(byte[] data) => System.Security.Cryptography.MD5.HashData(data);\n"
         "    public static int Roll() => new System.Random().Next();\n}\n")
_SILENT = "root = true\n\n[*.cs]\ndotnet_diagnostic.CA5351.severity = silent\n"
_LOWER = "root = true\n\n[*.cs]\ndotnet_diagnostic.SCS0005.severity = suggestion\n"
# A compiler logic warning, CS1718, beside the planted findings.
_SAME = _CODE.replace("}\n", "    public static bool Same(int x) => x == x;\n}\n")


@pytest.mark.parametrize(("properties", "files", "found", "noted", "unchecked"), [
    # A switch that turns the analyzers off is a global property of the scan, which the project body cannot change.
    # The warning level applies, as a severity setting does, and gets a note (#546).
    ("<RunAnalyzers>false</RunAnalyzers><AnalysisModeSecurity>None</AnalysisModeSecurity><WarningLevel>0</WarningLevel>"
     "<TreatWarningsAsErrors>true</TreatWarningsAsErrors>", {}, {"CA5351", "SCS0005"}, {"dotnet.analyzer-disabled"},
     set()),
    # A setting for one rule is honored, and the log shows that it hid the rule.
    ("", {".editorconfig": _SILENT}, {"SCS0005"}, {"dotnet.analyzer-disabled"}, set()),
    # A lower level keeps ForePass's level, and the setting gets a note.
    ("", {".editorconfig": _LOWER}, {"CA5351", "SCS0005"}, {"dotnet.analyzer-disabled"}, set()),
    # A marker that calls code generated is overridden, and the attribute, which no setting reaches, gets a note.
    ("", {"Digest.cs": "// <auto-generated/>\n" + _CODE}, {"CA5351", "SCS0005"}, set(), set()),
    ("", {"Digest.cs": _CODE.replace("public static class", '[System.CodeDom.Compiler.GeneratedCode("t", "1")]\n'
                                                          "public static class")},
     {"CA5351"}, {"dotnet.generated-code"}, set()),
    # The log shows no trace of a compiler warning that the build hid, so the record of the compiler's inputs names
    # it: NoWarn through a property, and a global config with a name that no static read finds (#541).
    ("<Quiet>1718</Quiet><NoWarn>$(Quiet)</NoWarn>", {"Digest.cs": _SAME}, {"CA5351", "SCS0005"},
     {"dotnet.analyzer-disabled"}, set()),
    ("</PropertyGroup><ItemGroup><GlobalAnalyzerConfigFiles Include=\"rules.txt\" /></ItemGroup><PropertyGroup>",
     {"Digest.cs": _SAME, "rules.txt": "is_global = true\ndotnet_diagnostic.CS1718.severity = none\n"},
     {"CA5351", "SCS0005"}, {"dotnet.analyzer-disabled"}, set()),
    # A Directory.Build.targets loads after ForePass's hook, so its target can lower the warning level below the
    # floor. The record still shows the level that the compiler received.
    ("", {"Digest.cs": _SAME, "Directory.Build.targets": '<Project><Target Name="Low" BeforeTargets="CoreCompile">'
          "<PropertyGroup><WarningLevel>2</WarningLevel></PropertyGroup></Target></Project>\n"},
     {"CA5351", "SCS0005"}, {"dotnet.analyzer-disabled"}, set()),
])
def test_a_target_setting_that_hides_findings_is_overridden_noted_or_shown_as_not_checked(
        tmp_path: Path, properties: str, files: dict[str, str], found: set[str], noted: set[str],
        unchecked: set[str]) -> None:
    target = tmp_path / "target"
    (target / "P").mkdir(parents=True)
    (target / "P" / "P.csproj").write_text(
        f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework>{properties}'
        "</PropertyGroup></Project>\n", encoding="utf-8")
    (target / "P" / "Digest.cs").write_text(_CODE, encoding="utf-8")
    for name, text in files.items():
        (target / "P" / name).write_text(text, encoding="utf-8")
    runner = dotnet.DotnetRunner(lock=_LOCK, config=Configuration(raw={"network": {"dotnet": "offline"}}),
                                 command_runner=process.SubprocessRunner())
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = runner.run(base.RunnerContext(target_path=target, layout=layout))

    assert result.status is base.RunnerStatus.RAN, result.message
    results = result.sarif["runs"][0]["results"]
    rules = {item["ruleId"] for item in results}
    assert found <= rules and not ({"CA5351", "SCS0005"} - found) & rules
    assert {rule for rule in rules if rule.startswith("dotnet.")} == noted
    if "Same(" in files.get("Digest.cs", ""):
        # Each case with CS1718 hides it, and a note names it or the warning level that hides it.
        assert "CS1718" not in rules
        assert any("analyzer CS1718," in item["message"]["text"] or "warning level to 2," in item["message"]["text"]
                   for item in results)
    # A finding keeps the level of ForePass's own configuration (#541), which is its authors' severity, so the Hidden
    # CA5351 is a note (#546).
    assert all(item["level"] == {"CA5351": "note", "SCS0005": "warning"}[item["ruleId"]] for item in results
               if item["ruleId"] in ("CA5351", "SCS0005"))
    assert result.unchecked_paths == frozenset(unchecked)


def test_a_project_that_keeps_the_analyzers_out_of_its_build_is_not_checked(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "P").mkdir(parents=True)
    (target / "P" / "P.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk" TreatAsLocalProperty="RunAnalyzers"><PropertyGroup>'
        "<TargetFramework>net10.0</TargetFramework><RunAnalyzers>false</RunAnalyzers></PropertyGroup></Project>\n",
        encoding="utf-8")
    (target / "P" / "Digest.cs").write_text(_CODE, encoding="utf-8")
    runner = dotnet.DotnetRunner(lock=_LOCK, config=Configuration(raw={"network": {"dotnet": "offline"}}),
                                 command_runner=process.SubprocessRunner())
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = runner.run(base.RunnerContext(target_path=target, layout=layout))
    # A project can name a property in TreatAsLocalProperty, so its log shows that the analyzers did not run (#541).
    assert result.status is base.RunnerStatus.RAN and result.unchecked_paths == frozenset({"P/"})
    assert "did not run in full in 1 project(s)" in result.message


def test_visual_basic_f_sharp_and_a_project_outside_the_solution_through_the_real_image(tmp_path: Path) -> None:
    target = tmp_path / "target"
    sources = {
        "App/App.csproj": _PROJECT.format(items=""),
        "App/Digest.cs": _CODE,
        "Basic/Basic.vbproj": _PROJECT.format(items=""),
        "Basic/Digest.vb": "Public Module Digest\n    Public Function Roll() As Integer\n"
                           "        Return New System.Random().Next()\n    End Function\nEnd Module\n",
        "Fun/Fun.fsproj": _PROJECT.format(items='<ItemGroup><Compile Include="Digest.fs" /></ItemGroup>'),
        "Fun/Digest.fs": "module Digest\nlet weak (data: byte[]) = System.Security.Cryptography.MD5.HashData(data)\n",
        "Lone/Lone.csproj": _PROJECT.format(items=""),
        "Lone/Digest.cs": _CODE.replace("namespace P;", "namespace Lone;"),
    }
    for relative, text in sources.items():
        (target / relative).parent.mkdir(parents=True, exist_ok=True)
        (target / relative).write_text(text, encoding="utf-8")
    # The solution holds three projects, so the build never compiles Lone. A solution builds only the projects that
    # its configuration sections name.
    members = [(name, suffix, kind, str(uuid.uuid4()).upper())
               for name, suffix, kind in (("App", "csproj", _CSHARP), ("Basic", "vbproj", _BASIC),
                                          ("Fun", "fsproj", _FSHARP))]
    entries = "".join(f'Project("{{{kind}}}") = "{name}", "{name}\\{name}.{suffix}", "{{{key}}}"\nEndProject\n'
                      for name, suffix, kind, key in members)
    configurations = "".join(f"\t\t{{{key}}}.Debug|Any CPU.ActiveCfg = Debug|Any CPU\n"
                             f"\t\t{{{key}}}.Debug|Any CPU.Build.0 = Debug|Any CPU\n" for *_, key in members)
    (target / "All.sln").write_text(
        f"Microsoft Visual Studio Solution File, Format Version 12.00\n{entries}Global\n"
        "\tGlobalSection(SolutionConfigurationPlatforms) = preSolution\n\t\tDebug|Any CPU = Debug|Any CPU\n"
        "\tEndGlobalSection\n\tGlobalSection(ProjectConfigurationPlatforms) = postSolution\n"
        f"{configurations}\tEndGlobalSection\nEndGlobal\n", encoding="utf-8")
    runner = dotnet.DotnetRunner(lock=_LOCK, config=Configuration(raw={"network": {"dotnet": "offline"}}),
                                 command_runner=process.SubprocessRunner())
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = runner.run(base.RunnerContext(target_path=target, layout=layout))

    assert result.status is base.RunnerStatus.RAN, result.message
    found = {(item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
             for item in result.sarif["runs"][0]["results"]}
    # The Visual Basic log has no Roslynator rules, and its project still counts as checked (#541).
    assert {("CA5351", "App/Digest.cs"), ("SCS0005", "Basic/Digest.vb")} <= found
    # F# writes no log, and the build never compiles a project outside the solution, so neither was checked.
    assert result.unchecked_paths == frozenset({"Fun/", "Lone/"})
    assert "2 project(s) wrote no SARIF log" in result.message


def test_a_file_based_program_builds_with_the_network_off_and_one_with_a_package_is_named(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "tools").mkdir(parents=True)
    # A program with no project file, whose directive includes a second file (#548).
    (target / "tools" / "hash.cs").write_text(
        "#:include Helper.cs\nSystem.Console.WriteLine(Helper.Weak(new byte[] { 1 }).Length);\n", encoding="utf-8")
    (target / "tools" / "Helper.cs").write_text(
        "internal static class Helper\n{\n"
        "    public static byte[] Weak(byte[] data) => System.Security.Cryptography.MD5.HashData(data);\n}\n",
        encoding="utf-8")
    (target / "json").mkdir()
    (target / "json" / "json.cs").write_text("#:package Newtonsoft.Json@13.0.3\nSystem.Console.WriteLine(1);\n",
                                             encoding="utf-8")

    runner = dotnet.DotnetRunner(lock=_LOCK, config=Configuration(raw={"network": {"dotnet": "offline"}}),
                                 command_runner=process.SubprocessRunner())
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = runner.run(base.RunnerContext(target_path=target, layout=layout))

    assert result.status is base.RunnerStatus.RAN, result.message
    found = {(item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
             for item in result.sarif["runs"][0]["results"]}
    # The image's analyzers read the program and the file that it includes, and CA2266 asks for a #! line.
    assert {("CA5351", "tools/Helper.cs"), ("CA2266", "tools/hash.cs"), ("CA1014", "tools/hash.cs")} <= found
    # The program that needs a package from the network is named as not checked.
    assert "1 project(s) need packages from the network" in result.message
    assert result.unchecked_paths == frozenset({"json/"})
