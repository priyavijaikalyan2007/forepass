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
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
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
    # RCS1005 is Hidden by default, and the build never reports it or its FadeOut descriptor.
    assert not {"RCS1005", "RCS1005FadeOut"} & rules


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
