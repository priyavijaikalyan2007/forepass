# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b8e33854-4da0-4f5c-a410-16d84f4c94fb
# Created: 2026

# COMPONENT: ForePassDependabotCoverageCheckTests
# PURPOSE: Tests the Dependabot coverage check on planted targets.
# RELATES: [[ForePassDependabotCoverageCheck]]
# FLOW: pytest -> planted dependabot.yml and manifests -> DependabotCoverageRunner -> findings
# SECURITY: Writes only under pytest's temporary folder.

"""Tests for the Dependabot coverage check."""

import json
from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import dependabot_coverage as dc

_CONFIG = ".github/dependabot.yml"


def _pom(modules: tuple[str, ...] = (), profile_modules: tuple[str, ...] = (), parent: str | None = None) -> str:
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<project xmlns="http://maven.apache.org/POM/4.0.0">']
    if parent is not None:
        lines.append(
            f"  <parent><groupId>com.example</groupId><artifactId>base</artifactId><version>1</version>"
            f"<relativePath>{parent}</relativePath></parent>"
        )
    lines.append("  <artifactId>acme</artifactId>")
    if modules:
        lines.append("  <modules>" + "".join(f"<module>{module}</module>" for module in modules) + "</modules>")
    if profile_modules:
        lines.append(
            "  <profiles><profile><modules>"
            + "".join(f"<module>{module}</module>" for module in profile_modules)
            + "</modules></profile></profiles>"
        )
    lines.append("</project>")
    return "\n".join(lines) + "\n"


def _config(*entries: str) -> str:
    return "version: 2\nupdates:\n" + "".join(entries)


def _entry(ecosystem: str, directory: str | None = None, directories: tuple[str, ...] = (),
           excludes: tuple[str, ...] = ()) -> str:
    text = f"  - package-ecosystem: {ecosystem}\n"
    if directory is not None:
        text += f'    directory: "{directory}"\n'
    if directories:
        text += "    directories:\n" + "".join(f'      - "{item}"\n' for item in directories)
    if excludes:
        text += "    exclude-paths:\n" + "".join(f'      - "{item}"\n' for item in excludes)
    return text + "    schedule:\n      interval: weekly\n"


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(tmp_path: Path, root: Path) -> base.RunnerResult:
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    return dc.DependabotCoverageRunner().run(context)


def _results(tmp_path: Path, root: Path) -> list[tuple[str, str, int]]:
    result = _run(tmp_path, root)
    assert result.status is base.RunnerStatus.RAN, result.message
    return [
        (
            entry["ruleId"],
            entry["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            entry["locations"][0]["physicalLocation"]["region"]["startLine"],
        )
        for entry in result.sarif["runs"][0]["results"]
    ]


def test_a_target_without_a_dependabot_file_is_skipped(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _pom())
    assert _run(tmp_path, root).status is base.RunnerStatus.SKIPPED


@pytest.mark.parametrize("text", ["updates: [", "just text\n", "version: 2\n"])
def test_a_file_that_is_not_a_dependabot_file_is_skipped(tmp_path: Path, text: str) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, text)
    result = _run(tmp_path, root)
    assert result.status is base.RunnerStatus.SKIPPED
    assert "could not read" in result.message


def test_a_maven_folder_that_no_entry_watches_lands_on_its_project_element(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("maven", "/providers")))
    _write(root, "providers/pom.xml", _pom())
    _write(root, "tools/pom.xml", _pom())
    assert _results(tmp_path, root) == [(dc.RULE_UNWATCHED, "tools/pom.xml", 2)]


def test_modules_profile_modules_and_parents_are_watched(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("maven", "app")))
    _write(root, "app/pom.xml", _pom(modules=("core", "extra/special.xml"), profile_modules=("../shared",),
                                     parent="../build/pom.xml"))
    _write(root, "app/core/pom.xml", _pom())
    _write(root, "app/extra/special.xml", _pom())
    _write(root, "shared/pom.xml", _pom())
    _write(root, "build/pom.xml", _pom())
    assert _results(tmp_path, root) == []


@pytest.mark.parametrize(
    ("directories", "expected"),
    [
        (("/services/*",), ["services/a/b/pom.xml", "services/pom.xml"]),
        (("/services/**",), []),
        (("/**",), []),
        (("/services/a",), ["services/a/b/pom.xml", "services/c/pom.xml", "services/pom.xml"]),
    ],
)
def test_directories_take_globs(tmp_path: Path, directories: tuple[str, ...], expected: list[str]) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("maven", directories=directories)))
    for relative in ("services/a/pom.xml", "services/a/b/pom.xml", "services/c/pom.xml", "services/pom.xml"):
        _write(root, relative, _pom())
    assert [uri for _, uri, _ in _results(tmp_path, root)] == expected


def test_exclude_paths_leave_a_folder_out_on_purpose(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("maven", "/", excludes=("samples/**",))))
    _write(root, "pom.xml", _pom())
    _write(root, "samples/demo/pom.xml", _pom())
    _write(root, "tools/pom.xml", _pom())
    assert [uri for _, uri, _ in _results(tmp_path, root)] == ["tools/pom.xml"]


def test_an_ecosystem_without_an_entry_is_one_note_in_the_dependabot_file(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("npm", "/")))
    _write(root, "a/pom.xml", _pom())
    _write(root, "b/pom.xml", _pom())
    result = _run(tmp_path, root)
    [entry] = result.sarif["runs"][0]["results"]
    assert (entry["ruleId"], entry["level"]) == (dc.RULE_NO_ENTRY, "note")
    assert entry["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    assert "none of the 2 folder(s) with maven manifests, such as /a" in entry["message"]["text"]


def test_dependabot_reads_dockerfiles_of_the_named_folder_only(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("docker", "/")))
    _write(root, "Dockerfile", "FROM python:3.12\n")
    _write(root, "Dockerfile.dev", "FROM python:3.12\n")
    _write(root, "worker/Dockerfile", "# The worker image.\n\nFROM python:3.12\n")
    assert _results(tmp_path, root) == [(dc.RULE_UNWATCHED, "worker/Dockerfile", 3)]


@pytest.mark.parametrize(
    ("directory", "expected"),
    [("/", []), ("/.github/workflows", []), ("/tools", [".github/workflows/ci.yml"])],
)
def test_the_workflows_need_an_entry_for_the_root_or_their_folder(
    tmp_path: Path, directory: str, expected: list[str]
) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("github-actions", directory)))
    _write(root, ".github/workflows/ci.yml", "name: ci\non: push\n")
    _write(root, ".github/workflows/release.yaml", "name: release\non: push\n")
    assert [uri for _, uri, _ in _results(tmp_path, root)] == expected


def test_the_rules_map_to_supply_chain() -> None:
    mapping = categories.CategoryMap()
    assert mapping.category_of(dc.TOOL_ID, dc.RULE_UNWATCHED) == "2"
    assert mapping.category_of(dc.TOOL_ID, dc.RULE_NO_ENTRY) == "2"


def test_a_parent_is_watched_but_not_its_other_modules(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("maven", "/a")))
    _write(root, "pom.xml", _pom(modules=("a", "b")))
    _write(root, "a/pom.xml", _pom(parent="../pom.xml"))
    _write(root, "b/pom.xml", _pom(parent="../pom.xml"))
    assert [uri for _, uri, _ in _results(tmp_path, root)] == ["b/pom.xml"]


def _package(dependencies: bool = True, **extra: object) -> str:
    document: dict[str, object] = {"name": "x"}
    if dependencies:
        document["dependencies"] = {"left-pad": "1.3.0"}
    document.update(extra)
    return json.dumps(document, indent=2) + "\n"


def test_npm_workspaces_lerna_and_pnpm_packages_are_watched(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("npm", "/"), _entry("npm", "/tools"), _entry("bun", "/web")))
    _write(root, "package.json", _package(False, workspaces=["packages/*", "apps/**", "./libs/core"]))
    for folder in ("packages/a", "apps/x", "apps/x/deep", "libs/core"):
        _write(root, f"{folder}/package.json", _package())
    _write(root, "tools/package.json", _package(False))
    _write(root, "tools/lerna.json", json.dumps({"packages": ["mods/*"]}))
    _write(root, "tools/mods/m/package.json", _package())
    _write(root, "web/package.json", _package(False))
    _write(root, "web/pnpm-workspace.yaml", "packages:\n  - 'pkgs/*'\n  - '!**/test/**'\n")
    _write(root, "web/pkgs/p/package.json", _package())
    assert _results(tmp_path, root) == []


def test_an_npm_path_dependency_and_an_unmatched_folder_are_reported(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("npm", "/")))
    manifest = {"dependencies": {"lib": "file:./lib"}, "workspaces": {"packages": ["packages/!(skip)"]}}
    _write(root, "package.json", json.dumps(manifest))
    _write(root, "packages/keep/package.json", _package())
    _write(root, "packages/skip/package.json", _package())
    _write(root, "lib/package.json", _package())
    _write(root, "packages/.hidden/package.json", _package())
    found = sorted(uri for _, uri, _ in _results(tmp_path, root))
    assert found == ["lib/package.json", "packages/.hidden/package.json", "packages/skip/package.json"]


def test_a_package_json_without_dependencies_is_not_a_manifest(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("maven", "/")))
    _write(root, "pom.xml", _pom())
    _write(root, "site/package.json", json.dumps({"type": "module", "devDependencies": {}}))
    assert _results(tmp_path, root) == []
    _write(root, "web/package.json", _package())
    result = _run(tmp_path, root)
    rows = result.sarif["runs"][0]["results"]
    assert [row["ruleId"] for row in rows] == [dc.RULE_NO_ENTRY]
    assert "no npm or bun entry" in rows[0]["message"]["text"]


def test_test_fixture_folders_are_left_out_unless_the_setting_reads_them(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("npm", "/")))
    _write(root, "package.json", _package())
    for folder in (
        "src/__fixtures__/app",
        "test/fixtures/web",
        "pkg/testdata/mod",
        "core/src/test/js",
        "core/src/integTest/resources/app",
        "docs/src/snippets/web",
    ):
        _write(root, f"{folder}/package.json", _package())
    assert _results(tmp_path, root) == []
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    config = Configuration(raw={"dependabot_test_fixtures": True, "dependabot_thin_coverage": "each"})
    result = dc.DependabotCoverageRunner(config=config).run(context)
    assert len(result.sarif["runs"][0]["results"]) == 6


def test_pip_reads_the_folder_one_level_down_and_includes(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("pip", "/")))
    _write(root, "requirements.txt", "-r requirements/base.txt\n-c ../constraints/requirements-pins.txt\nflask==3.0\n")
    _write(root, "requirements/base.txt", "requests==2.32\n")
    _write(root, "requirements/dev-requirements.txt", "pytest==8.0\n")
    _write(root, "requirements/nested/deep-requirements.txt", "black==24.0\n")
    _write(root, "requirements/ci.txt", "tox==4.0\n")
    _write(root, "pyproject.toml", "[project]\nname = 'x'\ndependencies = ['attrs']\n")
    _write(root, "lib/pyproject.toml", "[build-system]\nrequires = ['setuptools']\n")
    _write(root, "tools/setup.py", "setup(install_requires=['click'])\n")
    found = sorted(uri for _, uri, _ in _results(tmp_path, root))
    assert found == ["requirements/nested/deep-requirements.txt", "tools/setup.py"]


def test_a_uv_entry_reads_its_workspace_members_and_a_pip_entry_does_not(tmp_path: Path) -> None:
    root = tmp_path / "target"
    workspace = "[project]\nname = 'w'\ndependencies = ['a']\n[tool.uv.workspace]\nmembers = ['packages/*', 'svc']\n"
    member = "[project]\nname = 'm'\ndependencies = ['b']\n"
    _write(root, "pyproject.toml", workspace)
    for folder in ("packages/one", "packages/one/inner", "svc"):
        _write(root, f"{folder}/pyproject.toml", member)
    _write(root, _CONFIG, _config(_entry("uv", "/")))
    assert sorted(uri for _, uri, _ in _results(tmp_path, root)) == ["packages/one/inner/pyproject.toml"]
    _write(root, _CONFIG, _config(_entry("pip", "/")))
    assert len(_results(tmp_path, root)) == 3


def test_python_files_without_dependencies_are_not_manifests(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("pip", "/app")))
    _write(root, "app/requirements.txt", "flask==3.0\n")
    tool_only = "[tool.ruff]\nline-length = 120\n[tool.poetry.dependencies]\npython = '^3.12'\n"
    _write(root, "tool/pyproject.toml", tool_only)
    _write(root, "docs/requirements.txt", "# none yet\n-r ../app/requirements.txt\n")
    _write(root, "pkg/setup.cfg", "[metadata]\nname = x\n")
    _write(root, "notes/Pipfile", "[packages]\n")
    assert _results(tmp_path, root) == []
    _write(root, "poetry/pyproject.toml", "[tool.poetry.group.dev.dependencies]\npytest = '^8'\n")
    assert [uri for _, uri, _ in _results(tmp_path, root)] == ["poetry/pyproject.toml"]


_CSPROJ = '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>{}</ItemGroup>\n</Project>\n'
_PACKAGE = '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />'


def _csproj(*references: str, package: bool = True) -> str:
    items = (_PACKAGE if package else "") + "".join(f'<ProjectReference Include="{item}" />' for item in references)
    return _CSPROJ.format(items)


def test_nuget_moves_a_project_folder_to_its_solution_and_follows_references(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("nuget", "/src/App")))
    sln = (
        'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "App", "src\\App\\App.csproj", "{1}"\nEndProject\n'
        'Project("{2150E333-8FDC-42A3-9474-1A3956D46DE8}") = "Folder", "Folder", "{2}"\nEndProject\n'
        'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Tests", "tests\\Tests.csproj", "{3}"\nEndProject\n'
    )
    _write(root, "All.sln", sln)
    _write(root, "src/App/App.csproj", _csproj("..\\Lib\\lib.csproj"))
    _write(root, "src/Lib/Lib.csproj", _csproj())
    _write(root, "tests/Tests.csproj", _csproj())
    props = '<Project><ItemGroup><PackageVersion Include="X" Version="1" /></ItemGroup></Project>\n'
    _write(root, "Directory.Packages.props", props)
    _write(root, "tools/Tool.csproj", _csproj())
    _write(root, "legacy/Old.csproj", _csproj(package=False))
    _write(root, "legacy/packages.config", '<packages><package id="X" version="1" /></packages>\n')
    found = sorted(uri for _, uri, _ in _results(tmp_path, root))
    assert found == ["legacy/Old.csproj", "tools/Tool.csproj"]


def test_nuget_reads_slnx_and_proj_and_trusts_an_msbuild_property(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("nuget", "/eng"), _entry("nuget", "/web")))
    proj = '<Project><ItemGroup><ProjectFile Include="../svc/Svc.fsproj" /></ItemGroup></Project>\n'
    _write(root, "eng/all.proj", proj)
    _write(root, "svc/Svc.fsproj", _csproj())
    _write(root, "web/Web.slnx", '<Solution><Project Path="Site/Site.csproj" /></Solution>\n')
    _write(root, "web/Site/Site.csproj", _csproj("$(RepoRoot)/shared/Shared.csproj"))
    _write(root, "web/shared/Shared.csproj", _csproj())
    _write(root, "other/Other.vbproj", _csproj())
    assert sorted(uri for _, uri, _ in _results(tmp_path, root)) == ["other/Other.vbproj"]


def test_gomod_reads_a_go_work_or_else_the_go_mod(tmp_path: Path) -> None:
    root = tmp_path / "target"
    module = "module example.com/m\n\ngo 1.23\n\nrequire golang.org/x/text v0.20.0\n"
    _write(root, _CONFIG, _config(_entry("gomod", "/"), _entry("gomod", "/tools")))
    _write(root, "go.work", "go 1.23\n\nuse (\n\t./api // the API\n\t./cli\n)\nuse ./lib\n")
    for folder in ("api", "cli", "lib", "tools", "extra", ""):
        _write(root, _in_test(folder, "go.mod"), module)
    _write(root, "empty/go.mod", "module example.com/empty\n\ngo 1.23\n")
    found = sorted(uri for _, uri, _ in _results(tmp_path, root))
    assert found == ["extra/go.mod", "go.mod"]


def _in_test(folder: str, name: str) -> str:
    return f"{folder}/{name}" if folder else name


_GRADLE_BUILD = 'plugins { id("java") }\ndependencies { implementation("com.google.guava:guava:33.0.0-jre") }\n'


def test_gradle_reads_subprojects_included_builds_and_catalogs(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("gradle", "/")))
    settings = (
        'rootProject.name = "x"\n'
        'include("app", ":lib:core")\n'
        "include 'renamed'\n"
        "project(':renamed').projectDir = file('modules/other')\n"
        "// include 'commented'\n"
        'includeBuild("plugins")\n'
    )
    _write(root, "settings.gradle.kts", settings)
    _write(root, "build.gradle.kts", _GRADLE_BUILD)
    _write(root, "app/build.gradle.kts", _GRADLE_BUILD)
    _write(root, "lib/core/build.gradle.kts", _GRADLE_BUILD)
    _write(root, "modules/other/build.gradle.kts", _GRADLE_BUILD)
    _write(root, "commented/build.gradle.kts", _GRADLE_BUILD)
    _write(root, "plugins/build.gradle.kts", _GRADLE_BUILD)
    _write(root, "buildSrc/build.gradle.kts", _GRADLE_BUILD)
    _write(root, "gradle/libs.versions.toml", '[libraries]\nguava = "com.google.guava:guava:33.0.0-jre"\n')
    _write(root, "groovy/build.gradle", "dependencies { implementation 'a:b:1' }\n")
    _write(root, "docs/build.gradle.kts", 'tasks.register("x")\n')
    found = sorted(uri for _, uri, _ in _results(tmp_path, root))
    assert found == ["commented/build.gradle.kts", "groovy/build.gradle"]


def test_gradle_trusts_a_computed_include(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("gradle", "/")))
    _write(root, "settings.gradle", "file('modules').eachDir { include it.name }\n")
    _write(root, "build.gradle", "dependencies { implementation 'a:b:1' }\n")
    _write(root, "modules/one/build.gradle", "dependencies { implementation 'a:b:1' }\n")
    assert _results(tmp_path, root) == []


def test_docker_compose_reads_the_folder_only_and_needs_an_image(tmp_path: Path) -> None:
    root = tmp_path / "target"
    service = "services:\n  web:\n    image: nginx:1.27\n"
    _write(root, _CONFIG, _config(_entry("docker-compose", "/")))
    _write(root, "compose.yaml", service)
    _write(root, "Docker-Compose.Prod.YML", service)
    _write(root, "deploy/docker-compose.yml", service)
    _write(root, "dev/compose.yaml", "services:\n  app:\n    build: .\n")
    _write(root, "notes/composer.yml", service)
    found = sorted(uri for _, uri, _ in _results(tmp_path, root))
    assert found == ["deploy/docker-compose.yml"]


def test_cargo_reads_workspace_members_but_not_path_dependencies(tmp_path: Path) -> None:
    root = tmp_path / "target"
    crate = '[package]\nname = "c"\n\n[dependencies]\nserde = "1"\n'
    workspace = (
        '[workspace]\nmembers = ["crates/*", "tool"]\nexclude = ["crates/skip"]\n\n'
        '[workspace.dependencies]\nserde = "1"\n\n[dependencies]\nlocal = { path = "vendored/local" }\n'
    )
    _write(root, _CONFIG, _config(_entry("cargo", "/")))
    _write(root, "Cargo.toml", workspace)
    for folder in ("crates/a", "crates/skip", "crates/a/inner", "tool", "vendored/local"):
        _write(root, f"{folder}/Cargo.toml", crate)
    _write(root, "empty/Cargo.toml", '[package]\nname = "e"\n')
    found = sorted(uri for _, uri, _ in _results(tmp_path, root))
    assert found == ["crates/a/inner/Cargo.toml", "crates/skip/Cargo.toml", "vendored/local/Cargo.toml"]


def test_an_entry_folder_without_a_manifest_of_its_own_is_named(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("pip", "/backend"), _entry("npm", directories=("/apps/*",))))
    _write(root, "backend/requirements/base.txt", "flask==3.0\n")
    _write(root, "apps/web/package.json", _package(False, workspaces=["packages/*"]))
    _write(root, "apps/web/packages/ui/package.json", _package())
    assert _results(tmp_path, root) == []


def test_review_cases_gradle_requirements_uv_exclude_and_xml_lines(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, _CONFIG, _config(_entry("uv", "/"), _entry("maven", "/")))
    _write(root, "pom.xml", _pom())
    workspace = (
        "[project]\nname = 'w'\ndependencies = ['a']\n"
        "[tool.uv.workspace]\nmembers = ['packages/*']\nexclude = ['packages/old']\n"
    )
    _write(root, "pyproject.toml", workspace)
    _write(root, "packages/new/pyproject.toml", "[project]\nname = 'n'\ndependencies = ['b']\n")
    _write(root, "packages/old/pyproject.toml", "[project]\nname = 'o'\ndependencies = ['c']\n")
    _write(root, "docs/requirements/notes.txt", "This folder holds notes about our requirements.\n")
    _write(root, "mod/build.gradle.kts", "dependencies {\n    api(projects.core)\n    api(libs.guava)\n}\n")
    project = '<?xml version="1.0"?>\n<Project Sdk="Microsoft.NET.Sdk">\n' + _PACKAGE + "\n</Project>\n"
    _write(root, "app/App.csproj", project)
    found = _results(tmp_path, root)
    assert sorted((rule, uri) for rule, uri, _ in found) == [
        (dc.RULE_NO_ENTRY, _CONFIG),
        (dc.RULE_UNWATCHED, "packages/old/pyproject.toml"),
    ]
    _write(root, _CONFIG, _config(_entry("nuget", "/lib"), _entry("uv", "/"), _entry("maven", "/")))
    _write(root, "lib/Lib.csproj", _csproj())
    lines = {uri: line for _, uri, line in _results(tmp_path, root)}
    assert lines["app/App.csproj"] == 2


def _thin_target(tmp_path: Path, watched: int, unwatched: int, excluded: int = 0) -> Path:
    root = tmp_path / "target"
    names = [f"w{index}" for index in range(watched)]
    entries = [_entry("npm", directories=tuple(f"/{name}" for name in names) or ("/w-none",))]
    if excluded:
        entries.append(_entry("npm", "/z", excludes=("pkgs/**",)))
    _write(root, _CONFIG, _config(*entries))
    folders = names + [f"u{index}" for index in range(unwatched)] + [f"z/pkgs/x{index}" for index in range(excluded)]
    for name in folders:
        _write(root, f"{name}/package.json", _package())
    return root


def _thin_rules(tmp_path: Path, root: Path, mode: str | None = None) -> list[str]:
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    config = Configuration(raw={"dependabot_thin_coverage": mode}) if mode else None
    result = dc.DependabotCoverageRunner(config=config).run(context)
    return sorted(row["ruleId"] for row in result.sarif["runs"][0]["results"])


@pytest.mark.parametrize(
    ("watched", "unwatched", "thin"),
    [
        (0, 20, True),  # no folder watched, at the count floor
        (0, 19, False),  # just under the count floor
        (1, 20, True),  # a share of 1 in 21, under a quarter
        (7, 21, False),  # a share of exactly a quarter
        (1, 3, False),  # a small repository stays per folder
        (6, 20, True),  # a share of 6 in 26, just under a quarter
    ],
)
def test_a_thinly_watched_ecosystem_is_one_note(tmp_path: Path, watched: int, unwatched: int, thin: bool) -> None:
    root = _thin_target(tmp_path, watched, unwatched)
    expected = [dc.RULE_THIN] if thin else [dc.RULE_UNWATCHED] * unwatched
    assert _thin_rules(tmp_path, root) == expected


def test_the_setting_reports_each_folder_and_refuses_a_bad_value(tmp_path: Path) -> None:
    root = _thin_target(tmp_path, 0, 20)
    assert _thin_rules(tmp_path, root, "each") == [dc.RULE_UNWATCHED] * 20
    assert _thin_rules(tmp_path, root, "note") == [dc.RULE_THIN]
    with pytest.raises(ForePassError):
        Configuration(raw={"dependabot_thin_coverage": "some"}).dependabot_thin_coverage()


def test_the_thin_note_keeps_its_fingerprint_and_skips_excluded_folders(tmp_path: Path) -> None:
    root = _thin_target(tmp_path, 1, 20, excluded=10)
    first = dc.check(root, dc.read_entries(root / _CONFIG), {"npm": _npm_files(root)}, _CONFIG)
    _write(root, "u99/package.json", _package())
    second = dc.check(root, dc.read_entries(root / _CONFIG), {"npm": _npm_files(root)}, _CONFIG)
    assert [finding.fingerprint_key for finding in first] == [finding.fingerprint_key for finding in second]
    assert "1 of the 21 folder(s)" in first[0].message and "1 of the 22 folder(s)" in second[0].message


def _npm_files(root: Path) -> list[str]:
    return sorted(path.relative_to(root).as_posix() for path in root.rglob("package.json"))
