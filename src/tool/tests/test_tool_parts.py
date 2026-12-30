# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 17d5e912-feec-4b5d-9ddb-6d507c54d62d
# Created: 2026

# COMPONENT: ForePassToolPartsTests
# PURPOSE: Tests tools.parts.toml against tools.lock and against each file that names a part, both ways, and tests
#   the record's rules and the refresh script's helpers with recorded answers (#489, #490).
# RELATES: [[ForePassToolParts]] [[ForePassRefreshToolParts]]

import importlib.util
import json
import re
import tomllib
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from urllib.parse import urlsplit

import pytest

from forepass.core import tool_lock, tool_parts
from forepass.core.errors import ForePassError
from forepass.tracks import tools_check, tools_watch

_ROOT = Path(__file__).resolve().parents[3]
_PARTS = tool_parts.load(_ROOT / tool_parts.FILE_NAME)
_LOCK = tool_lock.load(_ROOT / "tools.lock")
# containers/test builds ForePass's own test image, which tools.lock does not hold. ForePass itself uses its runtime
# dependencies from pyproject.toml (#499).
_OUTSIDE_LOCK = ("forepass-test", "forepass")
# template-js is ForePass's own package of npm parts, so no part is its main one.
# Google publishes the Google Cloud CLI with no source repository that tags each release, so only its image is a part.
_NO_MAIN = ("template-js", "google-cloud-cli")


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("refresh_tool_parts", _ROOT / "scripts" / "refresh_tool_parts.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _bare(version: str) -> str:
    return version.rsplit("/", 1)[-1].removeprefix("v")


def test_each_tool_of_tools_lock_has_parts_and_one_main_part_of_its_version() -> None:
    coverage = tool_parts.coverage(_PARTS, _LOCK.tool_ids(), extra=_OUTSIDE_LOCK)
    assert coverage.missing == [] and coverage.unknown == []
    for tool in _LOCK.tool_ids():
        mains = [part for part in _PARTS if part.main_of == tool]
        if tool in _NO_MAIN:
            assert mains == [], tool
            continue
        assert len(mains) == 1, (tool, [part.name for part in mains])
        assert _bare(mains[0].version) == _LOCK.get(tool).version, (tool, mains[0].version)


def test_each_package_decides_its_cpe_and_an_image_has_none() -> None:
    # A person writes each package's CPE from NVD's dictionary, or "none", so a new part cannot skip the choice.
    for part in _PARTS:
        assert bool(part.cpe) == bool(part.package), part.name


def test_each_part_with_a_repository_has_its_baseline() -> None:
    for part in _PARTS:
        if part.image:
            continue
        if not part.repository:
            assert part.note, part.name
            continue
        assert part.tag and re.fullmatch(r"[0-9a-f]{40}", part.commit), part.name
        if part.repository.startswith("https://github.com/"):
            assert part.owner_id and part.repository_id and part.license, part.name
        else:
            assert part.note, part.name
        # The tag is the release of the version that the part pins, so a pin that changed shows here.
        assert "tag" in part.by_hand or part.tag in _script().tag_candidates(part, part.repository), part.name


def _needles(part: tool_parts.Part) -> list[str]:
    """Returns the text that each file naming the part must hold."""
    if part.image:
        return [part.image]
    kind, path, version, _ = tool_parts.purl(part.package)
    name = path.rsplit("/", 1)[-1].replace("%40", "@")
    if kind == "pypi":
        return [f"{name}=={version}".lower()]
    if kind == "npm":
        return [f'"{path.replace("%40", "@")}": "{version}"']
    if kind == "nuget":
        return [f'Include="{name}" Version="{version}"']
    if kind == "maven":
        return [name, version]
    return [_bare(version)]


def test_each_file_that_a_part_names_holds_the_part() -> None:
    for part in _PARTS:
        for named in part.named_in:
            if named == "tools.lock" and part.package:
                # tools.lock names an upstream tool's package by the tool's version.
                assert _LOCK.get(part.main_of).version == _bare(part.version), part.name
                continue
            text = (_ROOT / named).read_text(encoding="utf-8")
            text = text.lower() if part.purl_type == "pypi" else text
            for needle in _needles(part):
                assert needle in text, (part.name, named, needle)


# The files whose pins the record must hold, and the forms of a pin in them.
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}")
_ARG = re.compile(r"^ARG ([A-Z0-9_]+_VERSION)=(\S+)$", re.MULTILINE)
_PIP = re.compile(r"(?<![\w.-])([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.]*)")
_MAVEN_PATH = re.compile(r"(?:[a-z0-9-]+/)+([a-z0-9_.-]+)/([0-9][A-Za-z0-9.-]*)/\1-\2")
_RELEASE = re.compile(r"releases/download/v?([0-9][0-9.]*)/|version=\"v([0-9][0-9.]*)\"")
_NUGET = re.compile(r'PackageReference Include="([^"]+)" Version="([^"]+)"')
_ASSIGN = re.compile(r'(?:^ARG |[;\s])([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|([^"\s;\\]+))', re.MULTILINE)
_COORDINATE = re.compile(r"(?<![\w.-])([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9.-]*)")
_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand(text: str) -> str:
    """Returns the text with each ${NAME} of an ARG or a shell assignment replaced by its value.

    A Dockerfile can fetch a new jar through variables that already exist, such as "${p}/pitest-entry/${v}/...". With
    the variables expanded, the jar's Maven path is in the text, so the test sees it.
    """
    values: dict[str, str] = {}
    for name, quoted, bare in _ASSIGN.findall(text):
        values.setdefault(name, quoted or bare)
    for _ in range(3):
        text = _VARIABLE.sub(lambda match: values.get(match.group(1), match.group(0)), text)
    return text


def pins(name: str, text: str) -> list[tuple[str, str]]:
    """Returns each pin of a file as (kind, value): an image, a version, a pypi, a maven, an npm, or a nuget pin."""
    if name == "pyproject.toml":
        # Only the runtime dependencies are ForePass's own parts. Each must be pinned to one version, so an unpinned
        # one is a pin that no part can hold.
        return [("pypi", f"{match.group(1).lower()}@{match.group(2)}") if match else ("unpinned", dependency)
                for dependency in tomllib.loads(text)["project"]["dependencies"]
                for match in [re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.]*)", dependency)]]
    found: list[tuple[str, str]] = [("image", image) for image in _IMAGE.findall(text)]
    if name.endswith("package.json"):
        data = json.loads(text)
        # An override pins a package that another one brings in, so it is a part that the file names too.
        named = {**data.get("dependencies", {}), **data.get("overrides", {})}
        return found + [("npm", f"{key}@{value}") for key, value in named.items() if isinstance(value, str)]
    text = expand(text)
    found += [("version", value) for _, value in _ARG.findall(text)]
    found += [("pypi", f"{package.lower()}@{version}") for package, version in _PIP.findall(text)]
    found += [("maven", f"{artifact}@{version}") for artifact, version in _MAVEN_PATH.findall(text)]
    found += [("maven", f"{artifact}@{version}") for _, artifact, version in _COORDINATE.findall(text)]
    found += [("version", left or right) for left, right in _RELEASE.findall(text)]
    found += [("nuget", f"{package}@{version}") for package, version in _NUGET.findall(text)]
    return found


def _named_files() -> list[str]:
    files = ["tools.lock", "pyproject.toml", "pip.txt"]
    for folder in sorted((_ROOT / "containers").iterdir()):
        for name in ("Dockerfile", "build.sh", "requirements.txt", "pip.txt", "package.json", "analyzers.props"):
            if (folder / name).is_file():
                files.append(f"containers/{folder.name}/{name}")
        # A helper that fetches a part could pin its version too.
        files += [f"containers/{folder.name}/{path.name}" for path in sorted(folder.glob("*.py"))]
    return files


def unrecorded(name: str, text: str, parts: list[tool_parts.Part]) -> list[tuple[str, str]]:
    """Returns each pin of the file that no part named in the file records."""
    mine = [part for part in parts if name in part.named_in]
    if name == "tools.lock":
        # tools.lock pins the self-built images by their local tags, and the upstream ones by digest.
        text = "\n".join(line for line in text.splitlines() if line.startswith("source ="))
    missing = []
    for kind, value in pins(name, text):
        if kind == "unpinned":
            ok = False
        elif kind == "image":
            ok = any(part.image == value or part.image.endswith("@" + value.rsplit("@", 1)[-1]) and
                     value.split("@")[0] in part.image for part in mine)
        elif kind == "version":
            ok = any(_bare(part.version) == value.removeprefix("v") for part in mine)
        else:
            package, _, version = value.rpartition("@")
            ok = any(part.purl_type == kind and _bare(part.version) == version and
                     tool_parts.purl(part.package)[1].replace("%40", "@").rsplit("/", 1)[-1].lower() ==
                     package.rsplit("/", 1)[-1].lower() for part in mine)
        if not ok:
            missing.append((kind, value))
    return missing


def test_the_record_holds_each_pin_of_each_file_that_names_parts() -> None:
    for name in _named_files():
        text = (_ROOT / name).read_text(encoding="utf-8")
        assert unrecorded(name, text, _PARTS) == [], name


def test_a_planted_pin_that_the_record_does_not_hold_is_found() -> None:
    # The red check of the test above: each form of a pin, planted in the PIT image's Dockerfile.
    name = "containers/pit/Dockerfile"
    text = (_ROOT / name).read_text(encoding="utf-8") + "\n".join([
        "ARG GUAVA_VERSION=33.0.0",
        'fetch "com/google/guava/guava/33.0.0/guava-33.0.0.jar"',
        "RUN pip install requests==2.32.0",
        "FROM alpine:3.21@sha256:" + "a" * 64,
        'url = "https://github.com/x/y/releases/download/v9.9.9/y"',
        # A new jar through the variables that the file sets already: p="org/pitest" and v="${PITEST_VERSION}".
        'fetch "${p}/pitest-html-report/${v}/pitest-html-report-${v}.jar"',
        "RUN mvn org.apache.maven.plugins:maven-site-plugin:3.21.0:site",
    ])
    assert unrecorded(name, text, _PARTS) == [
        ("image", "alpine:3.21@sha256:" + "a" * 64), ("version", "33.0.0"), ("pypi", "requests@2.32.0"),
        ("maven", "guava@33.0.0"), ("maven", "pitest-html-report@1.31.0"), ("maven", "maven-site-plugin@3.21.0"),
        ("version", "9.9.9")]
    package = '{"dependencies": {"eslint": "10.16.0", "left-pad": "1.3.0"}, "overrides": {"ms": "2.1.3"}}'
    assert unrecorded("containers/eslint/package.json", package, _PARTS) == [("npm", "left-pad@1.3.0"),
                                                                             ("npm", "ms@2.1.3")]


def test_a_new_runtime_dependency_of_forepass_needs_a_part_and_a_pin() -> None:
    text = (_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert unrecorded("pyproject.toml", text, _PARTS) == []
    planted = text.replace("dependencies = [", 'dependencies = ["requests==2.32.0", "rich", ', 1)
    assert unrecorded("pyproject.toml", planted, _PARTS) == [("pypi", "requests@2.32.0"), ("unpinned", "rich")]
    # The dev extras, such as pytest, are not ForePass's runtime, so they are not parts.
    runtime = tomllib.loads(text)["project"]["dependencies"]
    assert len(pins("pyproject.toml", text)) == len(runtime)
    assert not any(value.startswith("pytest") for _, value in pins("pyproject.toml", text))


def test_the_record_round_trips_and_its_rules_hold(tmp_path: Path) -> None:
    text = (_ROOT / tool_parts.FILE_NAME).read_text(encoding="utf-8")
    assert tool_parts.dumps(_PARTS) == text
    good = _PARTS[0]
    for bad, message in [
        (replace(good, package="pkg:maven/a/b@1"), "and not both"),
        (replace(good, image="", package="pkg:cargo/x@1"), "not a package URL"),
        (replace(good, image="python:3.12"), "with a sha256 digest"),
        (replace(good, main_of="other"), "which its used_by does not name"),
        (replace(good, repository="http://example.com/x"), "not an HTTPS URL"),
        (replace(good, commit="abc"), "not a full SHA-1"),
        (replace(good, by_hand=("license",)), "not a field of its baseline with a value"),
        (replace(good, by_hand=("name",), license="MIT"), "not a field of its baseline"),
        (replace(good, by_hand=("license",), license="MIT", note=""), "no note that names their source"),
        (replace(good, cpe=("cpe:2.3:a:pallets:jinja:2.10",)), "cpe:2.3:a:vendor:product"),
        (replace(good, cpe=("none", "cpe:2.3:a:pallets:jinja")), "cpe:2.3:a:vendor:product"),
        (replace(good, bundles=("x:*",)), "which only a release of a repository has"),
    ]:
        with pytest.raises(ForePassError, match=message):
            tool_parts.check([bad])
    with pytest.raises(ForePassError, match="repeats"):
        tool_parts.check([good, good])
    path = tmp_path / tool_parts.FILE_NAME
    path.write_text('[[part]]\nname = "x"\nused_by = ["x"]\nnamed_in = ["x"]\nimage = "a@sha256:' + "0" * 64 +
                    '"\nsecret = "y"\n', encoding="utf-8")
    with pytest.raises(ForePassError, match="unknown key"):
        tool_parts.load(path)
    assert tomllib.loads(tool_parts.dumps([good]))["part"][0]["image"] == good.image


@pytest.mark.parametrize(("text", "expected"), [
    ("scm:git:https://github.com/hcoles/pitest.git", "https://github.com/hcoles/pitest"),
    ("scm:git:git@github.com:google/error-prone.git", "https://github.com/google/error-prone"),
    ("git://github.com/ryanzim/ejs-lint.git", "https://github.com/ryanzim/ejs-lint"),
    ("git+https://github.com/eslint/eslint.git", "https://github.com/eslint/eslint"),
    ("https://github.com/pallets/jinja/tree/main/src", "https://github.com/pallets/jinja"),
    ("scm:git:https://gitbox.apache.org/repos/asf/maven.git", "https://github.com/apache/maven"),
    ("https://git-wip-us.apache.org/repos/asf?p=freemarker.git", "https://github.com/apache/freemarker"),
    ("https://gitlab.ow2.org/asm/asm", "https://gitlab.ow2.org/asm/asm"),
    ("https://beautifier.io", ""),
    ("https://example.com/owner/name", ""),
])
def test_the_script_reads_a_repository_from_each_form_that_registries_use(text: str, expected: str) -> None:
    assert _script().normal_repository(text) == expected


def test_the_script_refuses_xml_with_a_dtd() -> None:
    script = _script()
    with pytest.raises(ForePassError, match="DTD"):
        script.parse_xml(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><project>&a;</project>')
    assert script.parse_xml(b"<project><url>x</url></project>").findtext("url") == "x"


def test_the_script_tries_the_tag_forms_that_projects_use() -> None:
    script = _script()
    part = tool_parts.Part(name="dataflow-nullaway", used_by=("errorprone",), named_in=("x",),
                           package="pkg:maven/org.checkerframework/dataflow-nullaway@4.3.1")
    found = script.tag_candidates(part, "https://github.com/typetools/checker-framework")
    assert {"v4.3.1", "4.3.1", "checker-framework-4.3.1", "v_4.3.1", "version-4.3.1"} <= set(found)
    asm = tool_parts.Part(name="asm-tree", used_by=("pit",), named_in=("x",),
                          package="pkg:maven/org.ow2.asm/asm-tree@9.11")
    assert "ASM_9_11" in script.tag_candidates(asm, "https://gitlab.ow2.org/asm/asm")


class _Registry:
    """Answers as Maven Central and GitHub do, from a table of URL to body."""

    def __init__(self, answers: dict[str, bytes]) -> None:
        self.answers = answers
        self.urls: list[str] = []

    def get(self, url: str, **kwargs: object) -> bytes:
        self.urls.append(url)
        return self.answers[url]


_POM = b"""<project xmlns="http://maven.apache.org/POM/4.0.0"><licenses><license><name>Apache 2.0</name></license>
</licenses><scm><connection>scm:git:https://github.com/old/demo.git</connection></scm></project>"""


def test_the_script_fills_a_baseline_from_the_registry_git_and_github(monkeypatch) -> None:
    script = _script()
    sha = "1" * 40
    monkeypatch.setattr(script, "tags", lambda repository: {"v1.2.3": sha, "v1.2.2": "2" * 40})
    registry = _Registry({
        "https://repo1.maven.org/maven2/org/demo/demo/1.2.3/demo-1.2.3.pom": _POM,
        "https://api.github.com/repos/old/demo": json.dumps({"full_name": "new/demo", "id": 5, "owner": {"id": 6}})
        .encode(),
        "https://api.github.com/repos/new/demo": json.dumps({"full_name": "new/demo", "id": 5, "owner": {"id": 6}})
        .encode(),
        "https://api.github.com/repos/new/demo/license?ref=v1.2.3": b'{"license": {"spdx_id": "Apache-2.0"}}',
    })
    part = tool_parts.Part(name="demo", used_by=("x",), named_in=("x",), package="pkg:maven/org.demo/demo@1.2.3")
    notes: list[str] = []
    filled = script.refresh(part, registry, registry, notes, {})
    assert (filled.repository, filled.tag, filled.commit, filled.repository_id, filled.owner_id, filled.license,
            filled.declared_license) == ("https://github.com/new/demo", "v1.2.3", sha, 5, 6, "Apache-2.0", "Apache 2.0")
    assert notes == [("demo: the registry names https://github.com/old/demo, which GitHub moved to"
                      " https://github.com/new/demo. The record holds the new name.")]
    # A second run keeps each value. A tag that now names another commit is a note, and the record keeps its value.
    monkeypatch.setattr(script, "tags", lambda repository: {"v1.2.3": "3" * 40})
    notes.clear()
    again = script.refresh(filled, registry, registry, notes, {})
    assert again == filled
    assert notes == [f"demo: the tag v1.2.3 now names {'3' * 40}, not {sha}."]


def test_a_new_version_resets_the_baseline_even_a_value_written_by_hand(monkeypatch) -> None:
    script = _script()
    monkeypatch.setattr(script, "tags", lambda repository: {"v1.2.4": "4" * 40})
    registry = _Registry({
        "https://repo1.maven.org/maven2/org/demo/demo/1.2.4/demo-1.2.4.pom": _POM.replace(b"old/demo", b"new/demo"),
        "https://api.github.com/repos/new/demo": json.dumps({"full_name": "new/demo", "id": 5, "owner": {"id": 6}})
        .encode(),
        "https://api.github.com/repos/new/demo/license?ref=v1.2.4": b'{"license": {"spdx_id": "NOASSERTION"}}',
    })
    old = tool_parts.Part(name="demo", used_by=("x",), named_in=("x",), package="pkg:maven/org.demo/demo@1.2.4",
                          repository="https://github.com/new/demo", tag="v1.2.3", commit="1" * 40, license="MIT",
                          declared_license="Apache 2.0", owner_id=6, repository_id=5, by_hand=("license",),
                          note="The license was written by hand.")
    notes: list[str] = []
    new = script.refresh(old, registry, registry, notes, {})
    assert (new.tag, new.commit, new.license, new.by_hand) == ("v1.2.4", "4" * 40, "", ())
    assert notes[0] == ("demo: the version 1.2.4 does not match the tag v1.2.3, so the script reset the baseline."
                        " Write again each value that was written by hand.")
    assert "GitHub names no SPDX license at v1.2.4" in notes[1]


def test_the_watch_may_read_the_host_of_each_part_s_repository() -> None:
    # The watch asks each repository for its tag, so a host that it may not read leaves the tag unchecked (#319).
    hosts = {urlsplit(part.repository).hostname for part in _PARTS if part.repository}
    assert hosts - set(tools_watch.HOSTS) == set()
    assert hosts - set(tools_check.SOURCES["watch"]) == set()
