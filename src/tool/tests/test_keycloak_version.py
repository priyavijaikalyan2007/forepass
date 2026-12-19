# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 27c50b34-aec5-4f47-a8d4-8e670f23f7c0
# Created: 2026

# COMPONENT: ForePassKeycloakVersionCheckTests
# PURPOSE: Tests the Keycloak version check on planted targets, against planted release data.
# RELATES: [[ForePassKeycloakVersionCheck]], [[ForePassKeycloakReleaseData]]
# FLOW: pytest -> planted pom.xml and Dockerfile -> KeycloakVersionRunner -> findings
# SECURITY: Writes only under pytest's temporary folder.

"""Tests for the Keycloak version check."""

import re
from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import keycloak_releases
from forepass.runners.code_security import keycloak_version as kv
from forepass.runners.code_security import maven_pom

# Planted releases: 26.9 is the latest minor line of 26, and 27.0.0 shipped on 2027-01-05.
_DATA = (
    ("27.0.1", "2027-01-20", ("CVE-2027-0001",)),
    ("27.0.0", "2027-01-05", ()),
    ("26.9.2", "2026-12-30", ("CVE-2026-0002", "CVE-2026-0003")),
    ("26.9.1", "2026-12-01", ("CVE-2026-0002",)),
    ("26.9.0", "2026-11-01", ()),
    ("26.8.3", "2026-10-01", ("CVE-2026-0009",)),
)


@pytest.fixture(autouse=True)
def planted_releases(monkeypatch: pytest.MonkeyPatch) -> None:
    _plant(monkeypatch, "2027-02-01")


def _plant(monkeypatch: pytest.MonkeyPatch, data_date: str) -> None:
    releases = sorted(
        ((kv._key(version), version, date, frozenset(cves)) for version, date, cves in _DATA), reverse=True
    )
    monkeypatch.setattr(kv, "_RELEASES", releases)
    monkeypatch.setattr(kv, "LATEST", releases[0][1])
    monkeypatch.setattr(keycloak_releases, "DATA_DATE", data_date)


_POM = """\
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>com.example</groupId>
  <artifactId>acme-providers</artifactId>
  <version>1.0.0</version>
  <properties>
    <keycloak.version>{version}</keycloak.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.keycloak</groupId>
      <artifactId>keycloak-server-spi</artifactId>
      <version>${{keycloak.version}}</version>
      <scope>provided</scope>
    </dependency>
  </dependencies>
</project>
"""


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(tmp_path: Path, root: Path) -> base.RunnerResult:
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    return kv.KeycloakVersionRunner().run(context)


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


def _messages(tmp_path: Path, root: Path) -> list[str]:
    result = _run(tmp_path, root)
    return [entry["message"]["text"] for entry in result.sarif["runs"][0]["results"]]


@pytest.mark.parametrize("image", ["python:3.12", "ghcr.io/example/keycloak:26.8.3"])
def test_a_target_without_keycloak_is_skipped(tmp_path: Path, image: str) -> None:
    root = tmp_path / "target"
    _write(root, "Dockerfile", f"FROM {image}\n")
    assert _run(tmp_path, root).status is base.RunnerStatus.SKIPPED


def test_the_latest_release_gives_no_finding(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _POM.format(version="27.0.1"))
    assert _results(tmp_path, root) == []


def test_a_version_behind_its_line_lands_on_the_property(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _POM.format(version="27.0.0"))
    assert _results(tmp_path, root) == [(kv.RULE_BEHIND, "pom.xml", 7)]
    [message] = _messages(tmp_path, root)
    assert "behind 27.0.1, the latest release of the 27.0 line, as of 2027-02-01" in message
    assert "list 1 CVE id(s)" in message


def test_the_last_minor_line_of_a_major_is_supported_for_six_months(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _POM.format(version="26.9.2"))
    assert _results(tmp_path, root) == []
    _plant(monkeypatch, "2027-07-10")
    [message] = _messages(tmp_path, root)
    assert "on the 26.9 line, which Keycloak no longer supports" in message
    assert "only in the 27.0 line" in message


def test_an_older_minor_line_is_not_supported(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _POM.format(version="26.8.3"))
    [message] = _messages(tmp_path, root)
    assert "Keycloak 26.8.3 is on the 26.8 line, which Keycloak no longer supports" in message
    assert "only in the 27.0 and 26.9 lines" in message
    # CVE-2026-0002, CVE-2026-0003, and CVE-2027-0001 are listed later and not in 26.8.3 or earlier.
    assert "list 3 CVE id(s)" in message


def test_a_cve_that_an_earlier_release_lists_is_not_counted_again() -> None:
    assert kv.new_cves("26.9.1") == 2
    assert kv.new_cves("27.0.1") == 0


@pytest.mark.parametrize(
    "version",
    ["27.0.9", "1.0.0-SNAPSHOT", "26.9.1.redhat-00001", "${undefined.property}", "[26.0,27.0)"],
)
def test_a_version_that_the_check_cannot_tell_gives_no_finding(tmp_path: Path, version: str) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _POM.format(version=version))
    result = _run(tmp_path, root)
    assert result.sarif["runs"][0]["results"] == []
    if version != "27.0.9":
        assert "could not tell 1 version(s)" in result.message


def test_a_property_of_a_parent_pom_lands_in_the_parent(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _POM.format(version="26.9.1").replace("<dependencies>", "<dependencies><!-- -->"))
    child = _POM.replace("    <keycloak.version>{version}</keycloak.version>\n", "").replace(
        "  <groupId>com.example</groupId>",
        "  <parent>\n    <groupId>com.example</groupId>\n    <artifactId>acme-providers</artifactId>\n"
        "    <version>1.0.0</version>\n  </parent>\n  <groupId>com.example</groupId>",
    )
    _write(root, "module/pom.xml", child.format())
    assert _results(tmp_path, root) == [(kv.RULE_BEHIND, "pom.xml", 7)]


def test_the_spi_bom_and_a_literal_version_count(tmp_path: Path) -> None:
    root = tmp_path / "target"
    pom = (
        '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <dependencyManagement>\n    <dependencies>\n'
        "      <dependency>\n        <groupId>org.keycloak.bom</groupId>\n"
        "        <artifactId>keycloak-spi-bom</artifactId>\n        <version>26.9.1</version>\n"
        "        <type>pom</type>\n        <scope>import</scope>\n      </dependency>\n"
        "      <dependency>\n        <groupId>org.keycloak</groupId>\n"
        "        <artifactId>keycloak-admin-client</artifactId>\n        <version>26.0.1</version>\n"
        "      </dependency>\n    </dependencies>\n  </dependencyManagement>\n</project>\n"
    )
    _write(root, "pom.xml", pom)
    # The admin client has versions of its own, so only the BOM counts.
    assert _results(tmp_path, root) == [(kv.RULE_BEHIND, "pom.xml", 7)]


def test_a_module_of_keycloak_itself_is_not_checked(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(
        root,
        "pom.xml",
        '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <groupId>org.keycloak</groupId>\n'
        "  <artifactId>keycloak-parent</artifactId>\n  <version>26.8.3</version>\n</project>\n",
    )
    module = _POM.format(version="26.8.3").replace(
        "  <groupId>com.example</groupId>",
        "  <parent>\n    <groupId>org.keycloak</groupId>\n    <artifactId>keycloak-parent</artifactId>\n"
        "    <version>26.8.3</version>\n  </parent>",
    )
    _write(root, "services/pom.xml", module)
    assert _results(tmp_path, root) == []


@pytest.mark.parametrize(
    ("dockerfile", "expected"),
    [
        ("FROM quay.io/keycloak/keycloak:27.0.1\n", []),
        ("FROM quay.io/keycloak/keycloak:27.0.0\n", [1]),
        ("# syntax=docker/dockerfile:1\nFROM keycloak/keycloak:27.0.0-1 AS builder\n", [2]),
        ("FROM --platform=$BUILDPLATFORM quay.io/keycloak/keycloak:27.0.0@sha256:" + "a" * 64 + "\n", [1]),
        ("ARG KC_VERSION=27.0.0\nFROM quay.io/keycloak/keycloak:${KC_VERSION}\n", [2]),
        ("FROM quay.io/keycloak/keycloak:${KC_VERSION:-27.0.0}\n", [1]),
        # A line tag floats to the latest patch of a supported line.
        ("FROM quay.io/keycloak/keycloak:27.0\n", []),
        ("FROM quay.io/keycloak/keycloak:26.8\n", [1]),
        ("FROM quay.io/keycloak/keycloak:latest\n", []),
        ("FROM quay.io/keycloak/keycloak@sha256:" + "a" * 64 + "\n", []),
        (
            "FROM quay.io/keycloak/keycloak:27.0.0 AS builder\nRUN /opt/keycloak/bin/kc.sh build\n"
            "FROM quay.io/keycloak/keycloak:27.0.0\nCOPY --from=builder /opt/keycloak/ /opt/keycloak/\n",
            [1, 3],
        ),
    ],
)
def test_the_base_image_tag_of_a_dockerfile(tmp_path: Path, dockerfile: str, expected: list[int]) -> None:
    root = tmp_path / "target"
    _write(root, "Dockerfile", dockerfile)
    assert [line for _, _, line in _results(tmp_path, root)] == expected


def test_a_provider_built_against_another_version_than_the_image(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "providers/pom.xml", _POM.format(version="27.0.0"))
    _write(root, "Dockerfile", "FROM quay.io/keycloak/keycloak:27.0.1\n")
    assert _results(tmp_path, root) == [
        (kv.RULE_BEHIND, "providers/pom.xml", 7),
        (kv.RULE_MISMATCH, "providers/pom.xml", 7),
    ]
    mismatch = _messages(tmp_path, root)[1]
    assert "builds against Keycloak 27.0.0, but the base image at Dockerfile:1 runs Keycloak 27.0.1" in mismatch


def test_two_image_versions_make_the_pairing_unclear(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _POM.format(version="27.0.1"))
    _write(root, "a/Dockerfile", "FROM quay.io/keycloak/keycloak:27.0.0\n")
    _write(root, "b/Dockerfile", "FROM quay.io/keycloak/keycloak:27.0.1\n")
    assert [rule for rule, _, _ in _results(tmp_path, root)] == [kv.RULE_BEHIND]


def test_the_rules_map_to_their_categories() -> None:
    mapping = categories.CategoryMap()
    assert mapping.category_of(kv.TOOL_ID, kv.RULE_BEHIND) == "2"
    assert mapping.category_of(kv.TOOL_ID, kv.RULE_MISMATCH) == "19"


def test_the_pinned_release_data_is_well_formed() -> None:
    # The real data module, which the planted fixture does not change.
    versions = [version for version, _, _ in keycloak_releases.RELEASES]
    assert versions == sorted(versions, key=kv._key, reverse=True)
    assert all(re.fullmatch(r"\d+\.\d+\.\d+", version) for version in versions)
    for _, date, cves in keycloak_releases.RELEASES:
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", date)
        assert all(re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) for cve in cves)


def test_properties_resolve_through_references_and_the_nearest_pom_wins(tmp_path: Path) -> None:
    near = maven_pom.parse(
        "<project><properties><a>${b}</a><b>26.9.1</b></properties><version>1</version></project>"
    )
    far = maven_pom.parse("<project><properties><b>1.0</b><c>x</c></properties></project>")
    defined = maven_pom.properties([(tmp_path / "near.xml", near), (tmp_path / "far.xml", far)])
    value, holder = maven_pom.resolve("${a}", defined)  # type: ignore[misc]
    assert value == "26.9.1" and holder is not None and holder.path.name == "near.xml"
    assert maven_pom.resolve("${c}-${project.version}", defined) == ("x-1", None)
    assert maven_pom.resolve("${missing}", defined) is None
    loop = maven_pom.parse("<project><properties><a>${a}</a></properties></project>")
    assert maven_pom.resolve("${a}", maven_pom.properties([(tmp_path / "p.xml", loop)])) is None


def test_two_stages_with_one_image_keep_two_fingerprints(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "Dockerfile", "FROM keycloak/keycloak:27.0.0 AS builder\nFROM keycloak/keycloak:27.0.0\n")
    result = _run(tmp_path, root)
    prints = [entry["partialFingerprints"] for entry in result.sarif["runs"][0]["results"]]
    assert len(prints) == 2 and prints[0] != prints[1]
