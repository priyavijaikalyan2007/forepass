# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 046c062b-bd2d-45db-a208-371757cf380e
# Created: 2026

# COMPONENT: ForePassMavenBuildCheckTests
# PURPOSE: Tests the Maven build check on planted pom, settings, wrapper, and script files.
# RELATES: [[ForePassMavenBuildCheck]], [[ForePassMavenPom]]
# FLOW: pytest -> planted Maven files -> MavenBuildRunner -> findings
# SECURITY: Writes only under pytest's temporary folder.

"""Tests for the Maven build check."""

from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import maven_build as mb

_HEAD = '<project xmlns="http://maven.apache.org/POM/4.0.0">\n<modelVersion>4.0.0</modelVersion>\n'


def _pom(body: str, coordinates: str = "<groupId>com.acme</groupId><artifactId>app</artifactId>") -> str:
    return f"{_HEAD}{coordinates}<version>1.0</version>\n{body}\n</project>\n"


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(tmp_path: Path, root: Path) -> base.RunnerResult:
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    return mb.MavenBuildRunner().run(context)


def _results(tmp_path: Path, root: Path) -> list[tuple[str, str, int]]:
    result = _run(tmp_path, root)
    assert result.status is base.RunnerStatus.RAN, result.message
    return sorted(
        (
            entry["ruleId"],
            entry["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            entry["locations"][0]["physicalLocation"]["region"]["startLine"],
        )
        for entry in result.sarif["runs"][0]["results"]
    )


def _found(tmp_path: Path, root: Path) -> list[tuple[str, str, str]]:
    """Returns each finding as its rule, its file, and the text of its line, which names what it points at."""
    return sorted(
        (rule, uri, (root / uri).read_text(encoding="utf-8").splitlines()[line - 1].strip())
        for rule, uri, line in _results(tmp_path, root)
    )


def _dependency(version: str, artifact: str = "lib", group: str = "org.x") -> str:
    return (
        f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
        f"<version>{version}</version></dependency>"
    )


@pytest.mark.parametrize(
    ("version", "kind"),
    [
        ("1.0", None),
        ("[1.0]", None),
        ("[1.0,2.0)", "range"),
        ("(,1.0]", "range"),
        ("[1.*]", "range"),
        ("[1.0],[1.2,)", "range"),
        ("LATEST", "meta"),
        ("RELEASE", "meta"),
        ("1.0-SNAPSHOT", "snapshot"),
        ("1.0-20260101.120000-3", None),
    ],
)
def test_version_kind_follows_maven(version: str, kind: str | None) -> None:
    assert mb.version_kind(version) == kind


def test_moving_versions_are_reported_everywhere_they_can_appear(tmp_path: Path) -> None:
    root = tmp_path / "target"
    body = (
        f"<dependencies>\n{_dependency('[1.0,2.0)')}\n</dependencies>\n"
        "<dependencyManagement><dependencies>\n"
        f"{_dependency('LATEST', 'bom')}\n</dependencies></dependencyManagement>\n"
        "<build><plugins><plugin><groupId>org.x</groupId><artifactId>p</artifactId><version>1.0</version>\n"
        f"<dependencies>\n{_dependency('2.0-SNAPSHOT', 'pd')}\n</dependencies></plugin></plugins>\n"
        "<extensions><extension><groupId>org.x</groupId><artifactId>ext</artifactId>\n"
        "<version>RELEASE</version></extension></extensions></build>\n"
        f"<profiles><profile><id>p</id><dependencies>\n{_dependency('(,3]', 'prof')}\n</dependencies></profile>"
        "</profiles>"
    )
    _write(root, "pom.xml", _pom(body))
    texts = [text for rule, _, text in _found(tmp_path, root) if rule == mb.RULE_UNPINNED]
    assert len(texts) == 5
    for marker in ("[1.0,2.0)", "LATEST", "2.0-SNAPSHOT", "RELEASE", "(,3]"):
        assert any(marker in text for text in texts), marker


def test_a_resolved_property_and_an_exact_pin_are_judged_by_value(tmp_path: Path) -> None:
    root = tmp_path / "target"
    body = (
        "<properties><x.version>[1,2)</x.version><y.version>1.4</y.version></properties>\n"
        f"<dependencies>\n{_dependency('${x.version}')}\n{_dependency('${y.version}', 'y')}\n"
        f"{_dependency('[1.0]', 'z')}\n{_dependency('${missing}', 'w')}\n</dependencies>"
    )
    _write(root, "pom.xml", _pom(body))
    found = _found(tmp_path, root)
    assert [(rule, uri) for rule, uri, _ in found] == [(mb.RULE_UNPINNED, "pom.xml")]
    assert "${x.version}" in found[0][2]


def test_a_snapshot_of_the_targets_own_module_is_not_reported(tmp_path: Path) -> None:
    root = tmp_path / "target"
    parent = _pom("<packaging>pom</packaging><modules><module>a</module><module>b</module></modules>").replace(
        "<version>1.0</version>", "<version>2.0-SNAPSHOT</version>"
    )
    _write(root, "pom.xml", parent)
    parent_block = (
        "<parent><groupId>com.acme</groupId><artifactId>app</artifactId><version>2.0-SNAPSHOT</version></parent>"
    )
    _write(root, "a/pom.xml", f"{_HEAD}{parent_block}\n<artifactId>a</artifactId>\n</project>\n")
    sibling = _dependency("${project.version}", "a", "com.acme")
    outside = _dependency("3.0-SNAPSHOT", "lib", "org.x")
    _write(
        root,
        "b/pom.xml",
        f"{_HEAD}{parent_block}\n<artifactId>b</artifactId>\n<dependencies>\n{sibling}\n{outside}\n"
        "</dependencies>\n</project>\n",
    )
    found = _found(tmp_path, root)
    assert [(rule, uri) for rule, uri, _ in found] == [(mb.RULE_UNPINNED, "b/pom.xml")]
    assert "3.0-SNAPSHOT" in found[0][2]


def test_a_plugin_without_a_version_follows_mavens_model_builder(tmp_path: Path) -> None:
    root = tmp_path / "target"
    parent = _pom(
        "<packaging>pom</packaging>\n<build><pluginManagement><plugins>\n"
        "<plugin><artifactId>maven-compiler-plugin</artifactId><version>3.14.0</version></plugin>\n"
        "</plugins></pluginManagement>\n<plugins>\n<plugin><artifactId>maven-jar-plugin</artifactId></plugin>\n"
        "</plugins></build>"
    )
    _write(root, "pom.xml", parent)
    child = (
        f"{_HEAD}<parent><groupId>com.acme</groupId><artifactId>app</artifactId><version>1.0</version></parent>\n"
        "<artifactId>child</artifactId>\n<build><plugins>\n"
        "<plugin><artifactId>maven-compiler-plugin</artifactId></plugin>\n"
        "<plugin><groupId>org.x</groupId><artifactId>tool-plugin</artifactId></plugin>\n"
        "</plugins></build>\n</project>\n"
    )
    _write(root, "child/pom.xml", child)
    found = _found(tmp_path, root)
    assert [(rule, uri) for rule, uri, _ in found] == [
        (mb.RULE_PLUGIN_VERSION, "child/pom.xml"),
        (mb.RULE_PLUGIN_VERSION, "pom.xml"),
    ]
    assert "tool-plugin" in found[0][2] and "maven-jar-plugin" in found[1][2]


def test_a_pom_with_a_parent_from_a_repository_is_skipped_by_the_plugin_rule(tmp_path: Path) -> None:
    root = tmp_path / "target"
    pom = (
        f"{_HEAD}<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId>"
        "<version>3.5.0</version><relativePath/></parent>\n<artifactId>app</artifactId>\n"
        "<build><plugins><plugin><groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build>\n</project>\n"
    )
    _write(root, "pom.xml", pom)
    result = _run(tmp_path, root)
    assert result.sarif["runs"][0]["results"] == []
    assert "For 1 pom(s), a parent comes from a repository" in result.message


def test_plain_http_repositories_are_reported_except_on_the_local_host(tmp_path: Path) -> None:
    root = tmp_path / "target"
    body = (
        "<repositories>\n<repository><id>old</id><url>http://repo.example.com/maven</url></repository>\n"
        "<repository><id>local</id><url>http://localhost:8081/repo</url></repository>\n"
        "<repository><id>loop</id><url>http://127.0.0.1/repo</url></repository>\n"
        "<repository><id>tls</id><url>https://repo.example.com/maven</url></repository>\n</repositories>\n"
        "<pluginRepositories>\n<pluginRepository><id>p</id><url>HTTP://plugins.example.com</url></pluginRepository>\n"
        "</pluginRepositories>\n<distributionManagement>\n<repository><id>d</id>\n"
        "<url>http://deploy.example.com/releases</url></repository>\n</distributionManagement>"
    )
    _write(root, "pom.xml", _pom(body))
    texts = [text for rule, _, text in _found(tmp_path, root) if rule == mb.RULE_PLAIN_HTTP]
    assert len(texts) == 3
    for marker in ("repo.example.com/maven", "plugins.example.com", "deploy.example.com"):
        assert any(marker in text for text in texts), marker
    assert not any("localhost" in text or "127.0.0.1" in text or "https:" in text for text in texts)


def test_an_ignored_checksum_policy_is_reported(tmp_path: Path) -> None:
    root = tmp_path / "target"
    body = (
        "<repositories><repository><id>r</id><url>https://r.example.com</url>\n"
        "<releases><checksumPolicy>ignore</checksumPolicy></releases>\n"
        "<snapshots><checksumPolicy>warn</checksumPolicy></snapshots></repository></repositories>"
    )
    _write(root, "pom.xml", _pom(body))
    found = _found(tmp_path, root)
    assert [(rule, uri) for rule, uri, _ in found] == [(mb.RULE_CHECKSUMS, "pom.xml")]
    assert "ignore" in found[0][2]


def test_extensions_are_notes_from_all_three_places(tmp_path: Path) -> None:
    root = tmp_path / "target"
    body = (
        "<build><extensions>\n<extension><groupId>kr.motd.maven</groupId><artifactId>os-maven-plugin</artifactId>"
        "<version>1.7.1</version></extension>\n</extensions><plugins>\n"
        "<plugin><groupId>org.x</groupId><artifactId>bundle</artifactId><version>5.1</version>"
        "<extensions>true</extensions></plugin>\n</plugins></build>"
    )
    _write(root, "pom.xml", _pom(body))
    _write(
        root,
        ".mvn/extensions.xml",
        "<extensions>\n<extension><groupId>org.x</groupId><artifactId>core-ext</artifactId>"
        "<version>1.0</version></extension>\n</extensions>\n",
    )
    result = _run(tmp_path, root)
    levels = {entry["level"] for entry in result.sarif["runs"][0]["results"]}
    assert levels == {"note"}
    found = _found(tmp_path, root)
    assert {rule for rule, _, _ in found} == {mb.RULE_EXTENSION}
    texts = [text for _, _, text in found]
    for marker in ("core-ext", "os-maven-plugin", "<artifactId>bundle</artifactId>"):
        assert sum(marker in text for text in texts) == 1, marker


def test_a_plugin_extension_declared_twice_in_one_pom_is_one_note(tmp_path: Path) -> None:
    root = tmp_path / "target"
    plugin = "<plugin><groupId>org.x</groupId><artifactId>q</artifactId>{}<extensions>true</extensions></plugin>"
    body = (
        f"<build><pluginManagement><plugins>{plugin.format('<version>1</version>')}</plugins></pluginManagement>\n"
        f"<plugins>{plugin.format('')}</plugins></build>"
    )
    _write(root, "pom.xml", _pom(body))
    assert [rule for rule, _, _ in _results(tmp_path, root)] == [mb.RULE_EXTENSION]


def test_settings_mirrors_and_the_http_blocker_are_read(tmp_path: Path) -> None:
    root = tmp_path / "target"
    settings = (
        "<settings>\n<mirrors>\n<mirror><id>corp</id><mirrorOf>*</mirrorOf><url>http://nexus.example.com/repo</url>"
        "</mirror>\n<mirror><id>maven-default-http-blocker</id><mirrorOf>external:http:*</mirrorOf>"
        "<url>http://0.0.0.0/</url><blocked>false</blocked></mirror>\n</mirrors>\n<profiles><profile><id>p</id>\n"
        "<repositories><repository><id>r</id><url>http://r.example.com</url></repository></repositories>\n"
        "</profile></profiles>\n</settings>\n"
    )
    _write(root, ".mvn/ci-settings.xml", settings)
    _write(root, "other/settings.xml", "<configuration><url>http://not.maven.example.com</url></configuration>\n")
    found = _found(tmp_path, root)
    assert {(rule, uri) for rule, uri, _ in found} == {(mb.RULE_PLAIN_HTTP, ".mvn/ci-settings.xml")}
    texts = [text for _, _, text in found]
    assert len(texts) == 3
    for marker in ("nexus.example.com", "maven-default-http-blocker", "r.example.com"):
        assert any(marker in text for text in texts), marker


def test_the_wrapper_needs_https_and_a_checksum(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(
        root,
        ".mvn/wrapper/maven-wrapper.properties",
        "wrapperVersion=3.3.4\ndistributionUrl=http\\://mirror.example.com/apache-maven-3.9.11-bin.zip\n",
    )
    assert _results(tmp_path, root) == [
        (mb.RULE_PLAIN_HTTP, ".mvn/wrapper/maven-wrapper.properties", 2),
        (mb.RULE_WRAPPER, ".mvn/wrapper/maven-wrapper.properties", 2),
    ]
    _write(
        root,
        ".mvn/wrapper/maven-wrapper.properties",
        "distributionUrl=https\\://repo.maven.apache.org/maven2/apache-maven-3.9.11-bin.zip\n"
        "distributionSha256Sum=0123abcd\n",
    )
    assert _results(tmp_path, root) == []


def test_tls_checks_turned_off_are_found_in_any_build_file(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, ".mvn/maven.config", "-Dmaven.wagon.http.ssl.insecure=true\n-Dmaven.wagon.http.ssl.allowall=true\n")
    _write(root, ".mvn/jvm.config", "-Xmx1g -Daether.connector.https.securityMode=insecure\n")
    _write(root, "ci/build.sh", "mvn -B -Daether.transport.https.securityMode.central=insecure verify\n")
    _write(root, ".github/workflows/ci.yml", "run: mvn -Dmaven.wagon.http.ssl.insecure=false verify\n")
    _write(root, "README.md", "Never set -Dmaven.wagon.http.ssl.insecure=true.\n")
    _write(
        root,
        "pom.xml",
        _pom("<properties><maven.wagon.http.ssl.insecure>true</maven.wagon.http.ssl.insecure></properties>"),
    )
    assert _results(tmp_path, root) == [
        (mb.RULE_TLS_OFF, ".mvn/jvm.config", 1),
        (mb.RULE_TLS_OFF, ".mvn/maven.config", 1),
        (mb.RULE_TLS_OFF, ".mvn/maven.config", 2),
        (mb.RULE_TLS_OFF, "ci/build.sh", 1),
    ]


def test_test_fixtures_and_a_blocked_mirror_are_skipped(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _pom(""))
    _write(root, "core/src/test/resources/range/pom.xml", _pom(f"<dependencies>{_dependency('[1,2)')}</dependencies>"))
    _write(
        root,
        "plugin/src/it/http/settings.xml",
        "<settings><mirrors><mirror><url>http://x.example.com</url></mirror></mirrors></settings>\n",
    )
    _write(
        root,
        "conf/settings.xml",
        "<settings><mirrors><mirror><id>maven-default-http-blocker</id><mirrorOf>external:http:*</mirrorOf>"
        "<url>http://0.0.0.0/</url><blocked>true</blocked></mirror></mirrors></settings>\n",
    )
    result = _run(tmp_path, root)
    assert result.sarif["runs"][0]["results"] == []
    assert "skipped 2 Maven file(s) in `src/test` and `src/it`" in result.message


def test_profiles_count_as_maven_counts_active_ones(tmp_path: Path) -> None:
    root = tmp_path / "target"
    plugin = "<plugin><groupId>org.x</groupId><artifactId>{}</artifactId>{}</plugin>"
    body = (
        "<build><plugins>\n"
        f"{plugin.format('managed-in-profile', '')}\n"
        "</plugins></build>\n<profiles>\n"
        "<profile><id>jdk</id><activation><jdk>[17,)</jdk></activation><build><pluginManagement><plugins>"
        f"{plugin.format('managed-in-profile', '<version>1</version>')}"
        "</plugins></pluginManagement></build></profile>\n"
        "<profile><id>on</id><activation><activeByDefault>true</activeByDefault></activation><build><plugins>\n"
        f"{plugin.format('default-profile', '')}\n"
        "</plugins></build></profile>\n"
        f"<profile><id>off</id><build><plugins>{plugin.format('inactive-profile', '')}</plugins></build></profile>\n"
        "</profiles>"
    )
    _write(root, "pom.xml", _pom(body))
    found = _found(tmp_path, root)
    assert [rule for rule, _, _ in found] == [mb.RULE_PLUGIN_VERSION]
    assert "default-profile" in found[0][2]


def test_a_redefined_http_blocker_is_reported(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(
        root,
        "settings.xml",
        "<settings><mirrors>\n"
        "<mirror><id>maven-default-http-blocker</id><mirrorOf>external:dummy:*</mirrorOf>"
        "<url>http://0.0.0.0/</url><blocked>true</blocked></mirror>\n"
        "</mirrors></settings>\n",
    )
    found = _found(tmp_path, root)
    assert [rule for rule, _, _ in found] == [mb.RULE_PLAIN_HTTP]
    assert "external:dummy:*" in found[0][2]


def test_a_sibling_snapshot_written_with_properties_is_not_reported(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(
        root,
        "pom.xml",
        f"{_HEAD}<groupId>com.acme</groupId><artifactId>app</artifactId><version>2.0-SNAPSHOT</version>\n"
        "<packaging>pom</packaging><modules><module>a</module></modules>\n<dependencyManagement><dependencies>\n"
        f"{_dependency('${project.version}', 'core', '${project.groupId}')}\n"
        "</dependencies></dependencyManagement>\n</project>\n",
    )
    _write(
        root,
        "core/pom.xml",
        f"{_HEAD}<parent><groupId>com.acme</groupId><artifactId>app</artifactId><version>2.0-SNAPSHOT</version>"
        "</parent>\n<artifactId>core</artifactId>\n</project>\n",
    )
    assert _results(tmp_path, root) == []


def test_a_settings_profile_turns_tls_off_only_through_the_resolver(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(
        root,
        ".mvn/settings.xml",
        "<settings><profiles><profile><id>ci</id><properties>\n"
        "<aether.transport.https.securityMode.internal>insecure</aether.transport.https.securityMode.internal>\n"
        "<maven.wagon.http.ssl.insecure>true</maven.wagon.http.ssl.insecure>\n"
        "</properties></profile></profiles></settings>\n",
    )
    found = _found(tmp_path, root)
    assert [rule for rule, _, _ in found] == [mb.RULE_TLS_OFF]
    assert "aether.transport.https.securityMode.internal" in found[0][2]


def test_the_setting_reads_the_test_fixtures(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", _pom(""))
    _write(root, "it/src/it/range/pom.xml", _pom(f"<dependencies>{_dependency('[1,2)')}</dependencies>"))
    config = Configuration(raw={"maven_test_fixtures": True})
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="r")
    )
    result = mb.MavenBuildRunner(config=config).run(context)
    rows = result.sarif["runs"][0]["results"]
    assert [row["ruleId"] for row in rows] == [mb.RULE_UNPINNED]
    assert "skipped" not in result.message
    with pytest.raises(ForePassError):
        Configuration(raw={"maven_test_fixtures": "yes"}).maven_test_fixtures()


def test_the_runner_skips_a_target_without_maven_files(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "README.md", "# Nothing\n")
    assert _run(tmp_path, root).status is base.RunnerStatus.SKIPPED


def test_a_broken_pom_is_counted_not_raised(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "pom.xml", "<project><unclosed>\n")
    result = _run(tmp_path, root)
    assert result.status is base.RunnerStatus.RAN
    assert "could not read 1 Maven file" in result.message


def test_the_rules_map_to_category_2() -> None:
    mapping = categories.CategoryMap()
    rules = (
        mb.RULE_UNPINNED, mb.RULE_PLUGIN_VERSION, mb.RULE_PLAIN_HTTP, mb.RULE_TLS_OFF, mb.RULE_CHECKSUMS,
        mb.RULE_WRAPPER, mb.RULE_EXTENSION,
    )
    assert {mapping.category_of(mb.TOOL_ID, rule) for rule in rules} == {"2"}
