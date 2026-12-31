# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 1ca3e001-1969-4cdc-9934-bee4be04eba3
# Created: 2026

# COMPONENT: ForePassJavaServicesTests
# PURPOSE: Verifies the Java reader, the pom.xml reader, and each rule of the services check on planted targets.
# RELATES: [[ForePassJavaServicesCheck]] [[ForePassJavaSource]] [[ForePassMavenPom]]
# FLOW: pytest -> java_source.read / maven_pom.parse / JavaServicesRunner.run -> declarations and findings

"""Tests for the Java services file and Keycloak provider check."""

import textwrap
from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import java_services as jsv
from forepass.runners.code_security import java_source, maven_pom

_MAIN = "src/main/java/com/example/auth"
_SERVICES = "src/main/resources/META-INF/services"
_AUTHENTICATOR = "org.keycloak.authentication.AuthenticatorFactory"

_FACTORY = """\
package com.example.auth;

import org.keycloak.authentication.AuthenticatorFactory;

public final class {name}
        implements AuthenticatorFactory {{
    public static final String PROVIDER_ID = "{provider_id}";

    @Override
    public String getId() {{
        return PROVIDER_ID;
    }}
}}
"""

_POM = """\
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>acme-providers</artifactId>
  <version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.keycloak.bom</groupId>
        <artifactId>keycloak-spi-bom</artifactId>
        <version>26.8.3</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.keycloak</groupId>
      <artifactId>keycloak-server-spi</artifactId>
      <scope>provided</scope>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"""


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text))


def _target(tmp_path: Path) -> Path:
    """A clean provider module: one registered factory and a provided Keycloak dependency."""
    root = tmp_path / "target"
    _write(root, f"{_MAIN}/AcmeFactory.java", _FACTORY.format(name="AcmeFactory", provider_id="acme"))
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "# Factories of this jar.\ncom.example.auth.AcmeFactory\n")
    _write(root, "pom.xml", _POM)
    return root


def _run(tmp_path: Path, root: Path) -> base.RunnerResult:
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    return jsv.JavaServicesRunner().run(context)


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
    return [entry["message"]["text"] for entry in _run(tmp_path, root).sarif["runs"][0]["results"]]


# The Java reader.


def test_the_reader_reads_a_declaration_that_spans_lines() -> None:
    java = java_source.read(_FACTORY.format(name="AcmeFactory", provider_id="acme"))
    [java_type] = java.types
    assert java_type.canonical == "com.example.auth.AcmeFactory"
    assert java_type.supertypes == ("AuthenticatorFactory",)
    assert java_type.modifiers == frozenset({"public", "final"})
    assert java_type.line == 5
    assert java_type.get_id == "PROVIDER_ID" and java_type.get_id_line == 11
    assert java_type.constants == {"PROVIDER_ID": "acme"}


def test_the_reader_ignores_comments_strings_and_class_literals() -> None:
    text = """\
    package com.example;
    /* class Hidden implements Nothing { } */
    // class AlsoHidden {
    public class Real extends Base<Map<String, Integer>> implements A, b.c.D {
        String text = "class Fake { ";
        String block = \"\"\"
            interface Ghost {
            \"\"\";
        char brace = '{';
        Class<?> kind = Real.class;
        public static class Nested { }
        class Inner { }
        private Real(int x) { }
    }
    """
    java = java_source.read(textwrap.dedent(text))
    names = [(java_type.binary, java_type.kind) for java_type in java.types]
    assert names == [
        ("com.example.Real", "class"),
        ("com.example.Real$Nested", "class"),
        ("com.example.Real$Inner", "class"),
    ]
    assert java.types[0].supertypes == ("Base", "A", "b.c.D")
    assert java.types[0].constructors == [(False, False)]


def test_the_reader_reads_a_literal_id_and_an_annotation() -> None:
    text = """\
    package com.example;
    @AutoService({AuthenticatorFactory.class})
    public class Literal implements AuthenticatorFactory {
        public String getId() { return "literal-id"; }
    }
    """
    [java_type] = java_source.read(textwrap.dedent(text)).types
    assert java_type.get_id_literal == "literal-id"
    assert java_type.annotations[0][0] == "AutoService"


# The pom.xml reader.


def test_the_pom_reader_keeps_line_numbers() -> None:
    project = maven_pom.parse(_POM)
    dependency = maven_pom.dependencies(project)[0]
    found = (dependency.group_id, dependency.artifact_id, dependency.scope)
    assert found == ("org.keycloak", "keycloak-server-spi", "provided")
    # The first dependency of the project, after the dependencyManagement block, is on line 19.
    assert dependency.element.line == _POM.splitlines().index("  <dependencies>") + 2 == 19


@pytest.mark.parametrize(
    "text",
    [
        '<?xml version="1.0"?>\n<!DOCTYPE project [<!ENTITY a "x">]>\n<project>&a;</project>',
        '<?xml version="1.0"?>\n<!DOCTYPE project SYSTEM "http://example.com/x.dtd">\n<project/>',
        "<project><unclosed></project>",
        "",
    ],
)
def test_the_pom_reader_refuses_a_doctype_and_bad_xml(text: str) -> None:
    with pytest.raises(maven_pom.PomError):
        maven_pom.parse(text)


# The runner.


def test_a_clean_provider_module_has_no_finding(tmp_path: Path) -> None:
    assert _results(tmp_path, _target(tmp_path)) == []


def test_a_target_without_services_or_keycloak_is_skipped(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "src/main/java/com/example/App.java", "package com.example;\npublic class App { }\n")
    assert _run(tmp_path, root).status is base.RunnerStatus.SKIPPED


@pytest.mark.parametrize(
    ("line", "rule", "words"),
    [
        ("com.example.auth.Missing", jsv.RULE_MISSING, "though the target declares the package com.example.auth"),
        ("com.example.other.AcmeFactory", jsv.RULE_MISSING, "A class AcmeFactory is at com.example.auth.AcmeFactory"),
        ("com.example.auth.Acme Factory", jsv.RULE_UNLOADABLE, "is not a class name"),
    ],
)
def test_a_line_that_names_no_class_of_the_target_is_reported(
    tmp_path: Path, line: str, rule: str, words: str
) -> None:
    root = _target(tmp_path)
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", f"com.example.auth.AcmeFactory\n{line}\n")
    assert _results(tmp_path, root) == [(rule, f"{_SERVICES}/{_AUTHENTICATOR}", 2)]
    assert words in _messages(tmp_path, root)[0]
    level = _run(tmp_path, root).sarif["runs"][0]["results"][0]["level"]
    assert level == ("warning" if rule == jsv.RULE_MISSING else "error")


def test_a_class_of_the_same_name_in_another_package_root_is_no_evidence(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\norg.thirdparty.auth.AcmeFactory\n")
    assert _results(tmp_path, root) == []


def test_a_services_file_of_another_framework_is_not_checked(tmp_path: Path) -> None:
    root = _target(tmp_path)
    arquillian = f"{_SERVICES}/org.jboss.arquillian.core.spi.LoadableExtension"
    _write(root, arquillian, "!org.jboss.Excluded\ncom.example.Gone\n")
    _write(root, f"{_SERVICES}/java.sql.Driver", "com.example.auth.Missing\n")
    assert _results(tmp_path, root) == []


def test_a_package_with_kotlin_sources_is_not_checked(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(root, "src/main/kotlin/com/example/auth/KotlinFactory.kt", "package com.example.auth\nclass KotlinFactory\n")
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\ncom.example.auth.KotlinFactory\n")
    assert _results(tmp_path, root) == []


def test_a_line_that_names_a_dependency_class_is_not_checked(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\norg.thirdparty.Factory\n")
    assert _results(tmp_path, root) == []
    assert "1 line(s) name a class of a dependency" in _run(tmp_path, root).message


@pytest.mark.parametrize(
    ("declaration", "words"),
    [
        ("public abstract class AcmeFactory implements AuthenticatorFactory {", "abstract class"),
        ("public interface AcmeFactory extends AuthenticatorFactory {", "an interface"),
        ("final class AcmeFactory implements AuthenticatorFactory {", "not public"),
        (
            "public class AcmeFactory implements AuthenticatorFactory {\n    public AcmeFactory(String name) { }",
            "no public constructor without parameters",
        ),
    ],
)
def test_a_line_that_names_a_class_serviceloader_cannot_create_is_an_error(
    tmp_path: Path, declaration: str, words: str
) -> None:
    root = _target(tmp_path)
    _write(root, f"{_MAIN}/AcmeFactory.java", f"package com.example.auth;\n{declaration}\n}}\n")
    results = _results(tmp_path, root)
    assert (jsv.RULE_UNLOADABLE, f"{_SERVICES}/{_AUTHENTICATOR}", 2) in results
    assert any(words in message for message in _messages(tmp_path, root))


def test_an_inner_class_is_an_error_and_a_static_nested_class_is_not(tmp_path: Path) -> None:
    root = _target(tmp_path)
    holder = (
        "package com.example.auth;\nimport org.keycloak.authentication.AuthenticatorFactory;\n"
        "public class Holder {\n    public {static}class Item implements AuthenticatorFactory { }\n}\n"
    )
    _write(root, f"{_MAIN}/Holder.java", holder.replace("{static}", ""))
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\ncom.example.auth.Holder$Item\n")
    assert _results(tmp_path, root) == [(jsv.RULE_UNLOADABLE, f"{_SERVICES}/{_AUTHENTICATOR}", 2)]
    _write(root, f"{_MAIN}/Holder.java", holder.replace("{static}", "static "))
    assert _results(tmp_path, root) == []


def test_a_class_of_the_test_sources_is_an_error(tmp_path: Path) -> None:
    root = _target(tmp_path)
    fake = _FACTORY.format(name="FakeFactory", provider_id="fake")
    _write(root, "src/test/java/com/example/auth/FakeFactory.java", fake)
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\ncom.example.auth.FakeFactory\n")
    assert _results(tmp_path, root) == [(jsv.RULE_UNLOADABLE, f"{_SERVICES}/{_AUTHENTICATOR}", 2)]


def test_a_factory_with_no_services_line_is_a_warning(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(root, f"{_MAIN}/OtherFactory.java", _FACTORY.format(name="OtherFactory", provider_id="other"))
    assert _results(tmp_path, root) == [(jsv.RULE_UNREGISTERED, f"{_MAIN}/OtherFactory.java", 5)]
    assert f"META-INF/services/{_AUTHENTICATOR}" in _messages(tmp_path, root)[0]


def test_a_factory_through_a_keycloak_base_class_or_a_target_base_counts(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(
        root,
        f"{_MAIN}/AcmeMapper.java",
        "package com.example.auth;\nimport org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;\n"
        "public class AcmeMapper extends AbstractOIDCProtocolMapper { }\n",
    )
    _write(
        root,
        f"{_MAIN}/BaseFactory.java",
        "package com.example.auth;\nimport org.keycloak.authentication.*;\n"
        "public abstract class BaseFactory implements AuthenticatorFactory { }\n",
    )
    child = "package com.example.auth;\npublic class ChildFactory extends BaseFactory { }\n"
    _write(root, f"{_MAIN}/ChildFactory.java", child)
    rules = sorted((rule, uri) for rule, uri, _ in _results(tmp_path, root))
    assert rules == [
        (jsv.RULE_UNREGISTERED, f"{_MAIN}/AcmeMapper.java"),
        (jsv.RULE_UNREGISTERED, f"{_MAIN}/ChildFactory.java"),
    ]


def test_a_class_through_an_unknown_base_is_not_a_factory(tmp_path: Path) -> None:
    root = _target(tmp_path)
    other = "package com.example.auth;\nimport org.thirdparty.Base;\npublic class Other extends Base { }\n"
    _write(root, f"{_MAIN}/Other.java", other)
    assert _results(tmp_path, root) == []


def test_a_factory_of_an_spi_that_the_target_defines_counts(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(
        root,
        f"{_MAIN}/AuditSpiFactory.java",
        "package com.example.auth;\nimport org.keycloak.provider.ProviderFactory;\n"
        "public interface AuditSpiFactory extends ProviderFactory<Object> { }\n",
    )
    _write(
        root,
        f"{_MAIN}/AuditFactory.java",
        "package com.example.auth;\npublic class AuditFactory implements AuditSpiFactory { }\n",
    )
    assert _results(tmp_path, root) == [(jsv.RULE_UNREGISTERED, f"{_MAIN}/AuditFactory.java", 2)]
    _write(root, f"{_SERVICES}/com.example.auth.AuditSpiFactory", "com.example.auth.AuditFactory\n")
    assert _results(tmp_path, root) == []


def test_auto_service_counts_as_a_registration(tmp_path: Path) -> None:
    root = _target(tmp_path)
    text = _FACTORY.format(name="OtherFactory", provider_id="other").replace(
        "public final class", "@AutoService(AuthenticatorFactory.class)\npublic final class"
    )
    _write(root, f"{_MAIN}/OtherFactory.java", text)
    assert _results(tmp_path, root) == []


def test_two_factories_of_one_spi_with_one_id_is_a_warning(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(root, f"{_MAIN}/ZedFactory.java", _FACTORY.format(name="ZedFactory", provider_id="acme"))
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\ncom.example.auth.ZedFactory\n")
    assert _results(tmp_path, root) == [(jsv.RULE_DUPLICATE_ID, f"{_MAIN}/ZedFactory.java", 11)]
    assert "'acme'" in _messages(tmp_path, root)[0]


def test_one_id_under_two_spis_is_not_a_clash(tmp_path: Path) -> None:
    root = _target(tmp_path)
    mapper = (
        "package com.example.auth;\nimport org.keycloak.protocol.ProtocolMapper;\n"
        "public class AcmeMapper implements ProtocolMapper {\n    public String getId() { return \"acme\"; }\n}\n"
    )
    _write(root, f"{_MAIN}/AcmeMapper.java", mapper)
    _write(root, f"{_SERVICES}/org.keycloak.protocol.ProtocolMapper", "com.example.auth.AcmeMapper\n")
    assert _results(tmp_path, root) == []


def test_an_id_that_does_not_resolve_is_not_compared(tmp_path: Path) -> None:
    root = _target(tmp_path)
    computed = _FACTORY.format(name="ZedFactory", provider_id="acme")
    computed = computed.replace("return PROVIDER_ID;", "return compute();")
    _write(root, f"{_MAIN}/ZedFactory.java", computed)
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\ncom.example.auth.ZedFactory\n")
    assert _results(tmp_path, root) == []


@pytest.mark.parametrize(
    ("scope", "found"),
    [
        ("<scope>provided</scope>", False),
        ("<scope>compile</scope>", True),
        ("<scope>runtime</scope>", True),
        ("", True),
        ("<scope>test</scope>", False),
        ("<scope>${kc.scope}</scope>", False),
    ],
)
def test_a_keycloak_dependency_outside_provided_is_a_warning(tmp_path: Path, scope: str, found: bool) -> None:
    root = _target(tmp_path)
    _write(root, "pom.xml", _POM.replace("<scope>provided</scope>", scope))
    results = _results(tmp_path, root)
    assert bool(results) is found
    if found:
        assert results[0][0] == jsv.RULE_NOT_PROVIDED


def test_a_scope_from_dependency_management_counts(tmp_path: Path) -> None:
    root = _target(tmp_path)
    managed = """\
      <dependency>
        <groupId>org.keycloak</groupId>
        <artifactId>keycloak-server-spi</artifactId>
        <version>26.8.3</version>
        <scope>provided</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>"""
    text = _POM.replace(
        "<scope>provided</scope>\n    </dependency>\n    <dependency>\n      <groupId>org.junit",
        "</dependency>\n    <dependency>\n      <groupId>org.junit",
    )
    text = text.replace("    </dependencies>\n  </dependencyManagement>", managed, 1)
    _write(root, "pom.xml", text)
    assert _results(tmp_path, root) == []


def test_a_parent_outside_the_target_makes_the_scope_unknown(tmp_path: Path) -> None:
    root = _target(tmp_path)
    text = _POM.replace("<scope>provided</scope>", "").replace(
        "<modelVersion>4.0.0</modelVersion>",
        "<modelVersion>4.0.0</modelVersion>\n  <parent><groupId>com.example</groupId><artifactId>parent</artifactId>"
        "<version>1</version><relativePath/></parent>",
    )
    _write(root, "pom.xml", text)
    assert _results(tmp_path, root) == []


def test_a_module_that_registers_no_keycloak_provider_may_use_compile_scope(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "client/pom.xml", _POM.replace("<scope>provided</scope>", ""))
    client = "package com.example;\nimport org.keycloak.admin.client.Keycloak;\npublic class Client { }\n"
    _write(root, "client/src/main/java/com/example/Client.java", client)
    assert _results(tmp_path, root) == []


def test_a_pom_with_a_doctype_is_counted_and_skipped(tmp_path: Path) -> None:
    root = _target(tmp_path)
    with_doctype = _POM.replace('<?xml version="1.0" encoding="UTF-8"?>', '<?xml version="1.0"?>\n<!DOCTYPE project>')
    _write(root, "pom.xml", with_doctype)
    result = _run(tmp_path, root)
    assert result.sarif["runs"][0]["results"] == []
    assert "could not read 1 pom.xml" in result.message


def test_each_rule_has_its_category() -> None:
    mapping = categories.CategoryMap()
    assert {
        rule: mapping.category_of(jsv.TOOL_ID, rule)
        for rule in (
            jsv.RULE_UNLOADABLE,
            jsv.RULE_MISSING,
            jsv.RULE_UNREGISTERED,
            jsv.RULE_DUPLICATE_ID,
            jsv.RULE_NOT_PROVIDED,
            jsv.RULE_NOT_SUBTYPE,
        )
    } == {
        jsv.RULE_UNLOADABLE: "19",
        jsv.RULE_MISSING: "19",
        jsv.RULE_UNREGISTERED: "19",
        jsv.RULE_DUPLICATE_ID: "19",
        jsv.RULE_NOT_PROVIDED: "2",
        jsv.RULE_NOT_SUBTYPE: "19",
    }


def test_a_factory_of_an_spi_that_keycloak_does_not_implement_itself_counts(tmp_path: Path) -> None:
    root = _target(tmp_path)
    storage = (
        "package com.example.auth;\nimport org.keycloak.storage.group.*;\n"
        "public class AcmeGroupStorage implements GroupStorageProviderFactory { }\n"
    )
    _write(root, f"{_MAIN}/AcmeGroupStorage.java", storage)
    assert _results(tmp_path, root) == [(jsv.RULE_UNREGISTERED, f"{_MAIN}/AcmeGroupStorage.java", 3)]


def test_a_keycloak_base_class_through_a_wildcard_import_counts(tmp_path: Path) -> None:
    root = _target(tmp_path)
    mapper = (
        "package com.example.auth;\nimport org.keycloak.protocol.oidc.mappers.*;\n"
        "public class AcmeMapper extends AbstractOIDCProtocolMapper { }\n"
    )
    _write(root, f"{_MAIN}/AcmeMapper.java", mapper)
    assert _results(tmp_path, root) == [(jsv.RULE_UNREGISTERED, f"{_MAIN}/AcmeMapper.java", 3)]


def test_a_dependency_inherited_from_a_parent_pom_is_reported_once_in_the_parent(tmp_path: Path) -> None:
    root = tmp_path / "target"
    parent = """\
    <?xml version="1.0"?>
    <project xmlns="http://maven.apache.org/POM/4.0.0">
      <groupId>com.example</groupId>
      <artifactId>parent</artifactId>
      <version>1</version>
      <packaging>pom</packaging>
      <dependencies>
        <dependency>
          <groupId>org.keycloak</groupId>
          <artifactId>keycloak-core</artifactId>
        </dependency>
      </dependencies>
    </project>
    """
    child = """\
    <?xml version="1.0"?>
    <project xmlns="http://maven.apache.org/POM/4.0.0">
      <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1</version></parent>
      <artifactId>{name}</artifactId>
    </project>
    """
    _write(root, "pom.xml", parent)
    for name in ("one", "two"):
        _write(root, f"{name}/pom.xml", child.format(name=name))
        _write(root, f"{name}/{_MAIN}/AcmeFactory.java", _FACTORY.format(name="AcmeFactory", provider_id=name))
        _write(root, f"{name}/{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\n")
    results = [result for result in _results(tmp_path, root) if result[0] == jsv.RULE_NOT_PROVIDED]
    assert results == [(jsv.RULE_NOT_PROVIDED, "pom.xml", 8)]


@pytest.mark.parametrize(
    "extra",
    [
        # A base class that another class of the target extends.
        "public class Sub extends OtherFactory { }",
        # A factory that the target creates in code.
        "public class Maker { Object make() { return new OtherFactory(); } }",
    ],
)
def test_a_factory_made_in_code_or_extended_is_not_reported(tmp_path: Path, extra: str) -> None:
    root = _target(tmp_path)
    _write(root, f"{_MAIN}/OtherFactory.java", _FACTORY.format(name="OtherFactory", provider_id="other"))
    name = extra.split()[2]
    _write(root, f"{_MAIN}/{name}.java", f"package com.example.auth;\n{extra}\n")
    assert [rule for rule, uri, _ in _results(tmp_path, root) if uri.endswith("OtherFactory.java")] == []


def test_a_factory_without_a_no_argument_constructor_is_not_reported(tmp_path: Path) -> None:
    root = _target(tmp_path)
    text = _FACTORY.format(name="OtherFactory", provider_id="other").replace(
        "    @Override", "    public OtherFactory(String name) { }\n\n    @Override"
    )
    _write(root, f"{_MAIN}/OtherFactory.java", text)
    assert _results(tmp_path, root) == []


def test_a_factory_that_declares_order_may_share_an_id(tmp_path: Path) -> None:
    root = _target(tmp_path)
    text = _FACTORY.format(name="ZedFactory", provider_id="acme").replace(
        "    @Override", "    public int order() {\n        return 10;\n    }\n\n    @Override"
    )
    _write(root, f"{_MAIN}/ZedFactory.java", text)
    _write(root, f"{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\ncom.example.auth.ZedFactory\n")
    assert _results(tmp_path, root) == []


def test_one_id_in_two_modules_is_not_compared(tmp_path: Path) -> None:
    root = tmp_path / "target"
    for name in ("one", "two"):
        factory = _FACTORY.format(name="AcmeFactory", provider_id="acme")
        factory = factory.replace("com.example.auth", f"com.example.{name}")
        _write(root, f"{name}/src/main/java/com/example/{name}/AcmeFactory.java", factory)
        _write(root, f"{name}/{_SERVICES}/{_AUTHENTICATOR}", f"com.example.{name}.AcmeFactory\n")
    assert _results(tmp_path, root) == []


def test_a_keycloak_artifact_the_server_does_not_ship_may_use_compile_scope(tmp_path: Path) -> None:
    root = _target(tmp_path)
    admin_client = (
        "<dependency>\n      <groupId>org.keycloak</groupId>\n      <artifactId>keycloak-admin-client</artifactId>\n"
        "    </dependency>\n    <dependency>\n      <groupId>org.junit.jupiter</groupId>"
    )
    _write(root, "pom.xml", _POM.replace("<dependency>\n      <groupId>org.junit.jupiter</groupId>", admin_client))
    assert _results(tmp_path, root) == []


def test_a_module_of_keycloak_itself_is_not_checked_for_scope(tmp_path: Path) -> None:
    # As in Keycloak's own source, the module's parent chain reaches keycloak-parent inside the target.
    root = tmp_path / "target"
    keycloak_root = (
        '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <groupId>org.keycloak</groupId>\n'
        "  <artifactId>keycloak-parent</artifactId>\n  <version>999.0.0-SNAPSHOT</version>\n</project>\n"
    )
    _write(root, "pom.xml", keycloak_root)
    module = _POM.replace("<scope>provided</scope>", "").replace(
        "  <groupId>com.example</groupId>",
        "  <parent>\n    <groupId>org.keycloak</groupId>\n    <artifactId>keycloak-parent</artifactId>\n"
        "    <version>999.0.0-SNAPSHOT</version>\n  </parent>",
    )
    _write(root, "providers/pom.xml", module)
    _write(root, f"providers/{_MAIN}/AcmeFactory.java", _FACTORY.format(name="AcmeFactory", provider_id="acme"))
    _write(root, f"providers/{_SERVICES}/{_AUTHENTICATOR}", "com.example.auth.AcmeFactory\n")
    assert _results(tmp_path, root) == []


def test_a_group_under_org_keycloak_is_still_an_extension(tmp_path: Path) -> None:
    root = _target(tmp_path)
    quickstart = _POM.replace("<groupId>com.example</groupId>", "<groupId>org.keycloak.quickstarts</groupId>")
    _write(root, "pom.xml", quickstart.replace("<scope>provided</scope>", ""))
    assert [rule for rule, _, _ in _results(tmp_path, root)] == [jsv.RULE_NOT_PROVIDED]


def test_a_test_that_creates_a_factory_does_not_hide_it(tmp_path: Path) -> None:
    root = _target(tmp_path)
    _write(root, f"{_MAIN}/OtherFactory.java", _FACTORY.format(name="OtherFactory", provider_id="other"))
    test = "package com.example.auth;\nclass OtherFactoryTest extends OtherFactory { Object o = new OtherFactory(); }\n"
    _write(root, "src/test/java/com/example/auth/OtherFactoryTest.java", test)
    assert _results(tmp_path, root) == [(jsv.RULE_UNREGISTERED, f"{_MAIN}/OtherFactory.java", 5)]


def _levels(tmp_path: Path, root: Path) -> list[str]:
    result = _run(tmp_path, root)
    return [entry.get("level", "warning") for entry in result.sarif["runs"][0]["results"]]


_SHADE = """  <build>
    <plugins>
      <plugin>
        <artifactId>maven-shade-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>"""
_COPY = """  <profiles>
    <profile>
      <build>
        <plugins>
          <plugin>
            <artifactId>maven-dependency-plugin</artifactId>
            <executions>
              <execution>
                <goals>
                  <goal>copy-dependencies</goal>
                </goals>
              </execution>
            </executions>
          </plugin>
        </plugins>
      </build>
    </profile>
  </profiles>
</project>"""


@pytest.mark.parametrize(
    ("build", "level"),
    [
        ("</project>", "note"),
        (_SHADE, "warning"),
        (_COPY, "warning"),
        # Plugin management turns nothing on.
        (
            _SHADE.replace("<plugins>", "<pluginManagement><plugins>").replace(
                "</plugins>", "</plugins></pluginManagement>"
            ),
            "note",
        ),
    ],
)
def test_a_compile_scope_is_a_warning_only_when_the_build_bundles(tmp_path: Path, build: str, level: str) -> None:
    root = _target(tmp_path)
    _write(root, "pom.xml", _POM.replace("<scope>provided</scope>", "").replace("</project>", build))
    assert _levels(tmp_path, root) == [level]


def test_a_parent_outside_the_target_counts_as_bundling(tmp_path: Path) -> None:
    root = _target(tmp_path)
    parent = ("<parent>\n    <groupId>com.example</groupId>\n    <artifactId>base</artifactId>\n"
              "    <version>1</version>\n")
    pom = _POM.replace("<scope>provided</scope>", "<scope>compile</scope>").replace(
        "  <groupId>com.example</groupId>",
        f"  {parent}    <relativePath/>\n  </parent>\n  <groupId>com.example</groupId>",
    )
    _write(root, "pom.xml", pom)
    assert _levels(tmp_path, root) == ["warning"]
