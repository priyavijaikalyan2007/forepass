# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ddce6442-ab61-45f7-822f-b45ec96260a5
# Created: 2026

# COMPONENT: ForePassJavaPropertiesTests
# PURPOSE: Verifies the Java properties parser and each check of the properties runner.
# RELATES: [[ForePassJavaPropertiesCheck]]
# FLOW: pytest -> parse / check / JavaPropertiesRunner.run -> entries and SARIF findings

"""Tests for the Java properties check."""

from pathlib import Path

import pytest

from forepass.core import configuration, output_layout
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import java_properties as jp


def _entries(text: str) -> list[tuple[str, str, int]]:
    return [(entry.key, entry.value, entry.line) for entry in jp.parse(text).entries]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a=1", [("a", "1", 1)]),
        ("a = 1", [("a", "1", 1)]),
        ("a:1", [("a", "1", 1)]),
        ("a 1", [("a", "1", 1)]),
        ("  a\t=\t1", [("a", "1", 1)]),
        ("a=", [("a", "", 1)]),
        ("a", [("a", "", 1)]),
        ("a\\=b=c", [("a=b", "c", 1)]),
        ("a\\ b=c", [("a b", "c", 1)]),
        ("a=x\\\n   y", [("a", "xy", 1)]),
        ("a=x\\\\\nb=y", [("a", "x\\", 1), ("b", "y", 2)]),
        ("# a=1\n! b=2\n\nc=3", [("c", "3", 4)]),
        ("# comment \\\nd=4", [("d", "4", 2)]),
        ("a=\\u0041\\t", [("a", "A\t", 1)]),
        ("a=x\\", [("a", "x", 1)]),
        ("a=b=c", [("a", "b=c", 1)]),
        ("a\f=b", [("a", "b", 1)]),
        ("x=1\r\ny=2\rz=3", [("x", "1", 1), ("y", "2", 2), ("z", "3", 3)]),
        ("\\#notcomment=1", [("#notcomment", "1", 1)]),
        ("a=1\\\n# not comment\nb=2", [("a", "1# not comment", 1), ("b", "2", 3)]),
    ],
)
def test_the_parser_reads_lines_as_java_does(text: str, expected: list[tuple[str, str, int]]) -> None:
    assert _entries(text) == expected


@pytest.mark.parametrize(
    ("text", "bad"),
    [
        ("a=\\u00zz", [1]),
        ("a=\\u12", [1]),
        ("x=1\nb\\uq=2", [2]),
        ("a=\\\\u00zz", []),
        ("a=\\u0041", []),
    ],
)
def test_a_malformed_unicode_escape_is_found(text: str, bad: list[int]) -> None:
    assert jp.parse(text).bad_escapes == bad


@pytest.mark.parametrize(
    ("value", "dropped"),
    [
        ("don't", True),
        ("don''t", False),
        ("Use '{0}' as is", False),
        ("It is '{'braced'}'", False),
        ("a 'quoted' word", True),
        ("trailing '", True),
        ("no quote", False),
        ("", False),
    ],
)
def test_a_single_quote_that_messageformat_drops_is_found(value: str, dropped: bool) -> None:
    assert jp.single_quote_at(value) is dropped


def _files(mapping: dict[str, str]) -> dict[str, jp.Parsed]:
    return {relative: jp.parse(text) for relative, text in mapping.items()}


def _rules(findings: list) -> list[tuple[str, str, int | None]]:
    return [(finding.rule_id, finding.uri, finding.start_line) for finding in findings]


def test_a_duplicate_key_is_found_at_its_second_line() -> None:
    findings = jp.check(_files({"app.properties": "a=1\nb=2\na=3\n"}))
    assert _rules(findings) == [(jp.RULE_DUPLICATE, "app.properties", 3)]
    assert "line 1" in findings[0].message


def test_a_finding_never_holds_a_value() -> None:
    findings = jp.check(_files({"db.properties": "password=hunter2-secret\npassword=other-secret\n"}))
    assert findings
    assert all("secret" not in finding.message for finding in findings)


THEME = "themes/acme/login"


def test_the_quote_check_reads_keycloak_theme_bundles_only() -> None:
    files = _files(
        {
            f"{THEME}/theme.properties": "parent=keycloak.v2\n",
            f"{THEME}/messages/messages_en.properties": "ok=Fine\nbad=Don't go\ngood=Don''t go\n",
            "src/main/resources/application.properties": "greeting=Don't go\n",
        }
    )
    assert _rules(jp.check(files)) == [(jp.RULE_QUOTE, f"{THEME}/messages/messages_en.properties", 2)]


def test_the_setting_message_format_files_adds_bundles() -> None:
    files = _files({"src/i18n/labels.properties": "greeting=Don't go\n"})
    assert jp.check(files) == []
    findings = jp.check(files, bundle_globs=["src/**/*.properties"])
    assert _rules(findings) == [(jp.RULE_QUOTE, "src/i18n/labels.properties", 1)]


def test_a_messages_folder_outside_a_theme_is_not_a_bundle() -> None:
    files = _files({"docs/messages/messages_en.properties": "bad=Don't go\n"})
    assert jp.check(files) == []


def test_a_locale_bundle_that_lacks_keys_is_a_note() -> None:
    files = _files(
        {
            f"{THEME}/theme.properties": "parent=keycloak.v2\n",
            f"{THEME}/messages/messages_en.properties": "a=A\nb=B\nc=C\n",
            f"{THEME}/messages/messages_de.properties": "a=A\n",
            f"{THEME}/messages/messages_pt_BR.properties": "a=A\nb=B\nc=C\n",
        }
    )
    findings = jp.check(files)
    assert _rules(findings) == [(jp.RULE_TRANSLATION, f"{THEME}/messages/messages_de.properties", None)]
    assert findings[0].level == "note"
    assert "2 key(s)" in findings[0].message
    assert "'b', 'c'" in findings[0].message


def test_a_bundle_without_a_default_reports_no_translation() -> None:
    files = _files(
        {
            f"{THEME}/theme.properties": "parent=keycloak.v2\n",
            f"{THEME}/messages/messages_de.properties": "a=A\n",
            f"{THEME}/messages/messages_fr.properties": "b=B\n",
        }
    )
    assert jp.check(files) == []


def test_a_long_list_of_missing_keys_is_cut_short() -> None:
    default = "".join(f"k{index}=v\n" for index in range(9))
    files = _files(
        {
            f"{THEME}/theme.properties": "parent=base\n",
            f"{THEME}/messages/messages.properties": default,
            f"{THEME}/messages/messages_fr.properties": "",
        }
    )
    message = jp.check(files)[0].message
    assert "9 key(s)" in message
    assert "and 4 more" in message


@pytest.mark.parametrize(
    ("theme_text", "found"),
    [
        ("parent=keycloak.v2\nimport=common/keycloak\n", False),
        ("parent=base\n", False),
        ("parent=keycloak.v3\n", True),
        ("parent=acme-base\n", False),
        ("parent=missing\n", True),
        ("import=common/missing\n", True),
        ("import=keycloak\n", True),
        ("import=common/acme-common\n", False),
        ("import=common/keycloak, common/acme-common\n", True),
        ("import=common\n", True),
        ("import=\n", True),
        ("import=nope/keycloak\n", True),
        ("import=COMMON/keycloak\n", False),
        ("import=common/keycloak/\n", False),
        ("parent=\n", True),
        ("parent=keycloak.v2 \n", True),
        ("parent=missing\nparent=base\n", False),
    ],
)
def test_a_theme_reference_must_name_a_theme(theme_text: str, found: bool) -> None:
    files = _files(
        {
            f"{THEME}/theme.properties": theme_text,
            "themes/acme-base/login/theme.properties": "parent=base\n",
            "themes/acme-common/common/theme.properties": "",
        }
    )
    rules = [finding.rule_id for finding in jp.check(files)]
    assert (jp.RULE_THEME in rules) is found


@pytest.mark.parametrize(
    ("theme_text", "words"),
    [
        ("parent=keycloak.v2 \n", "ends in white space"),
        ("parent=\n", "is empty"),
        ("import=common/keycloak,common/x\n", "not a list"),
        ("import=common\n", "fails with an error"),
        ("import=nope/keycloak\n", "not a theme type"),
        ("parent=missing\n", "uses its default theme"),
    ],
)
def test_a_theme_finding_says_what_keycloak_does(theme_text: str, words: str) -> None:
    findings = jp.check(_files({f"{THEME}/theme.properties": theme_text}))
    assert len(findings) == 1
    assert words in findings[0].message


def test_a_theme_from_another_jar_is_known_by_the_setting() -> None:
    files = _files({f"{THEME}/theme.properties": "parent=vendor.theme\n"})
    assert [finding.rule_id for finding in jp.check(files)] == [jp.RULE_THEME]
    assert jp.check(files, extra_themes=["vendor.theme"]) == []


def test_a_parent_must_have_the_same_type() -> None:
    files = _files(
        {
            "themes/acme/email/theme.properties": "parent=acme-login\n",
            "themes/acme-login/login/theme.properties": "parent=base\n",
        }
    )
    assert _rules(jp.check(files)) == [(jp.RULE_THEME, "themes/acme/email/theme.properties", 1)]


def test_a_malformed_escape_is_an_error() -> None:
    findings = jp.check(_files({"a.properties": "x=\\u12\n"}))
    assert _rules(findings) == [(jp.RULE_UNICODE, "a.properties", 1)]
    assert findings[0].level == "error"


def _context(tmp_path: Path, target: Path) -> base.RunnerContext:
    return base.RunnerContext(
        target_path=target, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )


def test_the_runner_skips_a_target_without_properties_files(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    result = jp.JavaPropertiesRunner(configuration.Configuration(raw={})).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.SKIPPED
    assert result.sarif is None


def test_the_runner_reports_findings_and_skips_build_output(tmp_path: Path) -> None:
    target = tmp_path / "target"
    bundle = target / "src" / "theme" / "acme" / "login" / "messages"
    bundle.mkdir(parents=True)
    (bundle.parent / "theme.properties").write_text("parent=keycloak.v2\nimport=common/keycloak\n", encoding="utf-8")
    (bundle / "messages_en.properties").write_text("a=Don't\na=Again\n", encoding="utf-8")
    (target / "target" / "classes").mkdir(parents=True)
    (target / "target" / "classes" / "copy.properties").write_text("a=1\na=2\n", encoding="utf-8")
    result = jp.JavaPropertiesRunner(configuration.Configuration(raw={})).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    rules = sorted(item["ruleId"] for item in result.sarif["runs"][0]["results"])
    assert rules == [jp.RULE_DUPLICATE, jp.RULE_QUOTE]
    assert "read 2 file(s)" in result.message


def test_each_rule_is_a_logic_finding() -> None:
    mapping = categories.CategoryMap()
    for rule in (jp.RULE_UNICODE, jp.RULE_DUPLICATE, jp.RULE_QUOTE, jp.RULE_TRANSLATION, jp.RULE_THEME):
        assert mapping.category_of(jp.TOOL_ID, rule) == "19"


def test_the_settings_are_validated() -> None:
    config = configuration.Configuration(
        raw={"message_format_files": ["src/**/*.properties"], "keycloak_themes": ["vendor.v2"]}
    )
    assert config.message_format_files() == ("src/**/*.properties",)
    assert config.keycloak_themes() == frozenset({"vendor.v2"})
    with pytest.raises(ForePassError, match="message_format_files"):
        configuration.Configuration(raw={"message_format_files": ["../outside/*.properties"]}).message_format_files()
    with pytest.raises(ForePassError, match="keycloak_themes"):
        configuration.Configuration(raw={"keycloak_themes": ["bad name"]}).keycloak_themes()


def test_a_folder_theme_without_theme_properties_is_known(tmp_path: Path) -> None:
    target = tmp_path / "target"
    login = target / "themes" / "acme" / "login"
    login.mkdir(parents=True)
    (login / "theme.properties").write_text("parent=keycloak.v2\nimport=common/acme-common\n", encoding="utf-8")
    (target / "themes" / "acme-common" / "common" / "resources").mkdir(parents=True)
    email = target / "themes" / "acme-mail" / "email" / "messages"
    email.mkdir(parents=True)
    (email / "messages_en.properties").write_text("a=Don't\n", encoding="utf-8")
    result = jp.JavaPropertiesRunner(configuration.Configuration(raw={})).run(_context(tmp_path, target))
    found = [
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
        for item in result.sarif["runs"][0]["results"]
    ]
    assert found == [(jp.RULE_QUOTE, "themes/acme-mail/email/messages/messages_en.properties")]


def test_a_jar_theme_from_keycloak_themes_json_is_known(tmp_path: Path) -> None:
    target = tmp_path / "target"
    login = target / "themes" / "acme" / "login"
    login.mkdir(parents=True)
    (login / "theme.properties").write_text("parent=vendor\n", encoding="utf-8")
    meta = target / "vendor-jar" / "src" / "main" / "resources" / "META-INF"
    meta.mkdir(parents=True)
    (meta / "keycloak-themes.json").write_text(
        '{"themes": [{"name": "vendor", "types": ["LOGIN", "bogus"]}, {"name": 3}]}', encoding="utf-8"
    )
    result = jp.JavaPropertiesRunner(configuration.Configuration(raw={})).run(_context(tmp_path, target))
    assert result.sarif["runs"][0]["results"] == []


def test_a_broken_keycloak_themes_json_adds_no_theme(tmp_path: Path) -> None:
    target = tmp_path / "target"
    login = target / "themes" / "acme" / "login"
    login.mkdir(parents=True)
    (login / "theme.properties").write_text("parent=vendor\n", encoding="utf-8")
    (target / "META-INF").mkdir()
    (target / "META-INF" / "keycloak-themes.json").write_text("{not json", encoding="utf-8")
    result = jp.JavaPropertiesRunner(configuration.Configuration(raw={})).run(_context(tmp_path, target))
    assert [item["ruleId"] for item in result.sarif["runs"][0]["results"]] == [jp.RULE_THEME]
