# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9fda5b80-ce7b-49d6-9725-88d55b054d54
# Created: 2026

# COMPONENT: ForePassFreeMarkerTemplateCheckTests
# PURPOSE: Tests the FreeMarker template check on planted templates and Keycloak themes.
# RELATES: [[ForePassFreeMarkerTemplateCheck]], [[ForePassKeycloakThemeMessages]]
# FLOW: pytest -> planted .ftl files -> FreeMarkerTemplateRunner -> findings
# SECURITY: Writes only under pytest's temporary folder.

"""Tests for the FreeMarker template check."""

from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import freemarker_template as fm
from forepass.runners.code_security import keycloak_theme_messages

_THEME = "src/main/resources/theme/acme/login"


def _rules(text: str, name: str = "page.ftl") -> list[tuple[str, int]]:
    return [(finding.rule_id, finding.start_line or 0) for finding in fm.check_template(name, text)]


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(tmp_path: Path, root: Path, config: Configuration | None = None) -> base.RunnerResult:
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    return fm.FreeMarkerTemplateRunner(config=config).run(context)


def _results(tmp_path: Path, root: Path, config: Configuration | None = None) -> list[tuple[str, str, int]]:
    result = _run(tmp_path, root, config)
    assert result.status is base.RunnerStatus.RAN, result.message
    return [
        (
            entry["ruleId"],
            entry["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            entry["locations"][0]["physicalLocation"]["region"]["startLine"],
        )
        for entry in result.sarif["runs"][0]["results"]
    ]


def _theme(root: Path, messages: str = "acmeTitle=Welcome\n", parent: str = "keycloak") -> None:
    _write(root, f"{_THEME}/theme.properties", f"parent={parent}\nimport=common/keycloak\n")
    _write(root, f"{_THEME}/messages/messages_en.properties", messages)


@pytest.mark.parametrize(
    ("expression", "reported"),
    [
        ("kcSanitize(msg(\"a\"))?no_esc", False),
        ("(kcSanitize(x))?no_esc", False),
        ("kcSanitize( msg(\"a\", user.name) ) ?no_esc", False),
        ("x.kcSanitize(y)?noEsc", False),
        ("(a + kcSanitize(x))?no_esc", True),
        ("msg(\"a\")?no_esc", True),
        ("user.firstName?no_esc", True),
        ("kcSanitize(x)?upper_case?no_esc", True),
        ("sanitizeLater(x)?no_esc", True),
    ],
)
def test_no_esc_needs_a_sanitizer_call(expression: str, reported: bool) -> None:
    assert _rules(f"<p>${{{expression}}}</p>\n") == ([(fm.RULE_NO_ESC, 1)] if reported else [])


def test_a_sanitizer_of_the_setting_counts() -> None:
    text = "${sanitizeHtml(x)?no_esc}\n"
    assert fm.check_template("page.ftl", text, fm.DEFAULT_SANITIZERS | {"sanitizeHtml"}) == []


def test_a_comment_hides_nothing_and_keeps_lines() -> None:
    assert _rules("<#-- ${x?no_esc}\n${y?no_esc} -->\n${z?no_esc}\n") == [(fm.RULE_NO_ESC, 3)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("<#noautoesc>${x}</#noautoesc>\n", [1]),
        ("[#noAutoEsc]${x}[/#noAutoEsc]\n", [1]),
        ("<#ftl auto_esc=false>\n${x}\n", [1]),
        ("<#ftl autoEsc=false>\n", [1]),
        ('<#ftl output_format="plainText">\n${x}\n', [1]),
        ('<#outputformat "plainText">${x}</#outputformat>\n', [1]),
        ('<#outputformat "plainText"><#assign t>${x}</#assign></#outputformat>\n${t}\n', []),
        ('<script><#outputformat "JavaScript">go(${x?c});</#outputformat></script>\n', []),
        ('<#ftl output_format="HTML">\n', []),
    ],
)
def test_escaping_off_in_a_template_that_writes_html(text: str, expected: list[int]) -> None:
    lines = [line for rule, line in _rules(text, "page.ftlh") if rule == fm.RULE_ESCAPE_OFF]
    assert lines == expected


@pytest.mark.parametrize("name", ["page.ftlx", "page.ftl"])
def test_a_plain_text_format_is_fine_where_the_output_is_not_known_as_html(name: str) -> None:
    text = '<#ftl output_format="plainText">\n<#outputformat "plainText">${x}</#outputformat>\n'
    assert _rules(text, name) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("${x?interpret}", ["interpret"]),
        ("<#assign v = text?eval>", ["eval"]),
        ('<#assign run = "freemarker.template.utility.Execute"?new()>', ["new"]),
        ("${obj?api.getClass()}", ["api"]),
        ("${json?eval_json.a} ${obj?has_api?c} ${x?evalJson}", []),
    ],
)
def test_builtins_that_run_text_or_reach_java(text: str, expected: list[str]) -> None:
    findings = fm.check_template("page.ftl", text + "\n")
    assert [finding.message.split("`")[1].lstrip("?") for finding in findings] == expected
    assert all(finding.rule_id == fm.RULE_BUILTIN for finding in findings)


@pytest.mark.parametrize(
    ("text", "reported"),
    [
        ('${msg("a")!"Fallback"}', True),
        ('${msg("a", user.name)!}', True),
        ('<#if msg("a")??>x</#if>', True),
        ('${(msg("a"))!"Fallback"}', True),
        ('${advancedMsg(label)!label}', True),
        ('<#if msg("a") != "">x</#if>', False),
        ('${msg("a")}', False),
        ('${user.msg("a")!"x"}', False),
        ('${kcMsg("a")!"x"}', False),
    ],
)
def test_a_msg_default_never_shows(text: str, reported: bool) -> None:
    assert _rules(text + "\n") == ([(fm.RULE_DEAD_DEFAULT, 1)] if reported else [])


def test_a_key_of_the_theme_or_of_keycloak_is_known(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _theme(root)
    _write(root, f"{_THEME}/login.ftl", '${msg("acmeTitle")} ${msg("doLogIn")} ${msg(dynamicKey)}\n')
    assert _results(tmp_path, root) == []


def test_a_key_that_no_bundle_defines_is_reported(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _theme(root)
    _write(root, f"{_THEME}/login.ftl", '<#-- page -->\n${msg("acmeMissing")!"Sign in"}\n')
    assert _results(tmp_path, root) == [
        (fm.RULE_DEAD_DEFAULT, f"{_THEME}/login.ftl", 2),
        (fm.RULE_UNKNOWN_KEY, f"{_THEME}/login.ftl", 2),
    ]


def test_theme_resources_and_realm_texts_define_keys(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _theme(root)
    _write(root, "providers/src/main/resources/theme-resources/messages/messages_en.properties", "fromProvider=x\n")
    _write(root, "realms/acme.json", '{"realm": "acme", "localizationTexts": {"en": {"fromRealm": "y"}}}\n')
    _write(root, f"{_THEME}/login.ftl", '${msg("fromProvider")} ${msg("fromRealm")}\n')
    _write(
        root,
        "providers/src/main/resources/theme-resources/templates/acme-form.ftl",
        '${msg("fromProvider")} ${msg("acmeTitle")} ${msg("loginTitle", realm.name)} ${msg("nowhere")}\n',
    )
    assert _results(tmp_path, root) == [
        (fm.RULE_UNKNOWN_KEY, "providers/src/main/resources/theme-resources/templates/acme-form.ftl", 1)
    ]


@pytest.mark.parametrize("parent", ["vendor", "keycloak.v9"])
def test_a_parent_out_of_sight_leaves_the_keys_unchecked(tmp_path: Path, parent: str) -> None:
    root = tmp_path / "target"
    _theme(root, parent=parent)
    _write(root, f"{_THEME}/login.ftl", '${msg("fromVendor")}\n')
    assert _results(tmp_path, root) == []


def test_a_template_outside_a_keycloak_theme_gets_no_msg_rule(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "src/main/resources/templates/mail.ftl", '${msg("x")!"y"} ${user?no_esc}\n')
    assert _results(tmp_path, root) == [(fm.RULE_NO_ESC, "src/main/resources/templates/mail.ftl", 1)]


def test_an_email_text_template_may_be_plain_text(tmp_path: Path) -> None:
    root = tmp_path / "target"
    email = "src/main/resources/theme/acme/email"
    _write(root, f"{email}/theme.properties", "parent=base\n")
    _write(root, f"{email}/text/reset.ftl", '<#ftl output_format="plainText">\n${msg("passwordResetSubject")}\n')
    _write(root, f"{email}/html/reset.ftl", '<#ftl output_format="plainText">\n${link}\n')
    _write(root, "p/src/main/resources/theme-resources/templates/text/invite.ftl", '<#ftl output_format="plainText">\n')
    assert _results(tmp_path, root) == [(fm.RULE_ESCAPE_OFF, f"{email}/html/reset.ftl", 1)]


def test_a_target_without_templates_is_skipped(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "README.md", "# Nothing here\n")
    assert _run(tmp_path, root).status is base.RunnerStatus.SKIPPED


def test_the_setting_names_sanitizers(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "page.ftlh", "${sanitizeHtml(x)?no_esc}\n")
    config = Configuration(raw={"freemarker_sanitizers": ["sanitizeHtml"]})
    assert _results(tmp_path, root, config) == []
    with pytest.raises(ForePassError):
        Configuration(raw={"freemarker_sanitizers": ["not a name"]}).freemarker_sanitizers()


def test_the_rules_map_to_their_categories() -> None:
    mapping = categories.CategoryMap()
    assert {
        rule: mapping.category_of(fm.TOOL_ID, rule)
        for rule in (fm.RULE_NO_ESC, fm.RULE_ESCAPE_OFF, fm.RULE_BUILTIN, fm.RULE_DEAD_DEFAULT, fm.RULE_UNKNOWN_KEY)
    } == {
        fm.RULE_NO_ESC: "1",
        fm.RULE_ESCAPE_OFF: "1",
        fm.RULE_BUILTIN: "1",
        fm.RULE_DEAD_DEFAULT: "19",
        fm.RULE_UNKNOWN_KEY: "19",
    }


def test_the_pinned_theme_data_is_well_formed() -> None:
    themes = keycloak_theme_messages.THEMES
    assert ("login", "base") in themes and len(themes[("login", "base")][2] or ()) > 100
    for (theme_type, _), (parent, imported, _) in themes.items():
        if parent:
            assert (theme_type, parent) in themes
        if imported:
            assert tuple(imported.split("/")) in themes


def test_static_html_and_inline_javascript_are_not_freemarker() -> None:
    text = (
        "<script>\n  const d = t ? new Date(t) : null;\n  function msg(x) { return x; }\n"
        '  const m = msg("a") ?? "b";\n</script>\n<a href="/x?api=1">Docs</a>\n'
        '<p>Use ?no_esc with care.</p>\n${user.name?no_esc}\n'
    )
    assert _rules(text) == [(fm.RULE_NO_ESC, 8)]


def test_an_interpolation_in_a_script_is_still_read() -> None:
    assert _rules("<script>\nconst v = ${data?interpret};\n</script>\n") == [(fm.RULE_BUILTIN, 2)]


def test_a_provider_email_template_takes_the_email_keys(tmp_path: Path) -> None:
    root = tmp_path / "target"
    templates = "p/src/main/resources/theme-resources/templates"
    _write(root, f"{templates}/html/invite.ftl", '${msg("passwordResetSubject")} ${msg("doLogIn")}\n')
    assert _results(tmp_path, root) == [(fm.RULE_UNKNOWN_KEY, f"{templates}/html/invite.ftl", 1)]


def test_a_missing_key_is_a_note_when_the_target_runs_another_release(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _theme(root)
    _write(root, f"{_THEME}/login.ftl", '${msg("acmeMissing")}\n')
    _write(root, "Dockerfile", "FROM quay.io/keycloak/keycloak:26.6.4\n")
    result = _run(tmp_path, root)
    [entry] = result.sarif["runs"][0]["results"]
    assert entry["level"] == "note"
    assert "names Keycloak 26.6.4" in entry["message"]["text"]
    assert "So a missing key is a note." in result.message
    _write(root, "Dockerfile", f"FROM quay.io/keycloak/keycloak:{keycloak_theme_messages.KEYCLOAK_VERSION}\n")
    assert _run(tmp_path, root).sarif["runs"][0]["results"][0]["level"] == "warning"
