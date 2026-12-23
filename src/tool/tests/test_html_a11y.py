# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0cde280a-527a-41b4-9e0f-79682cc58776
# Created: 2026

"""Tests for the accessibility checks of the FreeMarker and Velocity template checks."""

from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import freemarker_template, html_a11y, velocity_template


def _found(text: str, engine: str = html_a11y.FREEMARKER) -> list[tuple[str, int]]:
    return [(f.rule_id, f.start_line) for f in html_a11y.check("page", text, engine, "t.")]


@pytest.mark.parametrize(
    "tag",
    [
        '<img src="a.png" alt="">',
        '<img src="a.png" alt="${msg("logo")}">',
        '<img src="a.png" aria-label="Logo">',
        '<img src="a.png" title="Logo">',
        '<img src="a.png" role="presentation">',
        '<img src="a.png" aria-hidden="true">',
        '<img src="a.png" alt=" " role="presentation">',
        '<img src="a.png" style="display: none">',
        '<input type="image" src="go.png" alt="Go">',
        '<area href="/a" alt="A">',
        '<area shape="rect">',
    ],
)
def test_an_image_with_a_name_or_none_needed_passes(tag: str) -> None:
    assert _found(tag) == []


@pytest.mark.parametrize(
    "tag",
    [
        '<img src="a.png">',
        '<img src="a.png" title=" ">',
        '<img src="a.png" alt="  ">',
        '<input type="image" src="go.png" alt="">',
        '<area href="/a">',
    ],
)
def test_an_image_without_alternative_text_is_found(tag: str) -> None:
    assert _found(f"<p>\n{tag}") == [("t.image-alt", 2)]


@pytest.mark.parametrize(
    "text",
    [
        '<label for="user">User</label><input id="user" name="user">',
        '<label for="${name}">${label}</label><input id="${name}" name="${name}">',
        '<label>User <input name="user"></label>',
        '<input name="user" aria-label="User">',
        '<input name="user" aria-labelledby="u-label">',
        '<input name="user" title="User">',
        '<input name="user" placeholder="User">',
        '<textarea name="note" placeholder="Note"></textarea>',
        '<input type="hidden" name="t">',
        '<input type="submit" value="Go">',
        '<input type="BUTTON" value="Go">',
        '<input type="${kind}" name="x">',
        '<select name="s" role="none"></select>',
        '<input name="x" hidden>',
        '<input name="x" style="DISPLAY:none;">',
    ],
)
def test_a_field_with_a_label_or_none_needed_passes(text: str) -> None:
    assert _found(text) == []


@pytest.mark.parametrize(
    "text",
    [
        '<td><label>User</label></td><td><input name="user"></td>',
        '<label for="form-name">Name</label><input id="totp" name="totp">',
        '<select name="s"><option>a</option></select>',
        '<select name="s" placeholder="Pick"></select>',
        "<textarea name='note'></textarea>",
        '<input type="radio" id="root" name="scope">',
    ],
)
def test_a_field_without_a_label_is_found(text: str) -> None:
    assert [rule for rule, _ in _found(text)] == ["t.form-label"]


@pytest.mark.parametrize(
    "text",
    [
        '<input <#if required>required</#if> name="user">',
        '<input ${attributes} name="user">',
        '<input name=<#if n??>"${n}"</#if>>',
        '<img src="a.png" <@alt image/>>',
        "<img src='a.png' <#if a > b>alt='x'</#if>>",
    ],
)
def test_a_tag_that_freemarker_code_changes_gives_no_finding(text: str) -> None:
    assert _found(text) == []


@pytest.mark.parametrize(
    "text",
    [
        '<input #if($req)required#end name="user">',
        '<input type="radio" name="scope" #checked("scope" "root")/>',
        "<input $!attributes name=\"user\">",
        '<img src="a.png" $altAttribute>',
    ],
)
def test_a_tag_that_velocity_code_changes_gives_no_finding(text: str) -> None:
    assert _found(text, html_a11y.VELOCITY) == []


def test_template_code_and_comments_do_not_break_the_scan() -> None:
    text = (
        "<#if a > b><p>x</p></#if>\n"
        "<!-- <img src=\"old.png\"> -->\n"
        "<#-- <input name=\"old\"> -->\n"
        "<script>if (a < b) { el.innerHTML = '<input name=q>'; }</script>\n"
        '<img src="${base}/a.png" data-x="${a > b}">\n'
    )
    assert _found(text) == [("t.image-alt", 5)]
    velocity = "#* <img src=\"a.png\"> *#\n## <input name=\"a\">\n<img src=\"$base/b.png\">\n"
    assert _found(velocity, html_a11y.VELOCITY) == [("t.image-alt", 3)]


def test_a_fingerprint_survives_a_move() -> None:
    first = html_a11y.check("page", '<img src="a.png">', html_a11y.FREEMARKER, "t.")
    moved = html_a11y.check("page", '<p>new</p>\n\n<img src="a.png">', html_a11y.FREEMARKER, "t.")
    assert first[0].fingerprint_key == moved[0].fingerprint_key
    assert first[0].properties == {"forepass/row": "T18-04"}


def _context(tmp_path: Path, root: Path) -> base.RunnerContext:
    return base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )


def test_the_freemarker_check_reports_both_rules_in_html_templates_only(tmp_path: Path) -> None:
    root = tmp_path / "t"
    (root / "web").mkdir(parents=True)
    (root / "web/page.ftlh").write_text('<img src="a.png">\n<input name="q">\n', encoding="utf-8")
    # A plain text email template writes no HTML, so its text is not checked.
    text = root / "src/main/resources/theme-resources/templates/text"
    text.mkdir(parents=True)
    (text / "note.ftl").write_text('<img src="a.png">\n', encoding="utf-8")
    result = freemarker_template.FreeMarkerTemplateRunner().run(_context(tmp_path, root))
    found = [(r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
             for r in result.sarif["runs"][0]["results"]]
    assert ("freemarker-template.image-alt", "web/page.ftlh") in found
    assert ("freemarker-template.form-label", "web/page.ftlh") in found
    assert all(uri == "web/page.ftlh" for _, uri in found)
    category = categories.CategoryMap().category_of(freemarker_template.TOOL_ID, "freemarker-template.image-alt")
    assert category == "18"


def test_the_velocity_check_reports_both_rules(tmp_path: Path) -> None:
    root = tmp_path / "t"
    (root / "templates").mkdir(parents=True)
    (root / "templates/page.vm").write_text('<img src="$base/a.png">\n<select name="s"></select>\n', encoding="utf-8")
    result = velocity_template.VelocityTemplateRunner().run(_context(tmp_path, root))
    rules = sorted(r["ruleId"] for r in result.sarif["runs"][0]["results"])
    assert rules == ["velocity-template.form-label", "velocity-template.image-alt"]
    category = categories.CategoryMap().category_of(velocity_template.TOOL_ID, "velocity-template.form-label")
    assert category == "18"


def test_a_label_that_a_macro_writes_in_another_file_is_not_seen() -> None:
    # Keycloak's field.group macro writes <label for="${name}"> in field.ftl, so this template holds no label.
    text = '<@field.group name="email" label=msg("email")>\n<input id="email" name="email">\n</@field.group>'
    assert _found(text) == [("t.form-label", 2)]


def test_a_velocity_value_with_the_same_quote_nested_passes() -> None:
    text = '<img src="a.png" alt="$text.get("logo")">\n<input name="q" aria-label="$text.get("search")">'
    assert _found(text, html_a11y.VELOCITY) == []


def test_a_forepass_comment_hides_a_finding_in_each_engine(tmp_path: Path) -> None:
    from forepass.normalizer import core as normalizer
    from forepass.runners import suppression_comments

    root = tmp_path / "t"
    (root / "web").mkdir(parents=True)
    (root / "web/page.ftlh").write_text(
        '<#-- forepass:ignore freemarker-template.image-alt -- a tracking pixel -->\n<img src="p.png">\n'
        '<input name="q">\n', encoding="utf-8")
    (root / "web/page.vm").write_text(
        '## forepass:ignore velocity-template.form-label -- a search box that a script labels\n<input name="q">\n',
        encoding="utf-8")
    context = _context(tmp_path, root)
    results = [
        freemarker_template.FreeMarkerTemplateRunner().run(context),
        velocity_template.VelocityTemplateRunner().run(context),
        suppression_comments.SuppressionCommentRunner().run(context),
    ]
    report = normalizer.normalize(results, honor_forepass_comments=True)
    kept = sorted(f.rule_id for f in report.findings if f.tool_name != "forepass")
    hidden = sorted(item.rule_id for item in report.suppressed)
    assert kept == ["freemarker-template.form-label"]
    assert hidden == ["freemarker-template.image-alt", "velocity-template.form-label"]


def test_the_setting_turns_both_checks_off_and_the_note_says_so(tmp_path: Path) -> None:
    from forepass.core.configuration import Configuration
    from forepass.core.errors import ForePassError

    root = tmp_path / "t"
    (root / "web").mkdir(parents=True)
    (root / "web/page.ftlh").write_text('<img src="a.png">\n', encoding="utf-8")
    (root / "web/page.vm").write_text('<img src="a.png">\n', encoding="utf-8")
    off = Configuration(raw={"template_accessibility": False})
    for runner in (freemarker_template.FreeMarkerTemplateRunner(config=off),
                   velocity_template.VelocityTemplateRunner(config=off)):
        result = runner.run(_context(tmp_path, root))
        assert result.sarif["runs"][0]["results"] == []
        assert "accessibility checks are off" in result.message
    with pytest.raises(ForePassError, match="template_accessibility"):
        Configuration(raw={"template_accessibility": "no"}).template_accessibility()
