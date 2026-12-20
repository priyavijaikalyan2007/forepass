# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: eeaa2798-7d23-4822-b74e-320dc5b9eacf
# Created: 2026

# COMPONENT: ForePassVelocityTemplateCheckTests
# PURPOSE: Tests the Velocity template check on planted templates.
# RELATES: [[ForePassVelocityTemplateCheck]]
# FLOW: pytest -> planted .vm and .vtl files -> VelocityTemplateRunner -> findings
# SECURITY: Writes only under pytest's temporary folder.

"""Tests for the Velocity template check."""

from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import velocity_template as vt


def _rules(text: str, name: str = "page.vm", html: bool = False, **kwargs: object) -> list[tuple[str, int]]:
    return [
        (finding.rule_id, finding.start_line or 0)
        for finding in vt.check_template(name, text, html=html, **kwargs)  # type: ignore[arg-type]
    ]


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(tmp_path: Path, root: Path, config: Configuration | None = None) -> base.RunnerResult:
    context = base.RunnerContext(
        target_path=root, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )
    return vt.VelocityTemplateRunner(config=config).run(context)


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


# The blanking pass.


def test_comments_and_unparsed_blocks_are_blanked_and_lines_stay() -> None:
    text = "a ## #foo()\n#* $x.class\n *#\n#[[ #evaluate($y) ]]#\n$z\n"
    code = vt.blank(text)
    assert code.count("\n") == text.count("\n")
    assert "#foo" not in code and "$x" not in code and "#evaluate" not in code and "$z" in code


def test_an_odd_number_of_backslashes_escapes_and_an_even_number_does_not() -> None:
    assert "$x" not in vt.blank("\\$x.class")
    assert "$x" in vt.blank("\\\\$x.class")
    assert _rules("\\#foo()\n") == []
    assert _rules("\\\\#foo()\n") == [(vt.RULE_UNDEFINED_MACRO, 1)]


def test_a_comment_marker_inside_a_directive_string_is_part_of_the_string() -> None:
    text = '#set($a = "##not a comment")\n#set($b = \'#* nor this *#\')\n$x.class\n'
    assert _rules(text) == [(vt.RULE_REFLECTION, 3)]


def test_an_unclosed_parenthesis_stays_text() -> None:
    assert _rules("Call #support (24 hours\n$x.getClass()\n") == [(vt.RULE_REFLECTION, 2)]


# The macro rule.


def test_a_call_of_a_macro_that_no_file_defines_is_reported() -> None:
    text = "#header()\n#{footer}($a)\n#@panel('x')\nbody\n#end\n"
    assert _rules(text) == [
        (vt.RULE_UNDEFINED_MACRO, 1),
        (vt.RULE_UNDEFINED_MACRO, 2),
        (vt.RULE_UNDEFINED_MACRO, 3),
    ]


def test_a_defined_macro_a_directive_and_a_name_without_parentheses_are_not_reported() -> None:
    text = (
        "#macro(header $title)<h1>$title</h1>#end\n#header('Hi')\n#if($a)x#elseif($b)y#{else}z#end\n"
        "#foreach($i in $list)$i#end\n#set($c = 1)\n#parse('a.vm')\n#include('b.txt')\n#define($blk)q#end\n"
        "#break\n#stop\n<p style=\"color: #E0E0E0\">#top</p>\n"
    )
    assert _rules(text) == []


def test_a_space_before_the_parenthesis_does_not_mark_a_call() -> None:
    assert _rules("Issue #support (see the list)\n") == []


def test_the_setting_names_macros_from_outside_the_target() -> None:
    assert _rules("#springMessage('a')\n", macros=frozenset({"springMessage"})) == []


def test_return_is_known_in_appsync_templates_only() -> None:
    assert _rules("#return($ctx.result)\n", name="Query.get.request.vtl") == []
    assert _rules("#return({})\n", name="Query.get.request.vtl") == []
    assert _rules("#return($util.toJson($a))\n", name="resolver.vm") == []
    assert _rules("#return($a)\n", name="page.vm") == [(vt.RULE_UNDEFINED_MACRO, 1)]


# The evaluate rule.


def test_evaluate_on_a_value_is_reported_and_on_a_fixed_string_is_not() -> None:
    text = "#evaluate($input)\n#evaluate(\"Hi $name\")\n#evaluate('Hi $name')\n#evaluate(\"Hi there\")\n"
    assert _rules(text) == [(vt.RULE_EVALUATE, 1), (vt.RULE_EVALUATE, 2)]


def test_render_eval_and_recurse_on_a_value_are_reported() -> None:
    text = "$render.eval($params.demo)\n$render.recurse($ctx, $tpl)\n$render.eval('fixed')\n$render.other($x)\n"
    assert _rules(text) == [(vt.RULE_EVALUATE, 1), (vt.RULE_EVALUATE, 2)]


# The reflection rule.


def test_reflection_and_the_class_tool_are_reported() -> None:
    text = (
        "$x.class.forName('java.lang.Runtime')\n$!{y.getClass().name}\n$class.inspect($t)\n"
        "#set($z = $obj.class.classLoader)\n"
    )
    assert _rules(text) == [
        (vt.RULE_REFLECTION, 1),
        (vt.RULE_REFLECTION, 2),
        (vt.RULE_REFLECTION, 3),
        (vt.RULE_REFLECTION, 4),
    ]


def test_a_reference_inside_a_double_quoted_string_is_read_and_inside_a_single_quoted_one_is_not() -> None:
    assert _rules("#set($a = \"$x.getClass()\")\n") == [(vt.RULE_REFLECTION, 1)]
    assert _rules("#set($a = '$x.getClass()')\n") == []
    assert _rules("#set($a = \"it's $x.getClass()\")\n") == [(vt.RULE_REFLECTION, 1)]


def test_capitalized_reflection_properties_are_reported() -> None:
    text = "$s.Class.name\n$s.class.ClassLoader\n$t.declaredFields\n$s.Class.forName('x')\n"
    assert _rules(text) == [
        (vt.RULE_REFLECTION, 1),
        (vt.RULE_REFLECTION, 2),
        (vt.RULE_REFLECTION, 3),
        (vt.RULE_REFLECTION, 4),
    ]


def test_a_reflection_method_counts_only_when_called() -> None:
    assert _rules("$x.forName\n$x.getClass\n") == []
    assert _rules("$x.forName('a')\n") == [(vt.RULE_REFLECTION, 1)]


def test_the_class_tool_finding_names_its_own_remedy() -> None:
    (finding,) = vt.check_template("p.vm", "$class.inspect('java.lang.Runtime').methods\n")
    assert "Take it out of the toolbox" in finding.message


def test_names_that_only_look_like_reflection_are_not_reported() -> None:
    assert _rules("$user.className\n$item.classes\n$cssClass\n") == []


def test_a_class_that_the_template_binds_is_not_the_class_tool() -> None:
    assert _rules("#set($class = \"odd\")\n<tr class=\"$class\">$class.length()</tr>\n") == []
    assert _rules("#foreach($class in $classes)$class.name#end\n") == []
    assert _rules("#macro(row $class)<tr class=\"$class.trim()\"></tr>#end\n") == []
    assert _rules("<tr class=\"$class\"></tr>\n") == []
    assert _rules("$class.inspect($t)\n") == [(vt.RULE_REFLECTION, 1)]
    assert _rules("#set($class = \"odd\")\n$class.getClass().forName('x')\n") == [(vt.RULE_REFLECTION, 2)]


# The unescaped reference rule.


def test_the_unescaped_rule_is_off_unless_the_template_is_html() -> None:
    assert _rules("<p>$name</p>\n") == []
    assert _rules("<p>$name</p>\n", html=True) == [(vt.RULE_UNESCAPED, 1)]


def test_escaped_counted_and_argument_references_are_not_reported() -> None:
    text = (
        "<p>$esc.html($name)</p>\n<a title=\"$!{esc.xml($t)}\">${esc.d}${esc.h}</a>\n"
        "#foreach($i in $items)$i $foreach.count $foreach.hasNext#end\n"
        "#if($user.admin)x#end\n#set($safe = $esc.html($raw))\n$safe\n#set($label = 'Hi')\n$label\n"
    )
    assert _rules(text, html=True) == [(vt.RULE_UNESCAPED, 3)]


def test_a_name_set_once_from_a_raw_value_stays_unescaped() -> None:
    text = "#set($v = $esc.html($a))\n#set($v = $b)\n$v\n"
    assert _rules(text, html=True) == [(vt.RULE_UNESCAPED, 3)]


def test_malformed_input_does_not_raise() -> None:
    for text in ("#set($a = $)\n", "${", "$a.b(", "#set(", "${a|", "#evaluate(", "$render.eval(", "#@"):
        vt.check_template("p.vm", text, html=True)


def test_many_unclosed_brackets_stay_text() -> None:
    text = "#a(" * 5000 + "\n#evaluate($x)\n"
    rules = _rules(text)
    assert rules.count((vt.RULE_UNDEFINED_MACRO, 1)) == 5000
    assert rules[-1] == (vt.RULE_EVALUATE, 2)


def test_the_setting_adds_escapers() -> None:
    assert _rules("$html.escape($x)\n", html=True, escapers=vt.DEFAULT_ESCAPERS | {"html.escape"}) == []


# The runner and the settings.


def test_the_runner_reads_macros_from_every_template(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "templates/macros.vm", "#macro(header $t)<h1>$t</h1>#end\n")
    _write(root, "templates/page.vm", "#header('Hi')\n#footer()\n")
    assert _results(tmp_path, root) == [(vt.RULE_UNDEFINED_MACRO, "templates/page.vm", 2)]


def test_the_runner_reads_the_macro_and_escaper_settings(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "web/page.vm", "#springMessage('a')\n<p>$html.escape($name)</p>\n")
    html = {"velocity_html_templates": ["web/*.vm"]}
    assert _results(tmp_path, root, Configuration(raw=html)) == [
        (vt.RULE_UNDEFINED_MACRO, "web/page.vm", 1),
        (vt.RULE_UNESCAPED, "web/page.vm", 2),
    ]
    config = Configuration(
        raw={**html, "velocity_macros": ["springMessage"], "velocity_escapers": ["html.escape"]}
    )
    assert _results(tmp_path, root, config) == []


def test_the_runner_reads_custom_directives_from_java_code(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(
        root,
        "src/EscapeDirective.java",
        "import org.apache.velocity.runtime.directive.Directive;\n"
        "public class EscapeDirective extends Directive {\n"
        '  @Override\n  public String getName() {\n    return "escape";\n  }\n}\n',
    )
    _write(root, "src/Other.java", 'class Other { public String getName() { return "traverse"; } }\n')
    _write(root, "templates/page.vm", "#escape($name)\n#traverse($x)\n")
    result = _run(tmp_path, root)
    assert "custom directive(s) in the target's Java code: escape." in result.message
    assert _results(tmp_path, root) == [(vt.RULE_UNDEFINED_MACRO, "templates/page.vm", 2)]


def test_the_runner_skips_a_target_without_templates(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "README.md", "# Nothing here\n")
    assert _run(tmp_path, root).status is base.RunnerStatus.SKIPPED


def test_the_html_setting_picks_the_templates(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "web/page.vm", "<p>$name</p>\n")
    _write(root, "mail/text.vm", "Hello $name\n")
    result = _run(tmp_path, root)
    assert "unescaped reference rule is off" in result.message
    assert _results(tmp_path, root) == []
    config = Configuration(raw={"velocity_html_templates": ["web/**/*.vm"]})
    assert _results(tmp_path, root, config) == [(vt.RULE_UNESCAPED, "web/page.vm", 1)]


def test_the_runner_names_an_engine_wide_escaping_handler(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, "web/page.vm", "<p>$name</p>\n")
    _write(root, "src/Setup.java", 'props.put("event_handler.reference_insertion.class", "...EscapeHtmlReference");\n')
    assert "names Velocity's EscapeHtmlReference" not in _run(tmp_path, root).message
    config = Configuration(raw={"velocity_html_templates": ["web/*.vm"]})
    assert "`src/Setup.java` names Velocity's EscapeHtmlReference" in _run(tmp_path, root, config).message


def test_the_settings_reject_bad_entries() -> None:
    config = Configuration(
        raw={
            "velocity_macros": ["springMessage"],
            "velocity_escapers": ["html.escape"],
            "velocity_html_templates": ["web/**/*.vm"],
        }
    )
    assert config.velocity_macros() == frozenset({"springMessage"})
    assert config.velocity_escapers() == frozenset({"html.escape"})
    assert config.velocity_html_templates() == ("web/**/*.vm",)
    with pytest.raises(ForePassError):
        Configuration(raw={"velocity_macros": ["not a name"]}).velocity_macros()
    with pytest.raises(ForePassError):
        Configuration(raw={"velocity_escapers": ["escape"]}).velocity_escapers()
    with pytest.raises(ForePassError):
        Configuration(raw={"velocity_html_templates": ["../out/*.vm"]}).velocity_html_templates()


def test_the_rules_map_to_their_categories() -> None:
    mapping = categories.CategoryMap()
    assert {
        rule: mapping.category_of(vt.TOOL_ID, rule)
        for rule in (vt.RULE_UNDEFINED_MACRO, vt.RULE_EVALUATE, vt.RULE_REFLECTION, vt.RULE_UNESCAPED)
    } == {
        vt.RULE_UNDEFINED_MACRO: "19",
        vt.RULE_EVALUATE: "1",
        vt.RULE_REFLECTION: "1",
        vt.RULE_UNESCAPED: "1",
    }
