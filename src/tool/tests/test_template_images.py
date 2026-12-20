# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2379510f-dab5-43e7-81b4-95f40d70617a
# Created: 2026

"""End-to-end tests of the template runners with their real images.

Each test runs a runner, its real request, and its image on a few templates,
so a change to a request that the image's script does not read fails here.
The tests run only with FOREPASS_IMAGE_TESTS=1 and the four images built:

    containers/jinja/build.sh
    containers/template-js/build.sh
    containers/djlint/build.sh
    containers/freemarker/build.sh
    FOREPASS_IMAGE_TESTS=1 .venv/bin/python -m pytest src/tool/tests/test_template_images.py

The templates are strings here, not files in the repository, so a scan of
ForePass itself does not report them.
"""

import os
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.runners import base, scan_scope
from forepass.runners.code_security import djlint, freemarker_parse, jinja, template_js, velocity_parse

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")

_TEMPLATES = {
    # Valid constructs that must give no finding.
    "valid.html.j2": (
        '{% extends "base.html" %}\n'
        "{% block content %}\n"
        "{%- for item in items if item.visible -%}{{ item.name | title }}{% if loop.last %}{% break %}{% endif %}"
        "{%- else -%}none{%- endfor %}\n"
        "{% raw %}{{ not a tag }}{% endraw %}\n"
        "{% trans %}Hello{% endtrans %}\n"
        "{% endblock %}\n"
    ),
    "valid.njk": "{% set t %}Hi{% endset %}\n{% for p in posts | reverse %}{{ p.title | upper }}{% endfor %}\n",
    "valid.hbs": "{{> header}}\n{{#each items}}{{name}}{{else}}none{{/each}}\n",
    "valid.ejs": "<%- await include('header') %>\n<% const n = user?.name ?? 'guest'; %>\n<%= n %>\n",
    # Defects, each at a known line.
    "conditional.j2": "<p>\n{% if a %}{{ x | upperr }}{% endif %}\n</p>\n",
    "unclosed.j2": "<ul>\n{% for x in xs %}\n<li>{{ x }}</li>\n</ul>\n",
    "comment.j2": "<!-- {% include 'old.html' %} -->\n",
    "shortcode.njk": '{% image "a.png", "alt" %}\n<p>{{ d | readableDate }}</p>\n',
    "crossed.njk": "{% if a %}\n{% for x in xs %}\n{{ x }}\n{% endif %}\n{% endfor %}\n",
    "unclosed.hbs": "{{#if a}}\nx\n",
    "bad.ejs": "<% if (a { %>\n",
}


def _run(tmp_path: Path, runner_class, config: Configuration | None = None) -> dict[tuple[str, str, int], str]:
    target = tmp_path / "t"
    target.mkdir(exist_ok=True)
    for name, text in _TEMPLATES.items():
        (target / name).write_text(text, encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout, scope=scan_scope.ScanScope())
    runner = runner_class(lock=_LOCK, config=config or Configuration(raw={}), command_runner=process.SubprocessRunner())
    result = runner.run(context)
    assert result.status is base.RunnerStatus.RAN, result.message
    found = {}
    for run in result.sarif["runs"]:
        for item in run["results"]:
            location = item["locations"][0]["physicalLocation"]
            key = (item["ruleId"], location["artifactLocation"]["uri"], location["region"]["startLine"])
            found[key] = item["level"]
    return found


# A parser reports an unclosed block where the file ends, at the line that it names.
def test_the_jinja_image(tmp_path: Path) -> None:
    found = _run(tmp_path, jinja.JinjaRunner)
    assert found == {
        ("jinja.unknown-filter", "conditional.j2", 2): "warning",
        ("jinja.syntax-error", "unclosed.j2", 3): "error",
    }


def test_the_template_js_image(tmp_path: Path) -> None:
    config = Configuration(raw={"template_tags": ["image"]})
    found = _run(tmp_path, template_js.TemplateJsRunner, config)
    assert found == {
        ("nunjucks.unknown-filter", "shortcode.njk", 2): "warning",
        ("nunjucks.syntax-error", "crossed.njk", 4): "error",
        ("handlebars.syntax-error", "unclosed.hbs", 3): "error",
        ("ejs-lint.syntax-error", "bad.ejs", 1): "error",
    }


def test_the_djlint_image(tmp_path: Path) -> None:
    found = _run(tmp_path, djlint.DjlintRunner)
    assert found == {
        ("djlint.T038", "unclosed.j2", 2): "error",
        ("djlint.T045", "comment.j2", 1): "warning",
        ("djlint.T038", "crossed.njk", 2): "error",
        ("djlint.T038", "unclosed.hbs", 1): "error",
    }


# The request frames each template by its length in bytes, so non-ASCII text before a template must not shift it.
def test_the_freemarker_image(tmp_path: Path) -> None:
    target = tmp_path / "f"
    for name, text in {
        "themes/acme/login/theme.properties": "parent=keycloak.v2\n",
        "themes/acme/login/login.ftl": "é ü ${kcSanitize(msg('a'))?no_esc}\n",
        "app/a.ftl": "<p>€ ${x?no_esc}</p>\n",
        "app/b.ftl": "ok\n<#list xs as x>${x}\n",
        "app/c.ftlx": "<a>${x}</a>\n",
    }.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout, scope=scan_scope.ScanScope())
    runner = freemarker_parse.FreeMarkerParseRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner())
    result = runner.run(context)
    assert result.status is base.RunnerStatus.RAN, result.message
    found = [
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"])
        for item in result.sarif["runs"][0]["results"]
    ]
    assert found == [("freemarker.syntax-error", "app/b.ftl", 2)]
    assert "parsed 3" in result.message and "app/a.ftl" in result.message


# Velocity counts a tab as a move to the next multiple of 8 columns. A block directive of the application parses only
# with its stub, and a lexical error reports its own line.
def test_the_velocity_image(tmp_path: Path) -> None:
    target = tmp_path / "v"
    for name, text in {
        "a.vm": "é ü ${x}\n#foreach($i in [])x#{else}y#end\n",
        "b.vm": "ok\n\t\t#if($a)\n",
        "c.vm": "#traverse($items)\n$item\n#end\n",
        "d.vtl": "a\nb\n#foreach ($u in $ctx.result.data.${UsersTable})\n#end\n",
        "src/T.java": (
            "import org.apache.velocity.runtime.directive.Directive;\n"
            'public class T extends Directive { public String getName() { return "traverse"; }\n'
            "  public int getType() { return BLOCK; } }\n"
        ),
    }.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout, scope=scan_scope.ScanScope())
    runner = velocity_parse.VelocityParseRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner())
    result = runner.run(context)
    assert result.status is base.RunnerStatus.RAN, result.message
    found = [
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"])
        for item in result.sarif["runs"][0]["results"]
    ]
    assert found == [("velocity.syntax-error", "b.vm", 3), ("velocity.syntax-error", "d.vtl", 3)]
    assert "parsed 2" in result.message and "registered 1 custom directive" in result.message
