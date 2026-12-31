# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 859db71f-5980-4653-84d6-717dbe06d403
# Created: 2026

"""Tests for the template runners: Jinja, Nunjucks, Handlebars, and EJS, and djLint.

The canned lines have the shape of the real output of the ForePass checks in
the images forepass/jinja:3.1.6, forepass/template-js:1.0.0, and
forepass/djlint:1.54.8.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, suppression_comments, tool_settings
from forepass.runners.code_security import djlint, jinja, template_js, templates

_LOCK = tool_lock.loads(
    "".join(
        f'[tools.{name}]\nversion = "1"\ndigest = "self-built"\nlicense_class = "A"\nsource = "forepass/{name}:1"\n'
        for name in ("jinja", "template-js", "djlint")
    )
)


class _FakeCommandRunner:
    """Records each command, the request, and the scratch copy, which the runner removes after the scan."""

    def __init__(self, stdout: str = "", exit_code: int = 0, stderr: str = "") -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self.calls: list[list[str]] = []
        self.request: dict = {}
        self.copies: list[str] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        source = next((item.split(":")[0] for item in args if item.endswith(":/scan:ro")), None)
        inputs = next(item.split(":")[0] for item in args if item.endswith(":/forepass-inputs:ro"))
        self.request = json.loads(next(Path(inputs).glob("*.json")).read_text(encoding="utf-8"))
        if source is not None:
            self.copies = sorted(path.relative_to(source).as_posix() for path in Path(source).rglob("*"))
        return self._result


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _context(tmp_path: Path, target: Path, mode: str = "always") -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, inline_suppressions=mode, scope=scan_scope.ScanScope())


def _lines(*records: dict) -> str:
    return "\n".join(json.dumps(record) for record in records) + "\n"


def test_a_glob_matches_within_a_folder_or_across_folders() -> None:
    pattern = templates.glob_pattern("templates/**/*.html")
    assert pattern.match("templates/index.html")
    assert pattern.match("templates/a/b/page.html")
    assert not pattern.match("other/templates/index.html")
    assert not pattern.match("templates/index.htm")
    assert not templates.glob_pattern("*.html").match("a/b.html")


def test_templates_are_found_by_extension_and_by_the_setting(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "a.j2": "",
            "b.jinja2": "",
            "c.njk": "",
            "d.hbs": "",
            "e.ejs": "",
            "templates/index.html": "",
            "static/page.html": "",
            "node_modules/x/f.njk": "",
            "notes.txt": "",
        },
    )
    found = templates.template_files(tmp_path, scan_scope.ScanScope(), (("templates/**/*.html", "jinja"),))
    assert [(item.path, item.engine) for item in found] == [
        ("a.j2", "jinja"),
        ("b.jinja2", "jinja"),
        ("c.njk", "nunjucks"),
        ("d.hbs", "handlebars"),
        ("e.ejs", "ejs"),
        ("templates/index.html", "jinja"),
    ]


def test_the_template_settings_are_read_and_checked() -> None:
    config = Configuration(
        raw={
            "template_files": [{"glob": "views/*.html", "engine": "nunjucks"}],
            "template_tags": ["image"],
            "template_filters": ["readableDate"],
            "template_tests": ["even_number"],
        }
    )
    assert config.template_files() == (("views/*.html", "nunjucks"),)
    assert config.template_tags() == {"image"}
    assert config.template_filters() == {"readableDate"}
    assert config.template_tests() == {"even_number"}
    for bad in (
        {"template_files": [{"glob": "../x.html", "engine": "jinja"}]},
        {"template_files": [{"glob": "x.html", "engine": "django"}]},
        {"template_files": [{"glob": "x.html"}]},
        {"template_tags": ["no spaces"]},
        {"template_filters": [3]},
    ):
        with pytest.raises(ForePassError):
            Configuration(raw=bad).template_files()
            Configuration(raw=bad).template_tags()
            Configuration(raw=bad).template_filters()


def test_the_jinja_runner_sends_the_names_and_reports_each_finding(tmp_path: Path) -> None:
    target = tmp_path / "t"
    _write(target, {"page.j2": "{% if a %}\n", "notes.md": "text\n"})
    output = _lines(
        {"file": "page.j2", "line": 1, "rule": "unknown-tag", "name": "image", "message": "Encountered unknown tag"},
        {"file": "page.j2", "line": 2, "rule": "syntax-error", "name": None, "message": "Unexpected end of template."},
        {"file": "page.j2", "checked": True},
    )
    fake = _FakeCommandRunner(stdout=output)
    config = Configuration(raw={"template_tags": ["toc"], "template_filters": ["readableDate"]})
    result = jinja.JinjaRunner(lock=_LOCK, config=config, command_runner=fake).run(_context(tmp_path, target))
    assert result.status is base.RunnerStatus.RAN
    assert fake.request == {
        "files": [{"file": "page.j2", "engine": "jinja"}],
        "tags": ["toc"],
        "filters": ["readableDate"],
        "tests": [],
    }
    assert fake.copies == ["src", "src/page.j2"]
    argv = fake.calls[0]
    assert "--network" in argv and "none" in argv and "--read-only" in argv
    results = result.sarif["runs"][0]["results"]
    assert [(item["ruleId"], item["level"]) for item in results] == [
        ("jinja.unknown-tag", "warning"),
        ("jinja.syntax-error", "error"),
    ]
    assert "list it in the setting template_tags" in results[0]["message"]["text"]
    assert result.message == "The Jinja check checked 1 template(s) and reported 2 finding(s)."
    assert not (tmp_path / "out" / "run-1" / "scratch" / "jinja").exists()


def test_the_template_js_runner_reports_each_finding_under_its_own_tool(tmp_path: Path) -> None:
    target = tmp_path / "t"
    _write(target, {"a.njk": "{{ x }}\n", "b.hbs": "", "c.ejs": "", "d.j2": ""})
    output = _lines(
        {"file": "a.njk", "line": 2, "rule": "nunjucks.unknown-filter", "name": "readableDate", "message": "x"},
        {"file": "b.hbs", "line": 3, "rule": "handlebars.syntax-error", "message": "Parse error on line 3:"},
        {"file": "c.ejs", "line": 1, "rule": "ejs-lint.syntax-error", "message": "ParseError: Unexpected token"},
        {"file": "a.njk", "checked": True},
        {"file": "b.hbs", "checked": True},
        {"file": "c.ejs", "skipped": "unreadable"},
    )
    fake = _FakeCommandRunner(stdout=output)
    result = template_js.TemplateJsRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(
        _context(tmp_path, target)
    )
    assert [item["engine"] for item in fake.request["files"]] == ["nunjucks", "handlebars", "ejs"]
    assert fake.request["files"][0]["text"] == "{{ x }}\n"
    # The check reads only its request, so the container mounts nothing of the target.
    assert not any(item.endswith(":/scan:ro") for item in fake.calls[0])
    # The request holds template text, so the runner deletes it after the run.
    assert not (tmp_path / "out" / "run-1" / "scan-inputs" / "template-js.json").exists()
    tools = {run["tool"]["driver"]["name"]: run["results"] for run in result.sarif["runs"]}
    assert sorted(tools) == ["ejs-lint", "handlebars", "nunjucks"]
    assert tools["nunjucks"][0]["level"] == "warning"
    assert tools["handlebars"][0]["ruleId"] == "handlebars.syntax-error"
    assert "could not read 1 file(s)" in result.message and "c.ejs" in result.message


def test_a_target_without_templates_skips(tmp_path: Path) -> None:
    target = tmp_path / "t"
    _write(target, {"app.py": "x = 1\n"})
    fake = _FakeCommandRunner()
    result = jinja.JinjaRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(
        _context(tmp_path, target)
    )
    assert result.status is base.RunnerStatus.SKIPPED and fake.calls == []


def test_a_missing_image_names_the_build_script(tmp_path: Path) -> None:
    target = tmp_path / "t"
    _write(target, {"a.njk": ""})
    fake = _FakeCommandRunner(exit_code=125, stderr="Unable to find image 'forepass/template-js:1' locally")
    result = template_js.TemplateJsRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(
        _context(tmp_path, target)
    )
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/template-js/build.sh" in result.message


def test_the_djlint_runner_copies_the_settings_and_stops_the_search_at_the_copy(tmp_path: Path) -> None:
    target = tmp_path / "t"
    _write(
        target,
        {
            "pyproject.toml": "[tool.djlint]\nignore = 'T038'\n",
            "app/.djlint_rules.yaml": "- rule:\n    name: C001\n",
            "app/templates/page.j2": "",
            "other/.djlintrc": "{}",
            "b.hbs": "",
            "c.ejs": "",
        },
    )
    fake = _FakeCommandRunner(stdout=_lines({"file": "b.hbs", "checked": True}))
    runner = djlint.DjlintRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake)
    runner.run(_context(tmp_path, target, mode="never"))
    assert fake.copies == [
        "src",
        "src/.git",
        "src/app",
        "src/app/.djlint_rules.yaml",
        "src/app/templates",
        "src/app/templates/page.j2",
        "src/b.hbs",
        "src/pyproject.toml",
    ]
    assert fake.request["strip_comments"] is True
    assert fake.request["rules"] == sorted(categories.DJLINT_DEFECT_RULES)
    assert fake.request["hiding"] == list(tool_settings.DJLINT_HIDING)
    runner.run(_context(tmp_path, target, mode="always"))
    assert fake.request["strip_comments"] is False


def test_djlint_levels_custom_rules_and_the_settings_note() -> None:
    output = templates.parse(
        _lines(
            {"project": "app", "dropped": ["ignore"], "skipped_rules": ["C002"], "custom_rules": ["C001"], "error": ""},
            {"file": "a.j2", "line": 2, "rule": "T038", "message": "Block tag has no end tag.", "custom": False},
            {"file": "a.j2", "line": 3, "rule": "T045", "message": "Tag inside an html comment.", "custom": False},
            {"file": "a.j2", "line": 4, "rule": "C001", "message": "Do not use the old banner.", "custom": True},
            {"file": "a.j2", "line": 5, "rule": "H021", "message": "Inline styles.", "custom": False},
        )
    )
    findings = [finding for _, finding in djlint.to_findings(output)]
    assert [(item.rule_id, item.level) for item in findings] == [
        ("djlint.T038", "error"),
        ("djlint.T045", "warning"),
        ("djlint.C001", "warning"),
    ]
    category = categories.CategoryMap()
    assert category.category_of("djlint", "djlint.T038") == "19"
    assert category.category_of("djlint", "djlint.C001") == "12"
    assert category.category_of("nunjucks", "nunjucks.syntax-error") == "19"
    note = djlint.settings_note(output)
    assert "hide a finding. It dropped ignore in app." in note and "python_module. It did not run C002 in app." in note


def test_a_djlint_settings_file_that_hides_findings_is_reviewed() -> None:
    review = tool_settings.djlint_settings("pyproject.toml", "[tool.djlint]\ncustom_blocks = 'toc'\nignore = 'T038'\n")
    assert review == tool_settings.Review("djlint", kept=("custom_blocks",), hiding=("ignore",))
    assert tool_settings.djlint_settings("pyproject.toml", "[tool.ruff]\nline-length = 100\n") is None
    rc = tool_settings.djlint_settings(".djlintrc", '{"per-file-ignores": {"a.html": "T038"}}')
    assert rc is not None and rc.hiding == ("per_file_ignores",)
    assert tool_settings.djlint_settings(".djlintrc", "{not json").unreadable


@pytest.mark.parametrize(
    ("line", "tool", "rule", "has_reason"),
    [
        ("{# djlint:off #}", "djlint", None, False),
        ("<!-- djlint:off H021,T038 -->", "djlint", None, False),
        ("{{!-- djlint:off --}}", "djlint", None, False),
        ("{# forepass:ignore jinja.unknown-filter -- the app adds it #}", "forepass", "jinja.unknown-filter", True),
        ("{# forepass:ignore jinja.unknown-filter #}", "forepass", "jinja.unknown-filter", False),
        ("{{!-- forepass:ignore handlebars.syntax-error -- made --}}", "forepass", "handlebars.syntax-error", True),
        ("<%# forepass:ignore ejs-lint.syntax-error -- a partial %>", "forepass", "ejs-lint.syntax-error", True),
    ],
)
def test_template_comments_are_found(line: str, tool: str, rule: str | None, has_reason: bool) -> None:
    hit = suppression_comments.scan_lines([line])[0]
    assert (hit.tool, hit.has_reason) == (tool, has_reason)
    if rule is not None:
        assert hit.rule == rule


def test_a_plain_name_stays_whole_and_other_text_is_masked() -> None:
    assert templates.name_of("getPreviousCollectionItem") == "getPreviousCollectionItem"
    assert "AKIA" + "Z7Q4KX2M9TPLWR3N" not in templates.name_of("x-" + "AKIA" + "Z7Q4KX2M9TPLWR3N")


def test_each_template_finding_keys_on_its_line(tmp_path: Path) -> None:
    target = tmp_path / "t"
    _write(target, {"page.j2": "line one\n{{ x | shout }}\n"})
    output = _lines({"file": "page.j2", "line": 2, "rule": "unknown-filter", "name": "shout", "message": "m"})
    fake = _FakeCommandRunner(stdout=output)
    result = jinja.JinjaRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(
        _context(tmp_path, target)
    )
    moved = tmp_path / "moved"
    _write(moved, {"page.j2": "new line\nline one\n{{ x | shout }}\n"})
    output = _lines({"file": "page.j2", "line": 3, "rule": "unknown-filter", "name": "shout", "message": "m"})
    again = jinja.JinjaRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=_FakeCommandRunner(output)).run(
        _context(tmp_path, moved)
    )
    keys = [run["results"][0]["partialFingerprints"] for run in (result.sarif["runs"][0], again.sarif["runs"][0])]
    assert keys[0] == keys[1]


def test_a_template_that_the_checker_never_confirms_is_not_checked(tmp_path: Path) -> None:
    target = tmp_path / "t"
    _write(target, {"a.j2": "{{ x }}\n", "b.j2": "{{ y }}\n"})
    # The checker confirms a.j2 only, so b.j2 is not checked, and an earlier finding in it is not fixed (#503).
    fake = _FakeCommandRunner(stdout=_lines({"file": "a.j2", "checked": True}))
    result = jinja.JinjaRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(
        _context(tmp_path, target)
    )
    assert result.status is base.RunnerStatus.RAN and result.unchecked_paths == frozenset({"b.j2"})
    # No record at all means the checker checked nothing.
    silent = jinja.JinjaRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=_FakeCommandRunner("")).run(
        _context(tmp_path, target)
    )
    assert silent.status is base.RunnerStatus.FAILED


def test_a_template_with_a_syntax_error_and_no_record_of_its_end_was_read(tmp_path: Path) -> None:
    # The FreeMarker and Velocity parsers report a syntax error in place of their record of a checked template, as
    # their images showed on 29 December 2026. The finding proves the read, so the template is checked.
    target = tmp_path / "t"
    _write(target, {"a.j2": "{{ x }\n"})
    fake = _FakeCommandRunner(stdout=_lines({"file": "a.j2", "line": 1, "rule": "syntax", "name": "", "message": "m"}))
    result = jinja.JinjaRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(
        _context(tmp_path, target)
    )
    assert result.status is base.RunnerStatus.RAN and result.unchecked_paths == frozenset()
