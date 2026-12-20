# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: c7435435-4164-48dd-a985-060407e325ce
# Created: 2026

# COMPONENT: ForePassVelocityParseTests
# PURPOSE: Tests the Velocity parse runner: the request, the custom directives, the settings, and the results.
# RELATES: [[ForePassVelocityParse]] [[ForePassVelocityTemplateCheck]]
# FLOW: pytest -> planted targets -> VelocityParseRunner with a fake container -> results
# SECURITY: Writes only under pytest's temporary folder. The canned lines have the shape of the real output of
#           forepass/velocity:2.5.

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import velocity_parse as vp
from forepass.runners.code_security import velocity_template as vt

_LOCK = tool_lock.loads(
    '[tools.velocity]\nversion = "2.5"\ndigest = "self-built"\nlicense_class = "A"\nsource = "forepass/velocity:2.5"\n'
)
_DIRECTIVE = (
    "import org.apache.velocity.runtime.directive.Directive;\n"
    "public class {cls} extends Directive {{\n"
    '  public String getName() {{ return "{name}"; }}\n'
    "  public int getType() {{ return {kind}; }}\n"
    "}}\n"
)


class _FakeCommandRunner:
    """Records the request file, which the runner deletes after the run, and returns canned lines."""

    def __init__(self, stdout: str = "", exit_code: int = 0, stderr: str = "") -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self.calls: list[list[str]] = []
        self.request = ""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        inputs = next(item.split(":")[0] for item in args if item.endswith(":/forepass-inputs:ro"))
        self.request = (Path(inputs) / "velocity-parse.txt").read_text(encoding="utf-8")
        return self._result

    def stubs(self) -> list[str]:
        """Returns the directive arguments after the request path."""
        args = self.calls[0]
        return args[args.index("/forepass-inputs/velocity-parse.txt") + 1:]


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _run(tmp_path: Path, root: Path, runner: _FakeCommandRunner, raw: dict | None = None) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=root, layout=layout, scope=scan_scope.ScanScope())
    return vp.VelocityParseRunner(_LOCK, Configuration(raw=raw or {}), runner).run(context)


def _paths(request: str) -> dict[str, str]:
    """Returns the text of each template in a request file."""
    texts, position = {}, 0
    data = request.encode("utf-8")
    while position < len(data):
        end = data.index(b"\n", position)
        _, length, path = data[position:end].decode("utf-8").split("\t", 2)
        texts[path] = data[end + 1:end + 1 + int(length)].decode("utf-8")
        position = end + 1 + int(length)
    return texts


def _results(result: base.RunnerResult) -> list[tuple[str, str, int, str]]:
    return [
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"], item["level"])
        for item in result.sarif["runs"][0]["results"]
    ]


def test_a_syntax_error_is_an_error_and_the_request_is_deleted(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"a.vm": "é ${x}\n", "b.vtl": "#if($a)\n", "notes.txt": "#if(\n"})
    lines = [
        {"checked": True, "file": "a.vm"},
        {"rule": "syntax-error", "file": "b.vtl", "line": 2, "column": 1, "message": 'Encountered "<EOF>"'},
    ]
    runner = _FakeCommandRunner("\n".join(json.dumps(line) for line in lines))
    result = _run(tmp_path, root, runner)
    assert result.status is base.RunnerStatus.RAN, result.message
    assert _paths(runner.request) == {"a.vm": "é ${x}\n", "b.vtl": "#if($a)\n"}
    assert _results(result) == [(vp.RULE_SYNTAX, "b.vtl", 2, "error")]
    assert "parsed 1 and reported 1 syntax error" in result.message
    assert not list((tmp_path / "out").rglob("velocity-parse.txt"))
    for argument in ("--network", "none", "--read-only"):
        assert argument in runner.calls[0]


def test_the_custom_directives_of_the_java_code_become_stubs(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {
        "t.vm": "#traverse($x)$y#end\n",
        "src/Traverse.java": _DIRECTIVE.format(cls="Traverse", name="traverse", kind="BLOCK"),
        "src/Esc.java": _DIRECTIVE.format(cls="Esc", name="escape", kind="DirectiveConstants.LINE"),
        "src/Odd.java": _DIRECTIVE.format(cls="Odd", name="odd", kind="TYPE"),
        # Velocity's own source defines the built-in directives in Java, and they keep Velocity's class.
        "src/Foreach.java": _DIRECTIVE.format(cls="Foreach", name="foreach", kind="BLOCK"),
    })
    runner = _FakeCommandRunner(json.dumps({"checked": True, "file": "t.vm"}))
    result = _run(tmp_path, root, runner, {"velocity_block_directives": ["fromJar"]})
    assert runner.stubs() == ["escape:LINE", "fromJar:BLOCK", "odd:LINE", "traverse:BLOCK"]
    assert "registered 4 custom directive(s)" in result.message
    assert "could not read the type of 1 directive(s)" in result.message and "odd" in result.message


def test_an_end_error_names_the_block_directive_setting(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"t.vm": "#wrap()\nx\n#end\n"})
    line = {"rule": "syntax-error", "file": "t.vm", "line": 3, "column": 1, "message": 'Encountered "#end" at t.vm'}
    result = _run(tmp_path, root, _FakeCommandRunner(json.dumps(line)))
    text = result.sarif["runs"][0]["results"][0]["message"]["text"]
    assert "velocity_block_directives" in text and "column 1" in text


def test_a_placeholder_error_names_the_substituted_setting_and_the_setting_makes_it_a_note(tmp_path: Path) -> None:
    root = tmp_path / "target"
    template = "#foreach ($u in $ctx.result.data.${UsersTable})\n#end\n"
    _write(root, {"mapping-templates/a.vtl": template, "plain/b.vtl": template})
    lines = "\n".join(
        json.dumps({"rule": "syntax-error", "file": name, "line": 1, "column": 34, "message": "Lexical error at"})
        for name in ("mapping-templates/a.vtl", "plain/b.vtl")
    )
    result = _run(tmp_path, root, _FakeCommandRunner(lines))
    assert [row[3] for row in _results(result)] == ["error", "error"]
    assert "velocity_substituted_templates" in result.sarif["runs"][0]["results"][0]["message"]["text"]
    raw = {"velocity_substituted_templates": ["mapping-templates/**"]}
    result = _run(tmp_path, root, _FakeCommandRunner(lines), raw)
    assert _results(result) == [
        (vp.RULE_SYNTAX, "mapping-templates/a.vtl", 1, "note"),
        (vp.RULE_SYNTAX, "plain/b.vtl", 1, "error"),
    ]


def test_the_placeholder_hint_needs_a_lexical_error_after_a_dot(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"a.vm": "${name} #if(\n", "b.vm": "$a.${B} #if(\n"})
    lines = "\n".join(
        json.dumps({"rule": "syntax-error", "file": name, "line": 1, "column": 9, "message": 'Encountered "<EOF>"'})
        for name in ("a.vm", "b.vm")
    )
    result = _run(tmp_path, root, _FakeCommandRunner(lines))
    assert not any("velocity_substituted_templates" in row["message"]["text"]
                   for row in result.sarif["runs"][0]["results"])


def test_skipped_unread_and_newline_paths_are_named(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"a.vm": "x\n", "deep.vm": "#if($a)" * 3})
    (root / "latin.vm").write_bytes(b"caf\xe9\n")
    (root / "line\nbreak.vm").write_text("x\n", encoding="utf-8")
    lines = [{"checked": True, "file": "a.vm"}, {"skipped": "nested too deeply", "file": "deep.vm"}]
    runner = _FakeCommandRunner("\n".join(json.dumps(line) for line in lines))
    result = _run(tmp_path, root, runner)
    assert set(_paths(runner.request)) == {"a.vm", "deep.vm"}
    assert "could not parse 3 template(s)" in result.message
    assert "'deep.vm'" in result.message and "'latin.vm'" in result.message


def test_a_missing_image_or_no_template_skips(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"README.md": "# x\n"})
    assert _run(tmp_path, root, _FakeCommandRunner()).status is base.RunnerStatus.SKIPPED
    _write(root, {"a.vm": "x\n"})
    missing = _FakeCommandRunner(exit_code=125, stderr="Unable to find image 'forepass/velocity:2.5' locally")
    result = _run(tmp_path, root, missing)
    assert result.status is base.RunnerStatus.SKIPPED and "containers/velocity/build.sh" in result.message
    failed = _run(tmp_path, root, _FakeCommandRunner(exit_code=1, stderr="boom"))
    assert failed.status is base.RunnerStatus.FAILED


def test_the_settings_are_checked() -> None:
    with pytest.raises(ForePassError, match="velocity_block_directives"):
        Configuration(raw={"velocity_block_directives": ["has space"]}).velocity_block_directives()
    with pytest.raises(ForePassError, match="velocity_substituted_templates"):
        Configuration(raw={"velocity_substituted_templates": ["/abs/**"]}).velocity_substituted_templates()
    assert Configuration(raw={}).velocity_substituted_templates() == ()


def test_the_scanner_knows_the_block_directives_of_the_setting(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"t.vm": "#fromJar($x)y#end\n"})
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=root, layout=layout, scope=scan_scope.ScanScope())
    plain = vt.VelocityTemplateRunner(Configuration(raw={})).run(context)
    known = vt.VelocityTemplateRunner(Configuration(raw={"velocity_block_directives": ["fromJar"]})).run(context)
    assert [row["ruleId"] for row in plain.sarif["runs"][0]["results"]] == [vt.RULE_PREFIX + "undefined-macro"]
    assert known.sarif["runs"][0]["results"] == []


def test_the_syntax_error_is_category_19() -> None:
    assert categories.CategoryMap().category_of(vp.TOOL_ID, vp.RULE_SYNTAX) == "19"
