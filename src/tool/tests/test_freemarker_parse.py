# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d094121c-e6c6-4872-a5eb-3d0581bba425
# Created: 2026

# COMPONENT: ForePassFreeMarkerParseTests
# PURPOSE: Tests the FreeMarker parse runner: the output format of each template, the request, and the results.
# RELATES: [[ForePassFreeMarkerParse]] [[ForePassFreeMarkerTemplateCheck]]
# FLOW: pytest -> planted targets -> FreeMarkerParseRunner with a fake container -> results
# SECURITY: Writes only under pytest's temporary folder. The canned lines have the shape of the real output of
#           forepass/freemarker:2.3.35.

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import freemarker_parse as fp
from forepass.runners.code_security import freemarker_template as ft

_LOCK = tool_lock.loads(
    '[tools.freemarker]\nversion = "2.3.35"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/freemarker:2.3.35"\n'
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
        self.request = (Path(inputs) / "freemarker-parse.txt").read_text(encoding="utf-8")
        return self._result


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _run(tmp_path: Path, root: Path, runner: _FakeCommandRunner, raw: dict | None = None) -> base.RunnerResult:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=root, layout=layout, scope=scan_scope.ScanScope())
    return fp.FreeMarkerParseRunner(_LOCK, Configuration(raw=raw or {}), runner).run(context)


def _headers(request: str) -> dict[str, str]:
    """Returns the formats of each template in a request file."""
    headers, position = {}, 0
    data = request.encode("utf-8")
    while position < len(data):
        end = data.index(b"\n", position)
        formats, length, path = data[position:end].decode("utf-8").split("\t", 2)
        headers[path] = formats
        position = end + 1 + int(length)
    return headers


def test_each_template_gets_the_output_format_of_its_application(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {
        "themes/acme/login/theme.properties": "parent=keycloak.v2\n",
        "themes/acme/login/login.ftl": "${kcSanitize(msg('a'))?no_esc}\n",
        "provider/src/main/resources/theme-resources/templates/page.ftl": "é ${x}\n",
        "app/templates/page.ftl": "${x}\n",
        "app/templates/page.ftlh": "${x}\n",
        "app/templates/feed.ftlx": "<a>${x}</a>\n",
    })
    runner = _FakeCommandRunner()
    _run(tmp_path, root, runner)
    assert _headers(runner.request) == {
        "themes/acme/login/login.ftl": "HTML",
        "provider/src/main/resources/theme-resources/templates/page.ftl": "HTML",
        "app/templates/page.ftl": "undefined,HTML",
        "app/templates/page.ftlh": "HTML",
        "app/templates/feed.ftlx": "XML",
    }
    named = _FakeCommandRunner()
    _run(tmp_path, root, named, {"freemarker_output_format": "XHTML"})
    assert _headers(named.request)["app/templates/page.ftl"] == "XHTML"
    assert _headers(named.request)["app/templates/page.ftlh"] == "HTML"


def test_a_theme_that_a_keycloak_themes_file_names_is_a_keycloak_theme(tmp_path: Path) -> None:
    root = tmp_path / "target"
    resources = "src/main/resources"
    _write(root, {
        f"{resources}/META-INF/keycloak-themes.json": json.dumps({"themes": [{"name": "base", "types": ["email"]}]}),
        f"{resources}/theme/base/email/html/a.ftl": "${x}\n",
        # A second folder of the same theme, with a theme.properties file, must not hide the first.
        "community/theme/base/email/theme.properties": "locales=en\n",
        "community/theme/base/email/html/b.ftl": "${x}\n",
    })
    runner = _FakeCommandRunner()
    _run(tmp_path, root, runner)
    assert set(_headers(runner.request).values()) == {"HTML"}


def test_syntax_errors_become_findings_and_the_request_is_deleted(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"app/a.ftl": "<#if x>\n", "app/b.ftl": "<p>${x?no_esc}</p>\n", "app/c.ftl": "ok\n"})
    stdout = "\n".join(json.dumps(line) for line in (
        {"rule": "syntax-error", "file": "app/a.ftl", "line": 1, "column": 8, "format": "HTML",
         "message": "Unexpected end of file reached. You have an unclosed #if."},
        {"checked": True, "file": "app/b.ftl", "format": "HTML"},
        {"checked": True, "file": "app/c.ftl", "format": "undefined"},
    ))
    runner = _FakeCommandRunner(stdout)
    result = _run(tmp_path, root, runner)
    assert result.status is base.RunnerStatus.RAN
    rows = result.sarif["runs"][0]["results"]
    assert [(row["ruleId"], row["level"], row["locations"][0]["physicalLocation"]["region"]["startLine"])
            for row in rows] == [(fp.RULE_SYNTAX, "error", 1)]
    assert "at column 8" in rows[0]["message"]["text"] and "unclosed #if" in rows[0]["message"]["text"]
    assert "parse only in a markup format" in result.message and "app/b.ftl" in result.message
    assert not list((tmp_path / "out").rglob("freemarker-parse.txt"))
    argv = runner.calls[0]
    assert "--network" in argv and "none" in argv and not any(item.endswith(":/scan:ro") for item in argv)


def test_the_request_carries_byte_lengths_of_utf8_text(tmp_path: Path) -> None:
    requests = [fp.Request("a.ftl", ("HTML",), "é\n"), fp.Request("b.ftl", ("undefined", "HTML"), "x")]
    assert fp.encode(requests).encode("utf-8") == "HTML\t3\ta.ftl\né\nundefined,HTML\t1\tb.ftl\nx".encode("utf-8")


def test_a_missing_image_is_a_skip_that_names_the_build_script(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"a.ftl": "x\n"})
    result = _run(tmp_path, root, _FakeCommandRunner(exit_code=125, stderr="Unable to find image"))
    assert result.status is base.RunnerStatus.SKIPPED and "containers/freemarker/build.sh" in result.message
    assert not list((tmp_path / "out").rglob("freemarker-parse.txt"))


def test_a_target_without_templates_is_skipped(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"a.txt": "x\n"})
    runner = _FakeCommandRunner()
    assert _run(tmp_path, root, runner).status is base.RunnerStatus.SKIPPED and not runner.calls


def test_the_setting_accepts_only_known_formats() -> None:
    assert Configuration(raw={}).freemarker_output_format() == "auto"
    assert Configuration(raw={"freemarker_output_format": "plainText"}).freemarker_output_format() == "plainText"
    with pytest.raises(ForePassError, match="freemarker_output_format"):
        Configuration(raw={"freemarker_output_format": "html"}).freemarker_output_format()


def test_the_syntax_error_is_row_t19_01() -> None:
    assert categories.CategoryMap().category_of(fp.TOOL_ID, fp.RULE_SYNTAX) == "19"


def test_the_pattern_check_reads_both_folders_of_one_theme(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {
        # One module, two resource folders, one jar: Keycloak's own source has this layout.
        "m/src/main/resources-community/theme/acme/login/theme.properties": "parent=base\n",
        "m/src/main/resources-community/theme/acme/login/messages/messages_en.properties": "one=One\n",
        "m/src/main/resources/META-INF/keycloak-themes.json": json.dumps(
            {"themes": [{"name": "acme", "types": ["login"]}]}
        ),
        "m/src/main/resources/theme/acme/login/messages/messages_en.properties": "two=Two\n",
        "m/src/main/resources/theme/acme/login/page.ftl": '${msg("one")} ${msg("two")} ${msg("three")}\n',
    })
    files = ft.walk(root, scan_scope.ScanScope())
    known = ft.build_context(root, scan_scope.ScanScope(), files, frozenset())
    page = "m/src/main/resources/theme/acme/login/page.ftl"
    assert ft.is_keycloak_template(page, known)
    keys = ft._keys_for(page, known)
    assert keys is not None and {"one", "two"} <= keys and "three" not in keys


def test_two_modules_with_one_theme_name_keep_their_own_keys(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {
        "one/src/main/resources/theme/acme/login/theme.properties": "parent=base\n",
        "one/src/main/resources/theme/acme/login/messages/messages_en.properties": "first=First\n",
        "one/src/main/resources/theme/acme/login/page.ftl": "x\n",
        "two/src/main/resources/theme/acme/login/theme.properties": "parent=base\n",
        "two/src/main/resources/theme/acme/login/messages/messages_en.properties": "second=Second\n",
        "two/src/main/resources/theme/acme/login/page.ftl": "x\n",
    })
    files = ft.walk(root, scan_scope.ScanScope())
    known = ft.build_context(root, scan_scope.ScanScope(), files, frozenset())
    one = ft._keys_for("one/src/main/resources/theme/acme/login/page.ftl", known)
    two = ft._keys_for("two/src/main/resources/theme/acme/login/page.ftl", known)
    assert one is not None and two is not None
    assert "first" in one and "second" not in one and "second" in two and "first" not in two


def test_a_path_with_a_newline_is_left_out_of_the_request(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _write(root, {"a.ftl": "x\n", "b\nc.ftl": "y\n"})
    runner = _FakeCommandRunner('{"checked": true, "file": "a.ftl", "format": "undefined"}\n')
    result = _run(tmp_path, root, runner)
    assert list(_headers(runner.request)) == ["a.ftl"]
    assert "read 2 template(s)" in result.message and "could not parse 1" in result.message
