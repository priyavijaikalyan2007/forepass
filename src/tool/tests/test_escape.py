# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4fc7ffd4-85b4-4065-9fa9-df640db0f6e4
# Created: 2026

# COMPONENT: ForePassEscapeTests
# PURPOSE: Puts hostile text in each field that a tool or a target controls, runs a full code run, and checks that
#          each report and the terminal hold it only escaped (#524).
# RELATES: [[ForePassEscape]] [[ForePassReports]] [[ForePassCli]]
# FLOW: pytest -> a hostile Opengrep log and settings -> run_code_track -> each written file and the terminal
# SECURITY: Writes only under pytest's temporary folder. The hostile text is only text.

"""Canary tests of the escape of tool and target text in each output (#524)."""

import datetime as dt
import json
import re
import subprocess
import types
from pathlib import Path

import pytest

from forepass import cli
from forepass.reports import escape
from forepass.runners import base
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock

_REPO = Path(__file__).resolve().parents[3]
# A link and an image that a viewer would load, raw HTML, a bar that splits a table, a code span, a terminal escape,
# a character that turns text around, and a new line that starts a heading.
_LINK = "[l](https://e.example/x)"
_HOSTILE = f"x`y|z<b>{_LINK}![i](https://e.example/i.png)*~&#8238;\x1b[31m\u202e\n# h"
# A rule and a path hold no control character, since the gate refuses one (#523). Each may hold a character that turns
# text around, since a file name can.
_RULE = f"r`|<b>{_LINK}!*~&\u202e"
_PATH = f"src/we`ird|<b>{_LINK}\u202e.py"
# Opengrep names a file that it could not parse before a colon, so this path holds none.
_PARSED = "src/odd`|<b>[l](u)!.py"


def _opengrep_log() -> str:
    location = {"physicalLocation": {"artifactLocation": {"uri": f"/scan/{_PATH}"}, "region": {"startLine": 2}}}
    note = {"level": "error", "message": {"text": f"Syntax error at line /scan/{_PARSED}:4:"}}
    result = {"ruleId": _RULE, "level": "error", "message": {"text": _HOSTILE}, "locations": [location]}
    run = {"tool": {"driver": {"name": "Opengrep"}}, "results": [result],
           "invocations": [{"toolExecutionNotifications": [note]}]}
    return json.dumps({"version": "2.1.0", "runs": [run]})


def _outside_code(text: str) -> str:
    """Returns Markdown with each code span removed, since a code span shows its text and runs none of it."""
    # An escaped backtick, "\\`", is a plain backtick in CommonMark, so it opens no code span.
    return re.sub(r"(?<![\\`])(`+)(?!`)(?:(?!\1).)+?(?<!`)\1(?!`)", " ", text)


def _check_markdown(name: str, text: str) -> None:
    for hidden in ("\x1b", "\u202e"):
        assert hidden not in text, name
    prose = _outside_code(text)
    assert "<b>" not in prose and "[l](" not in prose and "![i](" not in prose, name
    # An escaped ampersand, "\\&", starts no entity.
    assert not re.search(r"(?<!\\)&#8238;", prose), name
    assert not any(line.strip() == "# h" for line in text.splitlines()), name
    for table in re.findall(r"(?:^\|.*\|$\n?)+", text, re.MULTILINE):
        rows = table.strip().splitlines()
        widths = {len(re.findall(r"(?<!\\)\|", row)) for row in rows}
        assert len(widths) == 1, (name, rows)


def test_each_output_holds_hostile_text_only_escaped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    reason = _HOSTILE.replace("\n", " ").replace("\x1b", "")
    (target / "forepass.toml").write_text(
        f"[[suppressions]]\nrule = {json.dumps(_RULE)}\nmessage = {json.dumps('never matches ' + reason)}\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=target, check=True)

    def run(minute: int):
        return code.run_code_track(
            target=str(target), output_root=str(tmp_path / "out"),
            command_runner=RoutingRunner({"trufflehog": "", "opengrep": _opengrep_log()}), lock=full_lock(),
            clock=lambda: dt.datetime(2026, 12, 30, 10, minute, tzinfo=dt.timezone.utc),
        )

    # The second run accepts the finding with a hostile reason, and compares with the first run in diff.md.
    first = run(0)
    findings = json.loads(first.layout.report_path("findings").read_text(encoding="utf-8"))
    fingerprint = findings["runs"][0]["results"][0]["partialFingerprints"]["forepass/v1"]
    (target / "forepass-risks.toml").write_text(
        f'[[risk]]\nfingerprint = "{fingerprint}"\nreason = {json.dumps(reason)}\nreview_date = 2027-03-01\n',
        encoding="utf-8",
    )
    outcome = run(1)
    assert "Accepted risks" in outcome.layout.report_path("summary").read_text(encoding="utf-8")
    opengrep = next(result for result in outcome.results if result.tool_id == "opengrep")
    # The runner's message names the file that Opengrep could not parse, so target text reaches the runner tables.
    assert opengrep.status is base.RunnerStatus.RAN and "odd`|<b>" in opengrep.message
    written = sorted(path for run_dir in (first.layout.run_dir, outcome.layout.run_dir)
                     for path in run_dir.iterdir() if path.is_file())
    assert {path.suffix for path in written} >= {".md", ".html", ".json", ".sarif"}
    for path in written:
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".md":
            _check_markdown(path.name, text)
        elif path.suffix == ".html":
            assert "<b>" not in text and "\x1b" not in text and "\u202e" not in text, path.name
        else:
            json.loads(text)
    # The first run's brief lists the finding. The second run accepted it, so its brief does not.
    brief = first.layout.report_path("agent_brief").read_text(encoding="utf-8")
    assert escape.text(_RULE) in brief and "x`y" not in _outside_code(brief)
    cli._print_code_outcome(outcome)
    shown = capsys.readouterr()
    assert "\x1b" not in shown.out + shown.err and "\u202e" not in shown.out + shown.err


def test_the_terminal_shows_a_runner_message_with_no_control_character(capsys: pytest.CaptureFixture[str]) -> None:
    result = base.RunnerResult(tool_id="made-up", status=base.RunnerStatus.FAILED, sarif=None, message=_HOSTILE)
    outcome = types.SimpleNamespace(layout=types.SimpleNamespace(run_dir=Path("out")), results=[result], exit_code=0)
    cli._print_code_outcome(outcome)
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\u202e" not in out and "?[31m" in out


@pytest.mark.parametrize(("value", "shown"), [
    ("a|b", "a\\|b"),
    ("<b>", "\\<b\\>"),
    ("[l](u)", "\\[l\\](u)"),
    ("&#8238;", "\\&#8238;"),
    ("a\nb\u202ec", "a?b?c"),
])
def test_text_escapes_each_special_character(value: str, shown: str) -> None:
    assert escape.text(value) == shown


@pytest.mark.parametrize(("value", "shown"), [
    ("plain", "`plain`"),
    ("a`b", "``a`b``"),
    ("`edge`", "`` `edge` ``"),
    ("a|b", "`a\\|b`"),
])
def test_a_code_span_cannot_be_closed_by_its_text(value: str, shown: str) -> None:
    assert escape.code(value) == shown


@pytest.mark.parametrize(("url", "shown"), [
    ("https://docs.pmd-code.org/rule", "<https://docs.pmd-code.org/rule>"),
    ("https://e.example/a>b", "`https://e.example/a>b`"),
    ("javascript:alert(1)", "`javascript:alert(1)`"),
])
def test_a_link_is_an_autolink_only_for_a_plain_https_address(url: str, shown: str) -> None:
    assert escape.link(url) == shown


def test_no_tracked_file_holds_a_hidden_or_control_character() -> None:
    # A character that turns text around, or hides it, makes code read as something else (#524).
    hidden = re.compile("[\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=_REPO, check=True, capture_output=True).stdout
    found = []
    for name in listed.decode("utf-8").split("\0"):
        path = _REPO / name
        if not name or not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        found += [f"{name}:{number}" for number, line in enumerate(text.split("\n"), 1) if hidden.search(line)]
    assert found == []
