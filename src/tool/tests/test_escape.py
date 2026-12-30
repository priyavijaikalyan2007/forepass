# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 4fc7ffd4-85b4-4065-9fa9-df640db0f6e4
# Created: 2026

# COMPONENT: ForePassEscapeTests
# PURPOSE: Puts hostile text in each field that a tool or a target controls, runs two full code runs, and checks that
#          each report and the terminal hold it only escaped (#524).
# RELATES: [[ForePassEscape]] [[ForePassReports]] [[ForePassCli]]
# FLOW: pytest -> a hostile Opengrep log, runner states, and settings -> run_code_track -> each file and the terminal
# SECURITY: Writes only under pytest's temporary folder. The hostile text is only text.

"""Canary tests of the escape of tool and target text in each output (#524)."""

import dataclasses
import datetime as dt
import importlib
import json
import re
import subprocess
import types
from pathlib import Path

import pytest

from forepass import cli
from forepass.core.errors import ForePassError
from forepass.reports import escape
from forepass.runners import base
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock

_REPO = Path(__file__).resolve().parents[3]
# Each Markdown construct that could add a link, an image, HTML, an entity, a code span, emphasis, a new cell, or a
# heading. GitHub also links a bare address, a "www." name, and an email address. Then a terminal escape, and a
# character that turns text around.
_LINK = "[l](https://e.example/x)"
_AUTO = "https://e.example/bare www.e.example a@e.example"
# The agent brief shows the first 200 characters of a message, so the hidden characters come first.
_HOSTILE = f"\x1b[31m\u202ex`y|z<b>{_LINK}![i](https://e.example/i.png)*~&#8238; {_AUTO} _em_\n# h"
# A rule and a path hold no control character, since the gate refuses one (#523). Each may hold a character that turns
# text around, since a file name can.
_RULE = f"r`|<b>{_LINK}!*~&\u202e"
# A path holds no "//", so its link has none. It can hold a "www." name and an email address.
_PATH = "src/we`ird|<b>[l](x) www.e.example a@e.example _em_\u202e.py"
# A second finding, which a suppression entry of the second run removes.
_GONE_RULE = "s`|<b>[s](https://e.example/s)"
_GONE_PATH = "src/gone|<b>![g](g.png).py"
# Opengrep names a file that it could not parse before a colon, so this path holds none.
_PARSED = "src/odd`|<b>[l](u)!.py"
_TOOL = "open`|<b>[t](x)_em_"
_MARKERS = ("\x1b", "\u202e")
# Each state of a check that a report names: incomplete with its files and units, waiting for a setting, disabled by
# a setting, and with nothing to check (#503).
_STATES = (
    {"status": base.RunnerStatus.FAILED, "unchecked_paths": frozenset({_PATH}), "unchecked_units": frozenset({_RULE})},
    {"status": base.RunnerStatus.SKIPPED, "optional": True},
    {"status": base.RunnerStatus.SKIPPED, "optional": True, "declined": True},
    {"status": base.RunnerStatus.SKIPPED, "no_input": True},
)
_SECTIONS = ("## Checks that did not complete", "## Checks that wait for a setting",
             "## Checks that your settings disable", "## Checks with nothing to check")


def _opengrep_log() -> str:
    def result(rule: str, path: str, line: int) -> dict:
        location = {"physicalLocation": {"artifactLocation": {"uri": f"/scan/{path}"}, "region": {"startLine": line}}}
        return {"ruleId": rule, "level": "error", "message": {"text": _HOSTILE}, "locations": [location]}

    note = {"level": "error", "message": {"text": f"Syntax error at line /scan/{_PARSED}:4:"}}
    results = [result(_RULE, _PATH, 2), result(_GONE_RULE, _GONE_PATH, 3)]
    run = {"tool": {"driver": {"name": "Opengrep"}}, "results": results,
           "invocations": [{"toolExecutionNotifications": [note]}]}
    return json.dumps({"version": "2.1.0", "runs": [run]})


def _patch_states(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Gives the first checks after Opengrep and TruffleHog each state of _STATES, with the hostile message."""
    original = code.run_runner
    patched: list[str] = []

    def run_runner(runner: base.Runner, context: base.RunnerContext, guard: object) -> base.RunnerResult:
        result = original(runner, context, guard)
        if result.tool_id in ("opengrep", "trufflehog"):
            return result
        if result.tool_id not in patched and len(patched) < len(_STATES):
            patched.append(result.tool_id)
        if result.tool_id not in patched:
            return result
        state = _STATES[patched.index(result.tool_id)]
        return dataclasses.replace(result, sarif=None, message=_HOSTILE, **state)

    monkeypatch.setattr(code, "run_runner", run_runner)
    return patched


def _outside_code(text: str) -> str:
    """Returns Markdown with each code span removed, since a code span shows its text and runs none of it."""
    # An escaped backtick, "\\`", is a plain backtick in CommonMark, so it opens no code span.
    return re.sub(r"(?<![\\`])(`+)(?!`)(?:(?!\1).)+?(?<!`)\1(?!`)", " ", text)


def _check_markdown(name: str, text: str) -> None:
    for hidden in _MARKERS:
        assert hidden not in text, name
    prose = _outside_code(text)
    for construct in ("<b>", "[l](", "![i](", "[s](", "![g](", "_em_"):
        assert construct not in prose, (name, construct)
    # An escaped ampersand, colon, or dot starts no entity and no link. An email address needs its "@" in its text.
    for pattern in (r"(?<!\\)&#8238;", r"(?<!\\)://e\.example", r"(?i)www\.e\.example", r"a@e\.example"):
        assert not re.search(pattern, prose), (name, pattern)
    assert not any(line.strip() == "# h" for line in text.splitlines()), name
    for table in re.findall(r"(?:^\|.*\|$\n?)+", text, re.MULTILINE):
        rows = table.strip().splitlines()
        widths = {len(re.findall(r"(?<!\\)\|", row)) for row in rows}
        assert len(widths) == 1, (name, rows)


def _rule_of(run_dir: Path, path: str) -> tuple[str, str]:
    """Returns the rule and the fingerprint of the finding at a path, as findings.sarif holds them."""
    findings = json.loads((run_dir / "findings.sarif").read_text(encoding="utf-8"))
    for result in findings["runs"][0]["results"]:
        if result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == path:
            return result["ruleId"], result["partialFingerprints"]["forepass/v1"]
    raise AssertionError(path)


def test_each_output_holds_hostile_text_only_escaped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    patched = _patch_states(monkeypatch)
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    reason = _HOSTILE.replace("\n", " ").replace(_MARKERS[0], "")
    # This entry matches nothing, and each of its fields holds hostile text.
    never = (f"[[suppressions]]\nrule = {json.dumps(_RULE)}\ntool = {json.dumps(_TOOL)}\n"
             f"version = {json.dumps(_TOOL)}\npaths = [{json.dumps(_PARSED)}]\n"
             f"message = {json.dumps('never matches ' + reason)}\n")
    (target / "forepass.toml").write_text(never, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=target, check=True)

    def run(minute: int):
        return code.run_code_track(
            target=str(target), output_root=str(tmp_path / "out"),
            command_runner=RoutingRunner({"trufflehog": "", "opengrep": _opengrep_log()}), lock=full_lock(),
            clock=lambda: dt.datetime(2026, 12, 30, 10, minute, tzinfo=dt.timezone.utc),
        )

    first = run(0)
    assert len(patched) == len(_STATES)
    rule, fingerprint = _rule_of(first.layout.run_dir, _PATH)
    gone, _ = _rule_of(first.layout.run_dir, _GONE_PATH)
    # The second run accepts the first finding with a hostile reason, and a new entry suppresses the second. It
    # compares with the first run in diff.md.
    (target / "forepass-risks.toml").write_text(
        f'[[risk]]\nfingerprint = "{fingerprint}"\nreason = {json.dumps(reason)}\nreview_date = 2027-03-01\n',
        encoding="utf-8",
    )
    (target / "forepass.toml").write_text(f"{never}\n[[suppressions]]\nrule = {json.dumps(gone)}\n", encoding="utf-8")
    # A folder of the target holds its own settings, so the folder's name is the source of its entries.
    nested = target / "src" / "n|<b>[n](u)_em_"
    nested.mkdir()
    (nested / "forepass.toml").write_text('[[suppressions]]\nrule = "nothing.matches"\n', encoding="utf-8")
    # diff.md names the tool of an earlier finding as the baseline file names it, and that file can come from anywhere.
    baseline = first.layout.run_dir / "findings.sarif"
    log = json.loads(baseline.read_text(encoding="utf-8"))
    log["runs"][0]["tool"]["driver"]["name"] = _TOOL
    baseline.write_text(json.dumps(log), encoding="utf-8")
    outcome = run(1)

    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "Accepted risks" in summary and escape.code(_GONE_PATH) in summary
    not_tested = first.layout.report_path("not_tested").read_text(encoding="utf-8")
    assert all(section in not_tested for section in _SECTIONS) and escape.code(_PATH) in not_tested
    diff = outcome.layout.report_path("diff").read_text(encoding="utf-8")
    assert "Suppressed since the baseline" in diff and "suppression entries" in diff.lower()
    opengrep = next(result for result in outcome.results if result.tool_id == "opengrep")
    # The runner's message names the file that Opengrep could not parse, so target text reaches the runner tables.
    assert opengrep.status is base.RunnerStatus.RAN and "odd`|<b>" in opengrep.message
    brief = first.layout.report_path("agent_brief").read_text(encoding="utf-8")
    assert f"## {escape.code(rule)} (1)" in brief and "Fix: " in brief

    written = sorted(path for run_dir in (first.layout.run_dir, outcome.layout.run_dir)
                     for path in run_dir.iterdir() if path.is_file())
    assert {path.suffix for path in written} >= {".md", ".html", ".json", ".sarif"}
    for path in written:
        if path.suffix == ".md":
            _check_markdown(path.name, path.read_text(encoding="utf-8"))
        elif path.suffix == ".html":
            text = path.read_text(encoding="utf-8")
            assert "<b>" not in text and not any(marker in text for marker in _MARKERS), path.name
        else:
            # JSON writes each character past ASCII as an escape, so no raw hidden character reaches the file.
            raw = path.read_bytes()
            json.loads(raw)
            assert not any(marker.encode() in raw for marker in _MARKERS), path.name
    cli._print_code_outcome(outcome)
    shown = capsys.readouterr()
    assert "?[31m" in shown.out and not any(marker in shown.out + shown.err for marker in _MARKERS)


def test_the_scan_scope_shows_each_path_and_message_only_escaped(tmp_path: Path) -> None:
    from forepass.reports import run_record, run_writer
    from forepass.runners.scan_scope import ScanScope

    scope = ScanScope(exclude_paths=(_PATH,), ignore_files=("src/i<b>[l](u)/.forepassignore",),
                      pattern_message=_HOSTILE, message=_HOSTILE)
    inputs = run_record.RunInputs(started_at=dt.datetime(2026, 12, 30, tzinfo=dt.timezone.utc), target_path=tmp_path,
                                  lock=full_lock(), scope=scope, run_slice={"paths": (_PATH,), "classes": (_RULE,)},
                                  unread_settings=(_RULE,))
    lines = run_writer._scope_lines(inputs)
    _check_markdown("scan scope", "\n".join(lines))
    assert sum(escape.code(_PATH) in line for line in lines) == 2


@pytest.mark.parametrize(("module", "function", "argv"), [
    ("forepass.tracks.code", "run_code_track", ["code", "t"]),
    ("forepass.tracks.mutate", "run_mutate_track", ["mutate", "t"]),
    ("forepass.tracks.fuzz", "run_fuzz_track", ["fuzz", "t"]),
    ("forepass.tracks.tools_check", "run_tools_check", ["tools", "check"]),
    ("forepass.tracks.test_vm_init", "run_init", ["init"]),
    ("forepass.reports.diff_command", "run_diff", ["diff", "a", "b"]),
])
def test_each_command_shows_its_error_with_no_control_character(
    module: str, function: str, argv: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise ForePassError(_HOSTILE)

    monkeypatch.setattr(importlib.import_module(module), function, fail)
    assert cli.main(argv) == 1
    err = capsys.readouterr().err
    assert "?[31m" in err and not any(marker in err for marker in _MARKERS)


def test_each_line_that_a_command_prints_has_no_control_character(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from forepass.reports import diff_command
    from forepass.tracks import test_vm_init, tools_check

    def init(**kwargs: object) -> str:
        kwargs["progress"](_HOSTILE)
        return _HOSTILE

    monkeypatch.setattr(test_vm_init, "run_init", init)
    monkeypatch.setattr(tools_check, "run_tools_check", lambda **kwargs: types.SimpleNamespace(
        report=_HOSTILE, written=[Path(f"w{_MARKERS[1]}")], exit_code=0))
    monkeypatch.setattr(diff_command, "run_diff", lambda **kwargs: types.SimpleNamespace(
        out_dir=Path(_HOSTILE), counts=lambda: dict.fromkeys(("new", "updated", "fixed", "unchanged"), 0)))
    result = base.RunnerResult(tool_id="made-up", status=base.RunnerStatus.FAILED, sarif=None, message="m")
    calls = {
        "init": lambda: cli.main(["init"]),
        "tools check": lambda: cli.main(["tools", "check"]),
        "tools action": lambda: cli.main(["tools", _HOSTILE]),
        "diff": lambda: cli.main(["diff", "a", "b"]),
        "progress": lambda: cli._print_progress(_HOSTILE),
        "run folder": lambda: cli._print_code_outcome(types.SimpleNamespace(
            layout=types.SimpleNamespace(run_dir=Path(_HOSTILE)), results=[result], exit_code=0)),
        "runner message": lambda: cli._print_code_outcome(types.SimpleNamespace(
            layout=types.SimpleNamespace(run_dir=Path("out")), results=[dataclasses.replace(result, message=_HOSTILE)],
            exit_code=0)),
    }
    for name, call in calls.items():
        call()
        shown = capsys.readouterr()
        assert not any(marker in shown.out + shown.err for marker in _MARKERS), name
    # Each written path shows its hidden character as a question mark.
    monkeypatch.setattr(tools_check, "run_tools_check", lambda **kwargs: types.SimpleNamespace(
        report="r\n", written=[Path(f"w{_MARKERS[1]}")], exit_code=0))
    cli.main(["tools", "check"])
    assert "Wrote w?" in capsys.readouterr().err


@pytest.mark.parametrize(("value", "shown"), [
    ("a|b", "a\\|b"),
    ("<b>", "\\<b\\>"),
    ("[l](u)", "\\[l\\](u)"),
    ("&#8238;", "\\&#8238;"),
    ("_em_", "\\_em\\_"),
    ("see https://e.example", "see https\\://e.example"),
    ("WWW.e.example", "WWW\\.e.example"),
    ("a@e.example and @scope/name", "a`@`e.example and @scope/name"),
    # An escaped "_" next to a name still let GitHub link it, so an "@" after any character splits.
    ("x _www.e.example a@_b.example", "x \\_www\\.e.example a`@`\\_b.example"),
    ("(www.e.example) awww.e.example", "(www\\.e.example) awww.e.example"),
    ("a\nb\u202ec\td\u2028e", "a b?c d e"),
])
def test_text_escapes_each_special_character(value: str, shown: str) -> None:
    assert escape.text(value) == shown


@pytest.mark.parametrize(("value", "shown"), [
    ("plain", "`plain`"),
    ("a`b", "``a`b``"),
    ("`edge`", "`` `edge` ``"),
    ("a|b", "`a\\|b`"),
    ("a\nb", "`a b`"),
])
def test_a_code_span_cannot_be_closed_by_its_text(value: str, shown: str) -> None:
    assert escape.code(value) == shown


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
