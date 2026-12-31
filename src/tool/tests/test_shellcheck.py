# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 74a91a84-cf0e-4081-9b8b-e1f65989d357
# Created: 2026

# COMPONENT: ForePassShellCheckTests
# PURPOSE: Verifies the ShellCheck runner, its converter, and its directive stripping.
# RELATES: [[ForePassShellCheckRunner]] [[ForePassShellCheckConverter]]
# FLOW: pytest -> ShellCheckRunner.run with a fake command runner -> RunnerResult

"""Tests for the ShellCheck runner and its converter.

The canned output is the real ShellCheck 0.12.0 json1 output for a planted
sample: an object whose "comments" list holds one record per check, with a
numeric code. A syntax error that stops the parser gives the code 1072.
"""

import json
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import shellcheck, shellcheck_json


def _record(code: int, file: str, line: int, level: str = "warning", message: str = "m") -> dict:
    return {
        "file": file,
        "line": line,
        "endLine": line,
        "column": 1,
        "endColumn": 2,
        "level": level,
        "code": code,
        "message": message,
        "fix": None,
    }


_CANNED_OUTPUT = json.dumps(
    {
        "comments": [
            _record(2050, "/work/src/scripts/logic.sh", 4, message="This expression is constant."),
            _record(2159, "/work/src/scripts/logic.sh", 7, "error", "[ 0 ] is true. Use 'false' instead."),
            _record(2164, "/work/src/deploy", 4, message="Use 'cd ... || exit' in case cd fails."),
            _record(1073, "/work/src/broken.bash", 2, "error", "Couldn't parse this then clause."),
            _record(1072, "/work/src/broken.bash", 3, "error", "Expected a command."),
            _record(2086, "/work/src/deploy", 5, "info", "Double quote to prevent globbing."),
        ]
    }
)

_LOCK = tool_lock.loads(
    '[tools.shellcheck]\nversion = "0.12.0"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/shellcheck:0.12.0"\n'
)


class _FakeCommandRunner:
    """Records the command and the scratch files, which the runner removes after the scan."""

    def __init__(self, result: process.CommandResult | None = None, raises: Exception | None = None) -> None:
        self._result = result or process.CommandResult(exit_code=0, stdout='{"comments":[]}', stderr="")
        self._raises = raises
        self.argv: list[str] = []
        self.listing: list[str] = []
        self.copies: dict[str, str] = {}

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.argv = list(args)
        workdir = Path(next(part for part in args if part.endswith(":/work:ro")).rsplit(":/work:ro", 1)[0])
        self.listing = (workdir / "files.txt").read_text(encoding="utf-8").splitlines()
        self.copies = {
            path.relative_to(workdir / "src").as_posix(): path.read_text(encoding="utf-8")
            for path in (workdir / "src").rglob("*")
            if path.is_file()
        }
        if self._raises is not None:
            raise self._raises
        return self._result


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "scripts").mkdir(parents=True)
    (target / "scripts" / "logic.sh").write_text("#!/bin/bash\nif [ a = b ]; then :; fi\n", encoding="utf-8")
    (target / "deploy").write_text("#!/usr/bin/env -S bash -e\necho hi\n", encoding="utf-8")
    (target / "notes").write_text("no shebang here\n", encoding="utf-8")
    (target / "suppressed.sh").write_text(
        "#!/bin/sh\n# shellcheck shell=sh disable=SC2050 # a reason\n[ a = b ]\n", encoding="utf-8"
    )
    return target


def _context(target: Path, tmp_path: Path, mode: str = "always",
             scope: scan_scope.ScanScope | None = None) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(
        target_path=target, layout=layout, inline_suppressions=mode, scope=scope or scan_scope.ScanScope()
    )


def _runner(command_runner: _FakeCommandRunner) -> shellcheck.ShellCheckRunner:
    return shellcheck.ShellCheckRunner(
        lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=command_runner
    )


def test_converter_prefixes_each_code_and_strips_the_mount() -> None:
    findings = shellcheck_json.to_findings(_CANNED_OUTPUT, mount_prefix="/work/src")
    assert [(f.rule_id, f.uri, f.start_line, f.level) for f in findings] == [
        ("shellcheck.SC2050", "scripts/logic.sh", 4, "warning"),
        ("shellcheck.SC2159", "scripts/logic.sh", 7, "error"),
        ("shellcheck.SC2164", "deploy", 4, "warning"),
        ("shellcheck.SC1073", "broken.bash", 2, "error"),
        ("shellcheck.SC1072", "broken.bash", 3, "error"),
    ]


@pytest.mark.parametrize(("notes", "level"), [(frozenset({"6", "8"}), "note"), (frozenset({"8"}), "warning")])
def test_an_unused_variable_is_a_note_unless_the_setting_leaves_out_category_6(notes: frozenset, level: str) -> None:
    stdout = json.dumps({"comments": [_record(2034, "/work/src/a.sh", 3, message="x appears unused.")]})
    findings = shellcheck_json.to_findings(
        stdout,
        mount_prefix="/work/src",
        category_of=lambda rule_id: categories.CategoryMap().category_of("shellcheck", rule_id),
        note_categories=notes,
    )
    assert [f.level for f in findings] == [level]


def test_a_file_where_the_parser_stopped_is_counted() -> None:
    assert shellcheck_json.unparsed_files(_CANNED_OUTPUT) == 1
    assert shellcheck_json.unparsed_paths(_CANNED_OUTPUT, "/work/src") == frozenset({"broken.bash"})


@pytest.mark.parametrize("stdout", ["", "not json", "[]", '{"comments": 3}', '{"comments": [1, {"code": true}]}'])
def test_malformed_output_gives_no_findings(stdout: str) -> None:
    assert shellcheck_json.to_findings(stdout, mount_prefix="/work/src") == []


def test_the_walk_finds_scripts_by_ending_and_by_shebang(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / "node_modules" / "x").mkdir(parents=True)
    (target / "node_modules" / "x" / "hidden.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (target / "tool.zsh").write_text("#!/usr/bin/env zsh\necho hi\n", encoding="utf-8")
    (target / "test.bats").write_text("@test 'x' { true; }\n", encoding="utf-8")
    scripts, unsupported = shellcheck.shell_files(target, scan_scope.ScanScope())
    assert scripts == ["deploy", "suppressed.sh", "test.bats", "scripts/logic.sh"]
    assert unsupported == 1


def test_the_walk_honors_the_scan_scope(tmp_path: Path) -> None:
    target = _target(tmp_path)
    scope = scan_scope.ScanScope(exclude_paths=("scripts",))
    scripts, _ = shellcheck.shell_files(target, scope)
    assert "scripts/logic.sh" not in scripts


def test_run_converts_output_to_sarif_and_removes_the_scratch(tmp_path: Path) -> None:
    target = _target(tmp_path)
    fake = _FakeCommandRunner(process.CommandResult(exit_code=1, stdout=_CANNED_OUTPUT, stderr=""))
    context = _context(target, tmp_path)
    result = _runner(fake).run(context)
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 5
    assert "checked 3 script(s)" in result.message
    assert "syntax error in 1 script(s)" in result.message
    assert not (context.layout.run_dir / "scratch").exists()


def test_run_keeps_shellcheck_offline_and_away_from_the_target_settings(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(_target(tmp_path), tmp_path))
    argv = fake.argv
    tool_args = argv[argv.index("forepass/shellcheck:0.12.0") + 1:]
    assert tool_args == ["--format=json1", "--severity=warning", "--files-from=/work/files.txt"]
    assert argv[argv.index("--network") + 1] == "none"
    assert fake.listing == ["/work/src/deploy", "/work/src/suppressed.sh", "/work/src/scripts/logic.sh"]


def test_each_rc_file_reaches_shellcheck_with_only_the_kept_settings(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / ".shellcheckrc").write_text("shell=bash\ndisable=SC2086\nenable=quote-safe-variables\n", encoding="utf-8")
    (target / "scripts" / "shellcheckrc").write_text("disable=SC2050\n", encoding="utf-8")
    (target / "unrelated").mkdir()
    (target / "unrelated" / ".shellcheckrc").write_text("shell=dash\n", encoding="utf-8")
    fake = _FakeCommandRunner()
    result = _runner(fake).run(_context(target, tmp_path))
    assert fake.copies[".shellcheckrc"] == "shell=bash\nenable=quote-safe-variables\n"
    # The nearer rc file still stops the search, as in ShellCheck, but hides nothing.
    assert fake.copies["scripts/shellcheckrc"] == ""
    assert "unrelated/.shellcheckrc" not in fake.copies
    assert "used the settings of .shellcheckrc that hide no finding" in result.message


def test_the_default_mode_keeps_the_disable_comments(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert "disable=SC2050" in fake.copies["suppressed.sh"]


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_removes_the_disable_comments_from_the_copy(tmp_path: Path, mode: str) -> None:
    target = _target(tmp_path)
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(target, tmp_path, mode))
    assert fake.copies["suppressed.sh"] == "#!/bin/sh\n# shellcheck shell=sh # a reason\n[ a = b ]\n"
    assert "disable=" in (target / "suppressed.sh").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("# shellcheck disable=SC2086", "#"),
        ("# shellcheck disable=SC2159 # a feature flag", "# # a feature flag"),
        ("echo hi # shellcheck disable=all", "echo hi #"),
        ("# shellcheck disable=SC1091 source=lib.sh", "# shellcheck source=lib.sh"),
        ("# shellcheck source=lib.sh", "# shellcheck source=lib.sh"),
        ("echo '# not a directive'", "echo '# not a directive'"),
    ],
)
def test_strip_disables_keeps_the_other_keys_and_the_line(line: str, expected: str) -> None:
    assert shellcheck.strip_disables(f"a\n{line}\nb") == f"a\n{expected}\nb"


def test_a_target_with_no_script_is_a_skip(tmp_path: Path) -> None:
    target = tmp_path / "empty"
    target.mkdir()
    (target / "z").write_text("#!/bin/zsh\n", encoding="utf-8")
    result = _runner(_FakeCommandRunner()).run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "no shell script" in result.message and "zsh" in result.message
    assert result.no_input


def test_a_script_over_2_mb_is_counted_and_not_checked(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / "big.sh").write_text("#!/bin/sh\n" + "#" * (2 * 1024 * 1024), encoding="utf-8")
    fake = _FakeCommandRunner()
    result = _runner(fake).run(_context(target, tmp_path))
    assert "/work/src/big.sh" not in fake.listing
    assert "1 script(s) are larger than 2 MB" in result.message


def test_a_missing_image_is_a_skip_with_a_build_hint(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(
        process.CommandResult(exit_code=125, stdout="", stderr="Unable to find image 'forepass/shellcheck:0.12.0'")
    )
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/shellcheck/build.sh" in result.message


@pytest.mark.parametrize("exit_code", [3, 4])
def test_a_bad_option_exit_is_a_failure(tmp_path: Path, exit_code: int) -> None:
    fake = _FakeCommandRunner(process.CommandResult(exit_code=exit_code, stdout="", stderr="unknown flag"))
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "unknown flag" not in result.message and "exited with status" in result.message


def test_a_missing_runtime_is_a_skip(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(raises=process.CommandNotFoundError("docker"))
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED


def test_each_logic_code_is_a_shellcheck_code_and_counted() -> None:
    assert len(categories.SHELLCHECK_LOGIC_RULES) == 197
    assert all(re.fullmatch(r"SC[123][0-9]{3}", code) for code in categories.SHELLCHECK_LOGIC_RULES)


@pytest.mark.parametrize(
    ("rule", "category"),
    [
        ("shellcheck.SC2050", "19"),
        ("shellcheck.SC2252", "19"),
        ("shellcheck.SC2337", "19"),
        ("shellcheck.SC1037", "19"),
        ("shellcheck.SC2034", "6"),
        ("shellcheck.SC2315", "10"),
        ("shellcheck.SC2164", "2"),
        ("shellcheck.SC3010", "2"),
    ],
)
def test_each_code_maps_to_its_row(rule: str, category: str) -> None:
    assert categories.CategoryMap().category_of("shellcheck", rule) == category


def test_the_image_pins_the_locked_version() -> None:
    root = Path(__file__).resolve().parents[3]
    dockerfile = (root / "containers" / "shellcheck" / "Dockerfile").read_text(encoding="utf-8")
    lock = tool_lock.load(root / "tools.lock").get("shellcheck")
    assert f'version="v{lock.version}"' in dockerfile
    assert f'tag="{lock.source}"' in (root / "containers" / "shellcheck" / "build.sh").read_text(encoding="utf-8")
