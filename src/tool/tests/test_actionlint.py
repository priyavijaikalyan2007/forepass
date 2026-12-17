# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b7e0c33b-3602-46a4-b416-7c563cadb05b
# Created: 2026

# COMPONENT: ForePassActionlintTests
# PURPOSE: Verifies the actionlint runner, its converter, and its config filter.
# RELATES: [[ForePassActionlintRunner]] [[ForePassActionlintConverter]]
# FLOW: pytest -> ActionlintRunner.run with a fake command runner -> RunnerResult

"""Tests for the actionlint runner and its converter.

The canned records are real actionlint 1.7.12 output for a planted workflow:
a JSON list of records with a message, a file path, a line, and a kind.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import actionlint, actionlint_json


def _record(kind: str, line: int, message: str, path: str = ".github/workflows/ci.yml") -> dict:
    return {"message": message, "filepath": path, "line": line, "column": 1, "kind": kind, "snippet": "", "end_column": 2}


_CANNED = [
    _record("if-cond", 10, 'if: condition "${{ a }} && true" is always evaluated to true because extra characters are around ${{ }}'),
    _record("job-needs", 8, 'job "build" needs job "lint" which does not exist in this workflow'),
    _record("expression", 19, '"github.event.pull_request.title" is potentially untrusted. avoid using it directly in inline scripts.'),
    _record("expression", 43, 'property "nope" is not defined in object type {}'),
    _record("shellcheck", 20, "shellcheck reported issue in this script: SC2066:error:1:10: Since you double quoted this, it will not word split"),
    _record("shellcheck", 21, "shellcheck reported issue in this script: SC2086:info:1:6: Double quote to prevent globbing"),
    _record("pyflakes", 26, "pyflakes reported issue in this script: 1:1: 'os' imported but unused"),
    _record("pyflakes", 26, "pyflakes reported issue in this script: 2:7: undefined name 'undefined_name'"),
    _record("deprecated-commands", 29, 'workflow command "set-output" was deprecated.'),
    _record("credentials", 41, '"password" section in "container" section should be specified via secrets.'),
]
_CANNED_OUTPUT = json.dumps(_CANNED)

_LOCK = tool_lock.loads(
    '[tools.actionlint]\nversion = "1.7.12"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/actionlint:1.7.12"\n'
)


def _category(rule_id: str) -> str | None:
    return categories.CategoryMap().category_of("actionlint", rule_id)


class _FakeCommandRunner:
    """Answers the config filter and the actionlint runs, and records the copies a strict mode mounts."""

    def __init__(self, stdout: str = "[]", exit_code: int = 0, stderr: str = "", filter_stdout: str = "") -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self._filter = process.CommandResult(exit_code=0, stdout=filter_stdout, stderr="")
        self.calls: list[list[str]] = []
        self.overlays: dict[str, str] = {}
        self.configs: list[str] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        if "--entrypoint" in args:
            return self._filter
        for part in args:
            source, _, rest = part.partition(":")
            if rest.endswith(":ro") and source.endswith((".yml", ".yaml")) and "/scratch/" in source:
                self.overlays[rest.removesuffix(":ro")] = Path(source).read_text(encoding="utf-8")
        config = args[args.index("-config-file") + 1]
        inputs = next(part for part in args if part.endswith(":/forepass-inputs:ro")).rsplit(":/forepass-inputs:ro", 1)[0]
        self.configs.append((Path(inputs) / Path(config).name).read_text(encoding="utf-8"))
        return self._result


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    workflows = target / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: |\n          # shellcheck disable=SC2066 # a reason\n          for f in \"$(ls)\"; do :; done\n",
        encoding="utf-8",
    )
    (workflows / "notes.md").write_text("not a workflow\n", encoding="utf-8")
    (target / "sub" / ".github" / "workflows").mkdir(parents=True)
    (target / "sub" / ".github" / "workflows" / "release.yaml").write_text("on: push\n", encoding="utf-8")
    return target


def _context(target: Path, tmp_path: Path, mode: str = "always", scope: scan_scope.ScanScope | None = None) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, inline_suppressions=mode, scope=scope or scan_scope.ScanScope())


def _runner(fake: _FakeCommandRunner) -> actionlint.ActionlintRunner:
    return actionlint.ActionlintRunner(lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=fake)


def test_converter_names_each_rule_and_joins_the_project() -> None:
    findings = actionlint_json.to_findings(_CANNED_OUTPUT, project="apps")
    assert [(f.rule_id, f.uri, f.start_line, f.level) for f in findings] == [
        ("actionlint.if-cond", "apps/.github/workflows/ci.yml", 10, "error"),
        ("actionlint.job-needs", "apps/.github/workflows/ci.yml", 8, "error"),
        ("actionlint.untrusted-input", "apps/.github/workflows/ci.yml", 19, "error"),
        ("actionlint.expression", "apps/.github/workflows/ci.yml", 43, "error"),
        ("shellcheck.SC2066", "apps/.github/workflows/ci.yml", 20, "error"),
        ("actionlint.pyflakes-unused", "apps/.github/workflows/ci.yml", 26, "warning"),
        ("actionlint.pyflakes", "apps/.github/workflows/ci.yml", 26, "error"),
        ("actionlint.deprecated-commands", "apps/.github/workflows/ci.yml", 29, "warning"),
        ("actionlint.credentials", "apps/.github/workflows/ci.yml", 41, "error"),
    ]


def test_a_shellcheck_result_keeps_its_text_and_drops_info() -> None:
    findings = actionlint_json.to_findings(_CANNED_OUTPUT)
    shell = [f for f in findings if f.rule_id.startswith("shellcheck.")]
    assert [f.message for f in shell] == ["In a run: step: Since you double quoted this, it will not word split"]


def test_a_finding_in_a_note_category_is_a_note() -> None:
    findings = actionlint_json.to_findings(_CANNED_OUTPUT, category_of=_category)
    levels = {f.rule_id: f.level for f in findings}
    assert levels["actionlint.pyflakes-unused"] == "note"
    assert levels["actionlint.deprecated-commands"] == "note"
    assert levels["actionlint.if-cond"] == "error"


@pytest.mark.parametrize("stdout", ["", "not json", "{}", "[1]", '[{"kind": "if-cond"}]'])
def test_malformed_output_gives_no_findings(stdout: str) -> None:
    assert actionlint_json.to_findings(stdout) == []


@pytest.mark.parametrize(
    ("rule", "category"),
    [
        ("actionlint.if-cond", "19"),
        ("actionlint.syntax-check", "19"),
        ("actionlint.untrusted-input", "1"),
        ("actionlint.credentials", "1"),
        ("actionlint.deprecated-commands", "6"),
        ("actionlint.pyflakes-unused", "6"),
        ("shellcheck.SC2066", "19"),
        ("shellcheck.SC2086", "2"),
    ],
)
def test_each_rule_maps_to_its_row(rule: str, category: str) -> None:
    assert _category(rule) == category


def test_the_walk_groups_workflows_by_project(tmp_path: Path) -> None:
    assert actionlint.workflow_files(_target(tmp_path), scan_scope.ScanScope()) == {
        "": [".github/workflows/ci.yml"],
        "sub": [".github/workflows/release.yaml"],
    }


def test_the_walk_honors_the_scan_scope(tmp_path: Path) -> None:
    projects = actionlint.workflow_files(_target(tmp_path), scan_scope.ScanScope(exclude_paths=("sub",)))
    assert list(projects) == [""]


def test_run_scans_each_project_offline_with_a_forepass_config(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(stdout=_CANNED_OUTPUT, exit_code=1)
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert "checked 2 workflow(s)" in result.message
    assert len(fake.calls) == 2
    first, second = fake.calls
    assert first[first.index("--network") + 1] == "none"
    assert first[first.index("--workdir") + 1] == "/scan"
    assert second[second.index("--workdir") + 1] == "/scan/sub"
    tool_args = first[first.index("forepass/actionlint:1.7.12") + 1:]
    assert tool_args == ["-no-color", "-format", "{{json .}}", "-config-file", "/forepass-inputs/actionlint-config-0.json", ".github/workflows/ci.yml"]
    assert fake.configs == ["{}", "{}"]


def test_a_target_config_gives_only_its_labels_and_variables(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / ".github" / "actionlint.yaml").write_text("self-hosted-runner:\n  labels: [gpu]\n", encoding="utf-8")
    facts = {"config": {"self-hosted-runner": {"labels": ["gpu"]}}, "ignores": True}
    fake = _FakeCommandRunner(filter_stdout=json.dumps(facts))
    result = _runner(fake).run(_context(target, tmp_path))
    filter_call = fake.calls[0]
    assert filter_call[filter_call.index("--entrypoint") + 1] == "python3"
    assert filter_call[filter_call.index("--network") + 1] == "none"
    assert json.loads(fake.configs[0]) == {"self-hosted-runner": {"labels": ["gpu"]}}
    assert "used the runner labels and variables of .github/actionlint.yaml" in result.message
    assert "ignore patterns hide no finding" in result.message


def test_a_config_that_does_not_parse_gives_an_empty_config_and_a_note(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / ".github" / "actionlint.yml").write_text(": : :\n", encoding="utf-8")
    fake = _FakeCommandRunner(filter_stdout='{"error": "ScannerError"}')
    result = _runner(fake).run(_context(target, tmp_path))
    assert fake.configs[0] == "{}"
    assert "could not read .github/actionlint.yml" in result.message


def test_the_filter_script_keeps_the_facts_and_flags_ignores(tmp_path: Path) -> None:
    yaml = pytest.importorskip("yaml")
    assert yaml is not None
    config = tmp_path / "actionlint.yaml"
    config.write_text(
        "self-hosted-runner:\n  labels: [gpu]\nconfig-variables: [ENV]\npaths:\n  x:\n    ignore: ['.*']\n",
        encoding="utf-8",
    )
    import subprocess
    import sys

    out = subprocess.run([sys.executable, "-c", actionlint._FILTER_SCRIPT, str(config)], capture_output=True, text=True, check=True)
    assert json.loads(out.stdout) == {
        "config": {"self-hosted-runner": {"labels": ["gpu"]}, "config-variables": ["ENV"]},
        "ignores": True,
    }


def test_the_default_mode_mounts_no_copy(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert fake.overlays == {}


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_mounts_a_copy_without_the_disable(tmp_path: Path, mode: str) -> None:
    target = _target(tmp_path)
    context = _context(target, tmp_path, mode)
    fake = _FakeCommandRunner()
    _runner(fake).run(context)
    copy = fake.overlays["/scan/.github/workflows/ci.yml"]
    assert "# # a reason" in copy and "disable=" not in copy
    assert "disable=SC2066" in (target / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert not (context.layout.run_dir / "scratch").exists()


def test_a_target_with_no_workflow_is_a_skip(tmp_path: Path) -> None:
    target = tmp_path / "empty"
    target.mkdir()
    result = _runner(_FakeCommandRunner()).run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "no GitHub Actions workflow" in result.message


def test_a_missing_image_is_a_skip_with_a_build_hint(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(stdout="", exit_code=125, stderr="Unable to find image 'forepass/actionlint:1.7.12'")
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/actionlint/build.sh" in result.message


@pytest.mark.parametrize("exit_code", [2, 3])
def test_a_bad_option_or_fatal_exit_is_a_failure(tmp_path: Path, exit_code: int) -> None:
    fake = _FakeCommandRunner(stdout="", exit_code=exit_code, stderr="flag provided but not defined")
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "flag provided" in result.message


def test_the_image_pins_the_locked_version() -> None:
    root = Path(__file__).resolve().parents[3]
    dockerfile = (root / "containers" / "actionlint" / "Dockerfile").read_text(encoding="utf-8")
    lock = tool_lock.load(root / "tools.lock").get("actionlint")
    assert f"releases/download/v{lock.version}" in dockerfile
    assert f'tag="{lock.source}"' in (root / "containers" / "actionlint" / "build.sh").read_text(encoding="utf-8")
