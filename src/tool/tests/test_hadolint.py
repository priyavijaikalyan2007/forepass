# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 249686d4-7299-469b-b7cd-0362ce99444e
# Created: 2026

# COMPONENT: ForePassHadolintTests
# PURPOSE: Verifies the hadolint runner and its converter.
# RELATES: [[ForePassHadolintRunner]] [[ForePassHadolintConverter]]
# FLOW: pytest -> HadolintRunner.run with a fake command runner -> RunnerResult

"""Tests for the hadolint runner and its converter.

The canned records are real hadolint 2.16.1 output for a planted Dockerfile:
a JSON list of records with a code, a file, a line, a level, and a message.
"""

import json
import re
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import hadolint, hadolint_json

_DIGEST = "sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d"


def _record(code: str, line: int, level: str, message: str = "m", file: str = "Dockerfile") -> dict:
    return {"code": code, "column": 1, "file": file, "level": level, "line": line, "message": message}


_CANNED_OUTPUT = json.dumps(
    [
        _record("DL3061", 1, "error",
                "Invalid instruction order. Dockerfile must begin with `FROM`, `ARG` or comment."),
        _record("DL4000", 4, "error", "MAINTAINER is deprecated"),
        _record("DL3008", 7, "warning", "Pin versions in apt get install."),
        _record("DL3009", 7, "info", "Delete the apt lists (/var/lib/apt/lists) after installing something"),
        _record("DL4003", 15, "warning", "Multiple `CMD` instructions found."),
        _record("SC2066", 18, "error",
                "Since you double quoted this, it will not word split, and the loop will only run once."),
        _record("DL1000", 2, "error", "unexpected 'F'", file="svc/broken.dockerfile"),
        _record("DL3048", 3, "style", "Invalid Label Key"),
    ]
)

_LOCK = tool_lock.loads(
    f'[tools.hadolint]\nversion = "2.16.1"\ndigest = "{_DIGEST}"\n'
    f'license_class = "A"\nsource = "hadolint/hadolint@{_DIGEST}"\n'
)


def _category(rule_id: str) -> str | None:
    return categories.CategoryMap().category_of("hadolint", rule_id)


class _FakeCommandRunner:
    def __init__(self, stdout: str = "[]", exit_code: int = 0, stderr: str = "",
                 raises: Exception | None = None) -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self._raises = raises
        self.argv: list[str] = []
        self.config = ""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.argv = list(args)
        mounted = next(part for part in args if part.endswith(":/forepass-inputs:ro"))
        inputs = mounted.rsplit(":/forepass-inputs:ro", 1)[0]
        self.config = (Path(inputs) / "hadolint-config.yaml").read_text(encoding="utf-8")
        if self._raises is not None:
            raise self._raises
        return self._result


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "svc").mkdir(parents=True)
    (target / "node_modules" / "x").mkdir(parents=True)
    for name in ("Dockerfile", "svc/Dockerfile.dev", "svc/app.dockerfile", "svc/Containerfile",
                 "node_modules/x/Dockerfile"):
        (target / name).write_text("FROM alpine:3.20\n", encoding="utf-8")
    (target / "svc" / "dockerfile-notes.md").write_text("not a Dockerfile\n", encoding="utf-8")
    (target / ".hadolint.yaml").write_text("ignored:\n  - DL3008\n", encoding="utf-8")
    return target


def _context(target: Path, tmp_path: Path, mode: str = "always",
             scope: scan_scope.ScanScope | None = None) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, inline_suppressions=mode,
                              scope=scope or scan_scope.ScanScope())


def _runner(fake: _FakeCommandRunner) -> hadolint.HadolintRunner:
    return hadolint.HadolintRunner(lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=fake)


def test_converter_names_each_rule_and_drops_info_and_style() -> None:
    findings = hadolint_json.to_findings(_CANNED_OUTPUT)
    assert [(f.rule_id, f.uri, f.start_line, f.level) for f in findings] == [
        ("hadolint.DL3061", "Dockerfile", 1, "error"),
        ("hadolint.DL4000", "Dockerfile", 4, "error"),
        ("hadolint.DL3008", "Dockerfile", 7, "warning"),
        ("hadolint.DL4003", "Dockerfile", 15, "warning"),
        ("shellcheck.SC2066", "Dockerfile", 18, "error"),
        ("hadolint.DL1000", "svc/broken.dockerfile", 2, "error"),
    ]


def test_a_deprecated_instruction_is_a_note_by_default() -> None:
    levels = {f.rule_id: f.level for f in hadolint_json.to_findings(_CANNED_OUTPUT, category_of=_category)}
    assert levels["hadolint.DL4000"] == "note"
    assert levels["hadolint.DL4003"] == "warning"


def test_a_dockerfile_that_does_not_parse_is_counted() -> None:
    assert hadolint_json.unparsed_files(_CANNED_OUTPUT) == 1
    assert hadolint_json.unparsed_paths(_CANNED_OUTPUT) == frozenset({"svc/broken.dockerfile"})


@pytest.mark.parametrize("stdout", [
    "", "not json", "{}", "[1]", '[{"code": "DL3008", "level": "warning"}]',
    '[{"code": "XX1", "file": "a", "level": "error"}]',
])
def test_malformed_output_gives_no_findings(stdout: str) -> None:
    assert hadolint_json.to_findings(stdout) == []


@pytest.mark.parametrize(
    ("rule", "category"),
    [
        ("hadolint.DL4003", "19"),
        ("hadolint.DL4006", "19"),
        ("hadolint.DL3014", "19"),
        ("hadolint.DL4000", "6"),
        ("hadolint.DL3008", "2"),
        ("hadolint.DL3006", "2"),
        ("hadolint.DL1000", "2"),
        ("shellcheck.SC2066", "19"),
        ("shellcheck.SC2164", "2"),
    ],
)
def test_each_rule_maps_to_its_row(rule: str, category: str) -> None:
    assert _category(rule) == category


def test_each_logic_rule_is_a_hadolint_code() -> None:
    assert len(categories.HADOLINT_LOGIC_RULES) == 19
    assert all(re.fullmatch(r"DL[34]\d{3}", code) for code in categories.HADOLINT_LOGIC_RULES)


def test_the_walk_finds_each_dockerfile_name(tmp_path: Path) -> None:
    assert hadolint.dockerfiles(_target(tmp_path), scan_scope.ScanScope()) == [
        "Dockerfile",
        "svc/Containerfile",
        "svc/Dockerfile.dev",
        "svc/app.dockerfile",
    ]


def test_the_walk_honors_the_scan_scope(tmp_path: Path) -> None:
    assert hadolint.dockerfiles(_target(tmp_path), scan_scope.ScanScope(exclude_paths=("svc",))) == ["Dockerfile"]


def test_run_converts_output_and_keeps_hadolint_offline_with_its_own_config(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(stdout=_CANNED_OUTPUT)
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert len(result.sarif["runs"][0]["results"]) == 6
    assert "checked 4 Dockerfile(s)" in result.message
    assert "could not parse 1 Dockerfile(s)" in result.message
    argv = fake.argv
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--workdir") + 1] == "/scan"
    tool_args = argv[argv.index(f"hadolint/hadolint@{_DIGEST}") + 1:]
    assert tool_args[:7] == ["/bin/hadolint", "--no-fail", "--no-color", "--format", "json", "--config",
                             "/forepass-inputs/hadolint-config.yaml"]
    assert tool_args[7:] == ["Dockerfile", "svc/Containerfile", "svc/Dockerfile.dev", "svc/app.dockerfile"]
    assert fake.config == "{}\n"


def test_the_settings_of_a_target_config_that_add_checks_are_kept(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / ".hadolint.yaml").write_text(
        "trustedRegistries: [docker.io]\nlabel-schema:\n  owner: email\nstrict-labels: true\n"
        "override:\n  error: [DL3059]\n  info: [DL3008]\nignored: [DL3006]\nfailure-threshold: none\n",
        encoding="utf-8",
    )
    fake = _FakeCommandRunner()
    result = _runner(fake).run(_context(target, tmp_path))
    assert yaml.safe_load(fake.config) == {
        "trustedRegistries": ["docker.io"],
        "label-schema": {"owner": "email"},
        "strict-labels": True,
        "override": {"error": ["DL3059"]},
    }
    assert ("used these settings of .hadolint.yaml: trustedRegistries, label-schema, strict-labels, override.error"
            in result.message)


def test_values_that_hadolint_would_reject_are_dropped() -> None:
    from forepass.runners import tool_settings

    config, _ = tool_settings.hadolint_config(
        "label-schema:\n  owner: bogus\n  team: text\noverride:\n  error: [DL3009, 'not a rule']\n"
    )
    assert config == {"label-schema": {"team": "text"}, "override": {"error": ["DL3009"]}}


def test_a_config_that_hadolint_rejects_falls_back_to_an_empty_one(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / ".hadolint.yaml").write_text("trustedRegistries: [docker.io]\n", encoding="utf-8")
    configs: list[str] = []

    class _Rejecting(_FakeCommandRunner):
        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            super().run(args, timeout=timeout)
            configs.append(self.config)
            if len(configs) == 1:
                return process.CommandResult(exit_code=1, stdout='"Error parsing your config file"', stderr="")
            return process.CommandResult(exit_code=0, stdout="[]", stderr="")

    result = _runner(_Rejecting()).run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.RAN
    assert configs == ["trustedRegistries:\n- docker.io\n", "{}\n"]
    assert "ran without them" in result.message


def test_a_target_config_that_does_not_parse_gives_an_empty_config(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / ".hadolint.yaml").write_text("- a list\n", encoding="utf-8")
    fake = _FakeCommandRunner()
    result = _runner(fake).run(_context(target, tmp_path))
    assert fake.config == "{}\n"
    assert "could not read .hadolint.yaml" in result.message


def test_the_default_mode_keeps_the_ignore_pragmas(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert "--disable-ignore-pragma" not in fake.argv


@pytest.mark.parametrize("mode", ["forepass", "never"])
def test_a_strict_mode_turns_off_the_ignore_pragmas(tmp_path: Path, mode: str) -> None:
    fake = _FakeCommandRunner()
    _runner(fake).run(_context(_target(tmp_path), tmp_path, mode))
    assert "--disable-ignore-pragma" in fake.argv


def test_a_target_with_no_dockerfile_is_a_skip(tmp_path: Path) -> None:
    target = tmp_path / "empty"
    target.mkdir()
    result = _runner(_FakeCommandRunner()).run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "no Dockerfile" in result.message


def test_a_missing_image_is_a_skip_with_a_pull_hint(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(stdout="", exit_code=125, stderr="Unable to find image")
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert f"docker pull hadolint/hadolint@{_DIGEST}" in result.message


def test_a_nonzero_exit_is_a_failure(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(stdout="", exit_code=1, stderr="hadolint: invalid option")
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.FAILED
    assert "invalid option" not in result.message and "exited with status" in result.message


def test_a_missing_runtime_is_a_skip(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(raises=process.CommandNotFoundError("docker"))
    result = _runner(fake).run(_context(_target(tmp_path), tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED


def test_the_lock_pins_the_image_by_digest() -> None:
    root = Path(__file__).resolve().parents[3]
    lock = tool_lock.load(root / "tools.lock").get("hadolint")
    assert lock.version == "2.16.1"
    assert lock.source == f"hadolint/hadolint@{lock.digest}"
