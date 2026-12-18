# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6f3ecdc6-46a3-4e56-a3e5-218423824894
# Created: 2026

# COMPONENT: ForePassDclintTests
# PURPOSE: Verifies the dclint runner, its rule set, its converter, and its strict-mode copy.
# RELATES: [[ForePassDclintRunner]]
# FLOW: pytest -> DclintRunner.run with a fake command runner -> RunnerResult

"""Tests for the dclint runner.

The canned output has the shape of the real JSON of dclint 3.1.0.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, suppression_comments, tool_settings
from forepass.runners.code_security import dclint

_DIGEST = "sha256:dd6e0faa9fa8856a643a1e55476077d555b8e9c946cc481f8fbee203662c3e77"
_LOCK = tool_lock.loads(
    f'[tools.dclint]\nversion = "3.1.0"\ndigest = "{_DIGEST}"\nlicense_class = "A"\n'
    f'source = "zavoloklom/dclint@{_DIGEST}"\n'
)
_COMPOSE = 'version: "3.8"\nservices:\n  web:\n    image: nginx\n  api:\n    image: a:latest # dclint disable-line\n'


def _message(rule: str, line: int, kind: str = "error") -> dict:
    return {"rule": rule, "type": kind, "message": f"{rule} message", "line": line, "column": 1}


_OUTPUT = json.dumps(
    [
        {
            "filePath": "src/compose.yaml",
            "messages": [
                _message("no-version-field", 1, "warning"),
                _message("service-image-require-explicit-tag", 4),
                _message("services-alphabetical-order", 2, "warning"),
            ],
        }
    ]
)


class _FakeCommandRunner:
    """Records each command, and the scratch copy, which the runner removes after the scan."""

    def __init__(self, stdout: str = _OUTPUT, exit_code: int = 1, stderr: str = "") -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self.calls: list[list[str]] = []
        self.copies: dict[str, str] = {}

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        source = next(item.split(":")[0] for item in args if item.endswith(":/scan:ro"))
        for path in Path(source).rglob("*.yaml"):
            self.copies[path.name] = path.read_text(encoding="utf-8")
        return self._result


def _run(tmp_path: Path, fake: _FakeCommandRunner, mode: str = "always") -> base.RunnerResult:
    target = tmp_path / "t"
    target.mkdir(exist_ok=True)
    (target / "compose.yaml").write_text(_COMPOSE, encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(
        target_path=target, layout=layout, inline_suppressions=mode, scope=scan_scope.ScanScope()
    )
    return dclint.DclintRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(context)


def test_each_rule_that_finds_a_defect_is_on_even_when_another_runner_checks_it() -> None:
    assert {rule for rule, level in dclint.DCLINT_RULES.items() if level} == {
        "no-version-field",
        "service-image-require-explicit-tag",
        "no-duplicate-exported-ports",
        "no-duplicate-container-names",
        "no-unbound-port-interfaces",
    }
    category_map = categories.CategoryMap()
    assert category_map.category_of("dclint", "dclint.no-duplicate-exported-ports") == "19"
    assert category_map.category_of("dclint", "dclint.no-unbound-port-interfaces") == "2"


def test_a_port_issue_is_anchored_at_the_ports_key(tmp_path: Path) -> None:
    (tmp_path / "compose.yaml").write_text(
        'services:\n  a:\n    image: x:1\n    ports: ["8080:80"]\n  b:\n    image: x:1\n    ports: ["8080:81"]\n',
        encoding="utf-8",
    )
    message = 'Service "b" is exporting port "8080" which is already used by service "a".'
    item = {**_message("no-duplicate-exported-ports", 6), "message": message}
    output = json.dumps([{"filePath": "src/compose.yaml", "messages": [item]}])
    (finding,) = dclint.to_findings(output, source_root=tmp_path, note_categories=frozenset())
    assert finding.start_line == 7


def test_the_run_is_offline_on_a_copy_with_the_forepass_config_only(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.RAN
    (argv,) = fake.calls
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--user") + 1].split(":")[0] != "0"
    assert argv[argv.index("-c") + 1] == "/forepass-inputs/dclint.json"
    assert "src/compose.yaml" in argv
    config = json.loads((tmp_path / "out" / "run-1" / "scan-inputs" / "dclint.json").read_text(encoding="utf-8"))
    assert config == {"rules": dclint.DCLINT_RULES}
    assert "# dclint disable-line" in fake.copies["compose.yaml"]
    assert not (tmp_path / "out" / "run-1" / "scratch" / "dclint").exists()


def test_a_strict_mode_scans_a_copy_without_the_comments(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _run(tmp_path, fake, mode="never")
    assert "dclint" not in fake.copies["compose.yaml"]
    assert fake.copies["compose.yaml"].count("\n") == _COMPOSE.count("\n")


def test_the_findings_keep_only_the_chosen_rules_with_their_rows(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner())
    found = {(item["ruleId"], item["level"]) for item in result.sarif["runs"][0]["results"]}
    assert found == {("dclint.no-version-field", "note"), ("dclint.service-image-require-explicit-tag", "error")}
    category_map = categories.CategoryMap()
    assert category_map.category_of("dclint", "dclint.service-image-require-explicit-tag") == "2"
    assert category_map.category_of("dclint", "dclint.no-version-field") == "6"


def test_output_that_is_not_json_fails(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(stdout="boom", exit_code=2, stderr="crash"))
    assert result.status is base.RunnerStatus.FAILED


def test_a_dclint_comment_is_a_suppression() -> None:
    hits = list(suppression_comments.scan_lines(["    image: a:latest # dclint disable-line", "# dclint disable-file"]))
    assert [(hit.tool, hit.marker, hit.has_reason) for hit in hits] == [
        ("dclint", "dclint disable-line", False),
        ("dclint", "dclint disable-file", False),
    ]


# The target's dclint settings, per decision D36.


def test_settings_that_add_checks_are_kept_and_settings_that_hide_are_dropped() -> None:
    text = json.dumps(
        {
            "exclude": ["old"],
            "rules": {
                "service-keys-order": 1,
                "require-quotes-in-ports": [2, {"quoteType": "double"}],
                "no-version-field": 2,
                "service-image-require-explicit-tag": [1, {"prohibitedTags": ["main"]}],
                "no-duplicate-exported-ports": 2,
                "made-up-rule": 2,
            },
        }
    )
    config, review = tool_settings.dclint_config(".dclintrc", text)
    rules = config["rules"]
    assert rules["service-keys-order"] == 1
    assert rules["require-quotes-in-ports"] == [2, {"quoteType": "double"}]
    assert rules["no-version-field"] == 2
    assert rules["service-image-require-explicit-tag"] == [
        2,
        {"prohibitedTags": [*tool_settings.DCLINT_DEFAULT_PROHIBITED_TAGS, "main"]},
    ]
    assert rules["no-duplicate-exported-ports"] == 2
    assert "made-up-rule" not in rules
    assert set(review.hiding) == {
        "exclude",
        "rules.service-image-require-explicit-tag",
        "rules.service-image-require-explicit-tag.prohibitedTags",
    }
    assert "rules.service-keys-order" in review.kept


def test_an_option_that_dclint_would_reject_is_dropped() -> None:
    text = "rules:\n  top-level-properties-order: [1, {customOrder: [services, nonsense]}]\n"
    config, _ = tool_settings.dclint_config(".dclintrc.yaml", text)
    assert config["rules"]["top-level-properties-order"] == 1


def test_a_settings_file_in_javascript_is_never_run(tmp_path: Path) -> None:
    (tmp_path / "dclint.config.js").write_text("module.exports = {rules: {}}", encoding="utf-8")
    config, note = dclint.forepass_config(tmp_path)
    assert config == {"rules": dclint.DCLINT_RULES}
    assert "did not use dclint.config.js" in note
    (finding,) = suppression_comments._settings_finding(tmp_path / "dclint.config.js", "dclint.config.js")
    assert "never runs code from a target" in finding.message


def test_package_json_counts_only_with_a_dclint_key(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "x"}', encoding="utf-8")
    (tmp_path / ".dclintrc").write_text('{"rules": {"services-alphabetical-order": 1}}', encoding="utf-8")
    config, note = dclint.forepass_config(tmp_path)
    assert config["rules"]["services-alphabetical-order"] == 1
    assert note == "ForePass used these settings of .dclintrc: rules.services-alphabetical-order."
    assert suppression_comments._settings_finding(tmp_path / "package.json", "package.json") == []


def test_a_settings_file_below_the_root_is_a_note(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / ".dclintrc").write_text("{}", encoding="utf-8")
    (finding,) = suppression_comments._settings_finding(tmp_path / "sub" / ".dclintrc", "sub/.dclintrc")
    assert "below the target root" in finding.message


def test_the_run_passes_the_target_settings_and_reports_their_findings(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / ".dclintrc").write_text('{"rules": {"services-alphabetical-order": 1}}', encoding="utf-8")
    output = json.dumps(
        [{"filePath": "src/compose.yaml", "messages": [_message("services-alphabetical-order", 5, "warning")]}]
    )
    result = _run(tmp_path, _FakeCommandRunner(stdout=output))
    config = json.loads((tmp_path / "out" / "run-1" / "scan-inputs" / "dclint.json").read_text(encoding="utf-8"))
    assert config["rules"]["services-alphabetical-order"] == 1
    (finding,) = result.sarif["runs"][0]["results"]
    assert finding["ruleId"] == "dclint.services-alphabetical-order"
    assert categories.CategoryMap().category_of("dclint", finding["ruleId"]) == "12"
    assert "ForePass used these settings of .dclintrc" in result.message


def test_a_file_that_dclint_could_not_check_is_named(tmp_path: Path) -> None:
    output = json.dumps(
        [{"filePath": "src/compose.yaml", "messages": [{"rule": "invalid-schema", "type": "error", "line": 1}]}]
    )
    result = _run(tmp_path, _FakeCommandRunner(stdout=output))
    assert result.sarif["runs"][0]["results"] == []
    assert "dclint checked 0 Compose file(s)" in result.message
    assert "could not check 1 file(s)" in result.message and "compose.yaml" in result.message


def test_a_dclint_duplicate_port_is_judged_with_the_host_addresses_and_profiles(tmp_path: Path) -> None:
    (tmp_path / "compose.yaml").write_text(
        "services:\n"
        "  a:\n    image: x:1\n    profiles: [debug]\n    ports: ['8080:80']\n"
        "  b:\n    image: x:1\n    profiles: [prod]\n    ports: ['8080:80']\n"
        "  c:\n    image: x:1\n    ports: ['127.0.0.1:9000:80']\n"
        "  d:\n    image: x:1\n    ports: ['10.0.0.5:9000:80']\n"
        "  e:\n    image: x:1\n    ports: ['7000:80']\n"
        "  f:\n    image: x:1\n    ports: ['0.0.0.0:7000:81']\n",
        encoding="utf-8",
    )

    def duplicate(second: str, port: str, first: str) -> dict:
        message = f'Service "{second}" is exporting port "{port}" which is already used by service "{first}".'
        return {**_message("no-duplicate-exported-ports", 1), "message": message}

    items = [duplicate("b", "8080", "a"), duplicate("d", "9000", "c"), duplicate("f", "7000", "e")]
    output = json.dumps([{"filePath": "src/compose.yaml", "messages": items}])
    findings = dclint.to_findings(output, source_root=tmp_path, note_categories=frozenset())
    assert [(item.level, item.message.split(". ", 1)[-1]) for item in findings] == [
        ("warning", "They conflict only when the profiles debug and prod are both on."),
        ("note", "ForePass found that their host addresses differ, so they do not conflict."),
        ("error", 'Service "f" is exporting port "7000" which is already used by service "e".'),
    ]
