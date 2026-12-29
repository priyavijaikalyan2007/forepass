# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 790cf87b-dd4e-4e28-a109-039e1ce86e25
# Created: 2026

# COMPONENT: ForePassKicsTests
# PURPOSE: Verifies the KICS runner, its query table, its levels, and its strict-mode copy.
# RELATES: [[ForePassKicsRunner]]
# FLOW: pytest -> KicsRunner.run with a fake command runner -> RunnerResult

"""Tests for the KICS runner.

The canned report has the shape of the real JSON report of KICS v2.2.3, whose
file names are relative to its working folder, /app/bin.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import output_layout, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, suppression_comments, tool_settings
from forepass.runners.code_security import kics

_DIGEST = "sha256:3a4b37f6dc3e76b0169130e670f439f6d58e3a297734ff9ce1ceac5430634120"
_LOCK = tool_lock.loads(
    f'[tools.kics]\nversion = "2.2.3"\ndigest = "{_DIGEST}"\nlicense_class = "A"\n'
    f'source = "checkmarx/kics@{_DIGEST}"\n'
)
_COMPOSE = "services:\n  agent:\n    image: a:1\n    # kics-scan ignore-line\n    privileged: true\n"
_PRIVILEGED = "ae5b6871-7f45-42e0-bb4c-ab300c4d2026"
_HEALTHCHECK = "698ed579-b239-4f8f-a388-baa4bcb13ef8"
_PORTS = "bc2908f3-f73c-40a9-8793-c1b7d5544f79"
_MEMORY = "bb9ac4f7-e13b-423d-a010-c74a1bfbe492"


def _query(query_id: str, name: str, severity: str, issue_type: str, line: int, key: str) -> dict:
    return {
        "query_id": query_id,
        "query_name": name,
        "severity": severity,
        "description": f"{name} description",
        "files": [
            {
                "file_name": "../../scan/src/compose.yaml",
                "line": line,
                "issue_type": issue_type,
                "search_key": key,
                "actual_value": "AKIA" + "Z7Q4KX2M9TPLWR3N",
            }
        ],
    }


_REPORT = {
    "files_scanned": 1,
    "queries": [
        _query(_PRIVILEGED, "Privileged Containers Enabled", "HIGH", "IncorrectValue", 5, "services.agent.privileged"),
        _query(_HEALTHCHECK, "Healthcheck Not Set", "MEDIUM", "MissingAttribute", 2, "services.agent"),
        _query(_PORTS, "Privileged Ports Mapped In Container", "MEDIUM", "IncorrectValue", 3, "services.agent.ports"),
        _query(_MEMORY, "Memory Not Limited", "MEDIUM", "MissingAttribute", 2, "services.agent"),
    ],
}


class _FakeCommandRunner:
    """Records each command, and the scratch copy, which the runner removes after the scan."""

    def __init__(self, stdout: str | None = None, stderr: str = "") -> None:
        output = stdout if stdout is not None else "@@exit\t0\n@@parsed\t/scan/src/compose.yaml\n" + json.dumps(_REPORT)
        self._result = process.CommandResult(exit_code=0, stdout=output, stderr=stderr)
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
    return kics.KicsRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake).run(context)


def test_every_compose_query_has_a_rule_and_a_category() -> None:
    assert len(kics.QUERIES) == 21
    for query in kics.QUERIES.values():
        assert f"kics.{query.slug}" in categories.KICS_RULE_CATEGORIES
    assert len(categories.KICS_RULE_CATEGORIES) == 21
    category_map = categories.CategoryMap()
    assert category_map.category_of("kics", "kics.privileged-containers-enabled") == "2"
    assert category_map.category_of("kics", "kics.memory-not-limited") == "8"
    assert category_map.category_of("kics", "kics.healthcheck-not-set") == "16"
    assert category_map.category_of("kics", "kics.a-query-of-a-later-kics") == "2"


def test_the_run_is_offline_non_root_and_without_secret_scanning(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.RAN
    (argv,) = fake.calls
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--user") + 1].split(":")[0] != "0"
    script = argv[argv.index("-c") + 1]
    for flag in ("-t DockerCompose", "--disable-secrets", "--exclude-gitignore", "--ignore-on-exit results"):
        assert flag in script
    assert "--exclude-queries" not in script
    assert "# kics-scan ignore-line" in fake.copies["compose.yaml"]
    assert not (tmp_path / "out" / "run-1" / "scratch" / "kics").exists()


def test_a_strict_mode_scans_a_copy_without_the_comments(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _run(tmp_path, fake, mode="never")
    assert "kics-scan" not in fake.copies["compose.yaml"]
    assert fake.copies["compose.yaml"].count("\n") == _COMPOSE.count("\n")


def test_a_present_risk_keeps_its_severity_and_advice_is_a_note(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner())
    found = {(item["ruleId"], item["level"]) for item in result.sarif["runs"][0]["results"]}
    assert found == {
        ("kics.privileged-containers-enabled", "error"),
        ("kics.healthcheck-not-set", "note"),
        ("kics.privileged-ports-mapped-in-container", "note"),
        ("kics.memory-not-limited", "note"),
    }
    first = result.sarif["runs"][0]["results"][0]
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "compose.yaml"
    assert "AKIA" not in json.dumps(result.sarif)
    assert "KICS checked 1 Compose file(s)" in result.message


def test_required_hardening_keeps_the_kics_severity_of_advice() -> None:
    findings = kics.to_findings(_REPORT, source_root=None, note_categories=frozenset({"6"}), hardening="required")
    assert {(item.rule_id, item.level) for item in findings} == {
        ("kics.privileged-containers-enabled", "error"),
        ("kics.healthcheck-not-set", "warning"),
        ("kics.privileged-ports-mapped-in-container", "warning"),
        ("kics.memory-not-limited", "warning"),
    }
    assert Configuration(raw={"compose_hardening": "required"}).compose_hardening() == "required"


def test_each_skipped_file_is_named_with_its_cause(tmp_path: Path) -> None:
    target = tmp_path / "t"
    (target / "ovr").mkdir(parents=True)
    (target / "ovr" / "compose.override.yaml").write_text("services:\n  web:\n    environment: {}\n", encoding="utf-8")
    (target / "ign").mkdir()
    (target / "ign" / "compose.yaml").write_text("# header\n# kics-scan ignore\nservices: {}\n", encoding="utf-8")
    stdout = '@@exit\t0\n@@parsed\t/scan/src/compose.yaml\n{"queries": []}'
    result = _run(tmp_path, _FakeCommandRunner(stdout=stdout))
    assert result.status is base.RunnerStatus.RAN
    assert "KICS checked 1 Compose file(s)" in result.message
    assert "A `# kics-scan ignore` comment made KICS skip 1 file(s): ign/compose.yaml." in result.message
    assert "did not check 1 file(s)" in result.message and "ovr/compose.override.yaml" in result.message
    strict = _run(tmp_path, _FakeCommandRunner(stdout=stdout), mode="never")
    assert "kics-scan ignore" not in strict.message and "did not check 2 file(s)" in strict.message


def test_a_target_whose_only_file_kics_skips_still_runs(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(stdout='@@exit\t0\n{"queries": []}'))
    assert result.status is base.RunnerStatus.RAN
    assert "KICS checked 0 Compose file(s)" in result.message and "compose.yaml" in result.message


def test_a_kics_error_fails_the_run(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(stdout="@@exit\t126\nfailed to load queries"))
    assert result.status is base.RunnerStatus.FAILED
    assert "failed to load queries" not in result.message and "wrote no report" in result.message


def test_a_kics_comment_is_a_suppression() -> None:
    hits = suppression_comments.scan_lines(["# kics-scan ignore", f"# kics-scan disable={_PRIVILEGED}"])
    assert [(hit.tool, hit.marker, hit.has_reason) for hit in hits] == [
        ("kics", "kics-scan ignore", False),
        ("kics", "kics-scan disable", False),
    ]


def test_kics_config_is_never_applied(tmp_path: Path) -> None:
    review = tool_settings.kics_config(f"exclude-queries:\n  - {_PRIVILEGED}\noutput-path: x\n")
    assert review.kept == () and review.hiding == ("exclude-queries",)
    (tmp_path / "kics.config").write_text('{"exclude-paths": ["a"]}', encoding="utf-8")
    (finding,) = suppression_comments._settings_finding(tmp_path / "kics.config", "kics.config")
    assert "does not apply `exclude-paths`" in finding.message


def test_a_finding_keeps_the_documentation_address_of_its_query() -> None:
    # KICS names the page of the setting that its query checks in query_url (#514).
    query = _query(_MEMORY, "Memory Not Limited", "MEDIUM", "MissingAttribute", 2, "services.web")
    query["query_url"] = "https://docs.docker.com/compose/compose-file/compose-file-v3/#resources"
    findings = kics.to_findings(
        {"queries": [query]}, source_root=None, note_categories=frozenset(), hardening="required"
    )
    assert [item.properties for item in findings] == [
        {sarif.HELP_URI: "https://docs.docker.com/compose/compose-file/compose-file-v3/#resources"}]
