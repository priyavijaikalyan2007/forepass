# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 8b538940-ea27-419e-97ac-47323ee57178
# Created: 2026

# COMPONENT: ForePassStableFingerprintTests
# PURPOSE: Verifies that a finding keeps its fingerprint when its line moves, for each converter.
# RELATES: [[ForePassLineKeys]] [[ForePassSarif]] [[ForePassComparison]]
# FLOW: pytest -> converter(tool output, source_root) -> sarif.build_log -> forepass/v1 fingerprint

"""Tests for fingerprints that survive a line move.

Each test writes a target file with the flagged line at line 3, then at line
9, and feeds each converter the tool output for both places. The fingerprint
must not change. The tests also check that two identical findings in one file
keep two fingerprints, and that a read never leaves the target root.
"""

import json
from pathlib import Path

from forepass.core import line_keys, sarif
from forepass.normalizer import comparison
from forepass.normalizer.comparison import DiffState
from forepass.runners.code_security import bandit_json, dotnet_sarif, eslint_json, opengrep_sarif
from forepass.runners.secrets import gitleaks_sarif

_FLAGGED = "    subprocess.call(command, shell=True)"
_SECRET = "AKIAIOSFODNN7EXAMPLE"


def _target(tmp_path: Path, name: str, line: int, *, flagged: str = _FLAGGED, file: str = "app.py") -> Path:
    # Writes a target with the flagged line at a given line number.
    root = tmp_path / name
    root.mkdir()
    lines = [f"x{number} = {number}" for number in range(1, line)] + [flagged, "done = True"]
    (root / file).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return root


def _fingerprints(tool: str, findings: list[sarif.Finding]) -> list[str]:
    log = sarif.build_log(tool, findings)
    return [result["partialFingerprints"][sarif.FINGERPRINT_KEY] for result in log["runs"][0]["results"]]


def _bandit(line: int) -> str:
    return json.dumps({"results": [{
        "filename": "/scan/app.py", "test_id": "B602", "issue_severity": "HIGH",
        "issue_confidence": "HIGH", "issue_text": "subprocess call with shell=True.", "line_number": line,
    }]})


def _eslint(line: int) -> str:
    return json.dumps([{"filePath": "/scan/app.py", "messages": [{
        "ruleId": "security/detect-child-process", "severity": 2, "message": "Found child_process.", "line": line,
    }]}])


def _sarif_log(uri: str, line: int, rule: str = "forepass.python.shell-true") -> str:
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "tool"}}, "results": [{
        "ruleId": rule, "level": "error", "message": {"text": "Shell call."},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
    }]}]})


def _moved(tmp_path: Path, tool: str, convert) -> tuple[list[str], list[str]]:
    # Converts the same finding at line 3 and at line 9 and returns both fingerprints.
    before = _fingerprints(tool, convert(_target(tmp_path, "before", 3), 3))
    after = _fingerprints(tool, convert(_target(tmp_path, "after", 9), 9))
    return before, after


def test_a_moved_bandit_finding_keeps_its_fingerprint(tmp_path: Path) -> None:
    before, after = _moved(tmp_path, "bandit", lambda root, line: bandit_json.to_findings(
        _bandit(line), mount_prefix="/scan", source_root=root))
    assert len(before) == 1 and before == after


def test_a_moved_eslint_finding_keeps_its_fingerprint(tmp_path: Path) -> None:
    before, after = _moved(tmp_path, "eslint", lambda root, line: eslint_json.to_findings(
        _eslint(line), mount_prefix="/scan", source_root=root))
    assert len(before) == 1 and before == after


def test_a_moved_opengrep_finding_keeps_its_fingerprint(tmp_path: Path) -> None:
    before, after = _moved(tmp_path, "opengrep", lambda root, line: opengrep_sarif.to_findings(
        _sarif_log("/scan/app.py", line), mount_prefix="/scan", source_root=root))
    assert len(before) == 1 and before == after


def test_a_moved_dotnet_finding_keeps_its_fingerprint(tmp_path: Path) -> None:
    def convert(root: Path, line: int) -> list[sarif.Finding]:
        out = tmp_path / f"sarif-{line}"
        out.mkdir()
        (out / "app.sarif").write_text(_sarif_log("file:///work/src/app.py", line, rule="CA2100"), encoding="utf-8")
        return dotnet_sarif.to_findings_from_dir(out, mount_prefix="/work/src", source_root=root)

    before, after = _moved(tmp_path, "dotnet", convert)
    assert len(before) == 1 and before == after


def test_a_moved_gitleaks_finding_keeps_its_fingerprint() -> None:
    def output(line: int) -> str:
        return json.dumps([{"RuleID": "aws-access-token", "File": "/scan/app.py", "StartLine": line,
                            "Fingerprint": f"/scan/app.py:aws-access-token:{line}", "Secret": _SECRET}])

    before = _fingerprints("gitleaks", gitleaks_sarif.to_findings(output(3), mount_prefix="/scan"))
    after = _fingerprints("gitleaks", gitleaks_sarif.to_findings(output(9), mount_prefix="/scan"))
    assert len(before) == 1 and before == after


def test_a_moved_finding_reads_as_updated_in_a_comparison(tmp_path: Path) -> None:
    def log(root: Path, line: int) -> dict:
        return sarif.build_log("bandit", bandit_json.to_findings(_bandit(line), mount_prefix="/scan", source_root=root))

    previous = log(_target(tmp_path, "before", 3), 3)
    current = log(_target(tmp_path, "after", 9), 9)
    compared = comparison.compare(comparison.entries_from_sarif(previous), comparison.entries_from_sarif(current))
    assert [(item.state, item.changes) for item in compared] == [(DiffState.UPDATED, ("line",))]


def test_a_new_indent_keeps_the_fingerprint(tmp_path: Path) -> None:
    flat = _target(tmp_path, "flat", 3, flagged="subprocess.call(command,  shell=True)")
    deep = _target(tmp_path, "deep", 3, flagged="        subprocess.call(command, shell=True)")
    convert = lambda root: bandit_json.to_findings(_bandit(3), mount_prefix="/scan", source_root=root)  # noqa: E731
    assert _fingerprints("bandit", convert(flat)) == _fingerprints("bandit", convert(deep))


def test_an_edit_of_the_flagged_line_gives_a_new_fingerprint(tmp_path: Path) -> None:
    old = _target(tmp_path, "old", 3)
    new = _target(tmp_path, "new", 3, flagged="    subprocess.call(other, shell=True)")
    convert = lambda root: bandit_json.to_findings(_bandit(3), mount_prefix="/scan", source_root=root)  # noqa: E731
    assert _fingerprints("bandit", convert(old)) != _fingerprints("bandit", convert(new))


def test_two_identical_lines_keep_two_fingerprints(tmp_path: Path) -> None:
    root = tmp_path / "twice"
    root.mkdir()
    (root / "app.py").write_text(f"{_FLAGGED}\nx = 1\n{_FLAGGED}\n", encoding="utf-8")
    output = json.dumps({"results": [
        {"filename": "/scan/app.py", "test_id": "B602", "issue_severity": "HIGH", "issue_text": "Shell.",
         "line_number": 1},
        {"filename": "/scan/app.py", "test_id": "B602", "issue_severity": "HIGH", "issue_text": "Shell.",
         "line_number": 3},
    ]})
    fingerprints = _fingerprints("bandit", bandit_json.to_findings(output, mount_prefix="/scan", source_root=root))
    assert len(set(fingerprints)) == 2


def test_one_secret_in_two_places_keeps_two_fingerprints() -> None:
    output = json.dumps([
        {"RuleID": "aws-access-token", "File": "/scan/app.py", "StartLine": line, "Secret": _SECRET}
        for line in (2, 7)
    ])
    fingerprints = _fingerprints("gitleaks", gitleaks_sarif.to_findings(output, mount_prefix="/scan"))
    assert len(set(fingerprints)) == 2


def test_one_finding_reported_twice_keeps_one_fingerprint(tmp_path: Path) -> None:
    root = _target(tmp_path, "dup", 3)
    output = json.dumps({"results": [json.loads(_bandit(3))["results"][0]] * 2})
    fingerprints = _fingerprints("bandit", bandit_json.to_findings(output, mount_prefix="/scan", source_root=root))
    assert len(set(fingerprints)) == 1


def test_a_path_outside_the_target_is_never_read(tmp_path: Path) -> None:
    root = _target(tmp_path, "root", 1)
    (tmp_path / "outside.py").write_text(_FLAGGED + "\n", encoding="utf-8")
    (root / "link.py").symlink_to(tmp_path / "outside.py")
    findings = [
        sarif.Finding(rule_id="r", message="m", uri="../outside.py", start_line=1),
        sarif.Finding(rule_id="r", message="m", uri="link.py", start_line=1),
    ]
    assert [finding.fingerprint_key for finding in line_keys.with_line_keys(findings, root)] == [None, None]


def test_a_missing_file_or_line_keeps_the_fallback(tmp_path: Path) -> None:
    root = _target(tmp_path, "root", 1)
    findings = [
        sarif.Finding(rule_id="r", message="m", uri="gone.py", start_line=1),
        sarif.Finding(rule_id="r", message="m", uri="app.py", start_line=99),
        sarif.Finding(rule_id="r", message="m", uri="app.py", start_line=None),
    ]
    assert [finding.fingerprint_key for finding in line_keys.with_line_keys(findings, root)] == [None, None, None]


def test_the_key_holds_a_hash_and_never_the_line(tmp_path: Path) -> None:
    root = _target(tmp_path, "root", 1, flagged=f'key = "{_SECRET}"')
    keyed = line_keys.with_line_keys([sarif.Finding(rule_id="r", message="m", uri="app.py", start_line=1)], root)
    assert keyed[0].fingerprint_key is not None
    assert keyed[0].fingerprint_key.startswith("line:")
    assert _SECRET not in keyed[0].fingerprint_key
