# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 013dd325-2963-4368-a3f9-b4904bc1de82
# Created: 2026

# COMPONENT: ForePassCoverageTests
# PURPOSE: Checks that not-tested.md names the categories, the languages, and the assets that a run did not examine.
# RELATES: [[ForePassCoverage]] [[ForePassCategories]]
# FLOW: pytest -> made-up results and files -> coverage.assess -> not-tested.md, report.html, and run.json
# SECURITY: Writes only under pytest's temporary folder.

"""Tests of the report of what a run did not examine (#517)."""

import datetime as dt
import json
import re
from pathlib import Path

import pytest

from forepass.core import file_kinds
from forepass.normalizer import categories
from forepass.reports import coverage
from forepass.runners import base
from forepass.runners.code_security import (
    actionlint, compose, dependabot_coverage, freemarker_template, hadolint, java_services, shellcheck,
    velocity_template,
)
from forepass.runners.code_security.djlint import DjlintRunner
from forepass.runners.code_security.jinja import JinjaRunner
from forepass.runners.code_security.template_js import TemplateJsRunner
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock

_RULES = Path(__file__).resolve().parents[3] / "rules" / "opengrep"
_CONTAINERS = Path(__file__).resolve().parents[3] / "containers"
_CLOCK = dt.datetime(2026, 12, 30, 10, 0, tzinfo=dt.timezone.utc)


def _code_run(tmp_path: Path, files: dict[str, str], outputs: dict[str, str] | None = None):
    target = tmp_path / "target"
    for name, text in files.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")
    return code.run_code_track(
        target=str(target), output_root=str(tmp_path / "out"),
        command_runner=RoutingRunner({"trufflehog": "", **(outputs or {})}),
        lock=full_lock(), clock=lambda: _CLOCK,
    )


# Rule identifiers of each tool, from the tables of category_of, so the declared categories match it both ways.
def _samples() -> dict[str, list[str]]:
    shell = ["shellcheck.SC1012", "shellcheck.SC2034", "shellcheck.SC2314", "shellcheck.SC9999"]
    return {
        "trufflehog": ["secret.aws"], "gitleaks": ["secret.aws"], "detect-secrets": ["secret.aws"],
        "bandit": ["B101"], "forepass": ["forepass.suppression-comment"],
        "eslint": ["security/detect-eval-with-expression", sorted(categories._ESLINT_LOGIC_RULES)[0]],
        "dotnet": ["CA2100", "CA2000", "RCS1001", sorted(categories.DOTNET_LOGIC_RULES)[0]],
        "pmd": [f"pmd.{group}.{name}" for name, (group, _row) in categories.PMD_RULES.items()],
        "spotbugs": [f"spotbugs.{group}.X" for group in categories.SPOTBUGS_CATEGORIES]
        + [f"spotbugs.x.{pattern}" for pattern in categories.SPOTBUGS_PATTERN_CATEGORIES],
        "errorprone": [f"errorprone.{name}" for name in categories.ERRORPRONE_ROWS] + ["javac.deprecation"],
        "infer": [f"infer.{name}" for name in categories.INFER_ROWS] + ["infer.NOT_A_TYPE"],
        "ruff": ["F821"],
        "actionlint": [*categories._ACTIONLINT_OTHER_ROWS, "actionlint.expression", *shell],
        "sqlfluff": ["sqlfluff.AM01", "sqlfluff.LT01"],
        "osv-scanner": ["GHSA-x"], "dependency-check": ["CVE-x"],
        "kics": [*categories.KICS_RULE_CATEGORIES, "kics.new-query"],
        "dclint": ["dclint.service-image-require-explicit-tag", "dclint.no-version-field",
                   "dclint.no-duplicate-container-names", "dclint.no-unbound-port-interfaces", "dclint.style"],
        "jinja": ["jinja.syntax-error"], "nunjucks": ["nunjucks.syntax-error"],
        "handlebars": ["handlebars.syntax-error"], "ejs-lint": ["ejs-lint.syntax-error"],
        "freemarker": ["freemarker.syntax-error"], "java-properties": ["java-properties.dead-key"],
        "cloud-run": list(categories.CLOUD_RUN_RULE_CATEGORIES),
        "jacoco": ["jacoco.low-coverage"], "pit": ["pit.survived"],
        "jazzer": ["jazzer.security-issue", "jazzer.crash"],
        "java-services": ["java-services.keycloak-not-provided", "java-services.missing-class"],
        "freemarker-template": ["freemarker-template.x", "freemarker-template.unknown-message-key",
                                "freemarker-template.image-alt"],
        "velocity-template": ["velocity-template.x", "velocity-template.undefined-macro",
                              "velocity-template.image-alt"],
        "maven-build": ["maven-build.x"], "velocity": ["velocity.syntax-error"],
        "keycloak-version": ["keycloak-version.provider-mismatch", "keycloak-version.behind"],
        "archunit": ["archunit.layer"], "jdeps": ["jdeps.cycle"], "dependabot-coverage": ["dependabot.x"],
        "djlint": [f"djlint.{sorted(categories.DJLINT_DEFECT_RULES)[0]}", "djlint.C001"],
        "compose": ["compose.no-resource-limit", "compose.x"],
        "plpgsql_check": [f"plpgsql_check.{sorted(categories.PLPGSQL_CHECK_MAINTAINABILITY_RULES)[0]}",
                          "plpgsql_check.security-x", "plpgsql_check.x"],
        "hadolint": ["hadolint.DL4000", "hadolint.DL3000", "hadolint.DL3006", *shell],
        "shellcheck": shell,
    }


@pytest.mark.parametrize("tool", sorted(_samples()))
def test_the_declared_categories_of_a_tool_are_the_ones_that_category_of_gives(tool: str) -> None:
    mapping = categories.CategoryMap()
    found = {mapping.category_of(tool, rule) for rule in _samples()[tool]} - {None}
    assert found == categories.tool_categories(tool)


def _runner_ids(tmp_path: Path) -> set[str]:
    return {result.tool_id for result in _code_run(tmp_path, {"app.py": "x = 1\n"}).results} | {"pit", "jazzer"}


def test_each_runner_of_each_track_declares_its_files(tmp_path: Path) -> None:
    runners = _runner_ids(tmp_path)
    assert runners - {"opengrep"} == set(coverage.CLAIMS)
    for tool_id in runners - {"opengrep", "java-build"}:
        assert coverage._categories_of(tool_id), tool_id


def test_the_declared_file_names_are_the_ones_that_each_runner_reads() -> None:
    assert coverage.COMPOSE_NAME.pattern == compose._COMPOSE_NAME.pattern
    assert coverage.COMPOSE_NAME.flags == compose._COMPOSE_NAME.flags
    assert coverage.SHELL_SUFFIXES == shellcheck._SHELL_SUFFIXES
    assert file_kinds.SHELL_PROGRAMS == shellcheck._SUPPORTED_SHELLS
    assert coverage.WORKFLOW_SUFFIXES == actionlint._WORKFLOW_SUFFIXES
    assert coverage.DEPENDABOT_FILES == dependabot_coverage._FILES
    assert coverage.SERVICES_FILE.pattern == java_services._SERVICES.pattern
    assert coverage.TEMPLATE_ENGINES == {
        "jinja": JinjaRunner._ENGINES, "djlint": DjlintRunner._ENGINES, "template-js": TemplateJsRunner._ENGINES,
    }
    assert set(freemarker_template.SUFFIXES) == set(file_kinds.LANGUAGES["FreeMarker"][0])
    assert set(velocity_template.SUFFIXES) == set(file_kinds.LANGUAGES["Velocity"][0])
    assert hadolint._BASE_NAMES == ("dockerfile", "containerfile") and hadolint._SUFFIX == ".dockerfile"


def test_the_eslint_claim_names_the_suffixes_of_the_eslint_config() -> None:
    config = (_CONTAINERS / "eslint" / "eslint.config.mjs").read_text(encoding="utf-8")
    globs = re.findall(r'files: \["\*\*/\*\.\{([a-z,]+)\}"\]', config)
    assert globs, "the ESLint config names no files glob"
    claimed = {suffix for language in ("JavaScript", "TypeScript") for suffix in file_kinds.LANGUAGES[language][0]}
    assert {f".{suffix}" for suffix in globs[0].split(",")} == claimed


@pytest.mark.parametrize("name", ["Dockerfile", "dockerfile", "Containerfile.prod", "api.Dockerfile",
                                  "a.Dockerfile.dev", "Dockerfiles", "build.dockerfile.bak"])
def test_a_dockerfile_is_the_one_that_hadolint_picks(name: str) -> None:
    lowered = name.lower()
    bases = hadolint._BASE_NAMES
    picked = lowered in bases or lowered.startswith(tuple(f"{base}." for base in bases))
    assert file_kinds.is_dockerfile(name) == (picked or lowered.endswith(hadolint._SUFFIX))


def test_opengrep_claims_each_language_of_its_rules_with_their_categories() -> None:
    claims = {next(iter(claim.languages)): claim.categories for claim in coverage.opengrep_claims(_RULES)}
    assert {"Go", "Java", "Python"} <= set(claims)
    # The AI rules are Java rules, so only Java has category 3.
    assert [language for language, found in claims.items() if "3" in found] == ["Java"]


def _detected(paths: dict[str, str | None]) -> file_kinds.Detection:
    return file_kinds.Detection({
        path: file_kinds.Detected(language, file_kinds.kind_of(path, language)) for path, language in paths.items()
    })


def _ran(tool_id: str, **changes) -> base.RunnerResult:
    return base.RunnerResult(tool_id=tool_id, status=base.RunnerStatus.RAN, sarif=None, **changes)


def test_a_check_counts_only_when_it_ran_and_reads_no_file_it_could_not_check() -> None:
    detection = _detected({"a.py": "Python", "b.py": "Python", "Main.java": "Java", "run.sh": "Shell"})
    results = [
        _ran("bandit", unchecked_paths=frozenset({"b.py"})),
        base.RunnerResult(tool_id="pmd", status=base.RunnerStatus.FAILED, sarif=None),
        _ran("trufflehog"),
    ]
    found = coverage.assess(results, detection)
    rows = {row.number: row for row in found.categories}
    assert rows["1"].checks == ("bandit (in part)", "trufflehog")
    assert rows["1"].read == ("Python",)
    # The failed PMD counts for no category, and the secret scanner reads no file by its language.
    assert dict(found.unread) == {"Python": 1, "Java": 1, "Shell": 1}
    assert "19" in [row.number for row in found.unexamined()]


def test_opengrep_counts_only_for_the_languages_that_the_target_has() -> None:
    claims = coverage.opengrep_claims(_RULES)
    found = coverage.assess([_ran("opengrep")], _detected({"main.go": "Go"}), opengrep=claims)
    unexamined = [row.number for row in found.unexamined()]
    assert "3" in unexamined and "4" not in unexamined


def test_a_check_that_read_none_of_its_files_counts_for_no_category() -> None:
    # Bandit ran on a target with no Python, so it examined nothing of category 1.
    found = coverage.assess([_ran("bandit")], _detected({"Main.java": "Java"}))
    assert "1" in [row.number for row in found.unexamined()]


def test_a_corrected_file_gets_no_credit_that_no_tool_earned(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("x = 1\n", encoding="utf-8")
    corrections = (file_kinds.Correction(paths=("notes.txt",), language="Python"),)
    from forepass.runners.code_security.templates import glob_pattern
    detection = file_kinds.detect(tmp_path, ["notes.txt"], corrections, matcher=glob_pattern)
    found = coverage.assess([_ran("bandit")], detection)
    # Bandit reads .py files, so the corrected text file stays unread, and the report names it as Python.
    assert dict(found.unread) == {"Python": 1}
    assert "1" in [row.number for row in found.unexamined()]


def test_a_path_claim_names_its_files_and_not_a_whole_language() -> None:
    detection = _detected({"compose.yaml": "YAML", "ci.yaml": "YAML", "web/yarn.lock": None})
    found = coverage.assess([_ran("compose"), _ran("osv-scanner")], detection)
    rows = {row.number: row for row in found.categories}
    assert rows["19"].read == ("Docker Compose files",)
    assert rows["2"].read == ("dependency files",)
    assert dict(found.unread) == {"YAML": 1}


def test_a_template_runner_reads_the_templates_that_the_setting_picks() -> None:
    detection = _detected({"app/templates/page.html": "HTML", "app/templates/other.html": "HTML"})
    found = coverage.assess([_ran("jinja")], detection, templates={"app/templates/page.html": "jinja"})
    assert dict(found.unread) == {"HTML": 1}
    assert {row.number: row for row in found.categories}["19"].read == ("templates",)


def test_the_race_limit_says_whether_racerd_read_java() -> None:
    detection = _detected({"Main.java": "Java", "main.go": "Go"})
    checked = coverage.assess([_ran("infer")], detection)
    assert checked.races_checked and coverage.race_limit(checked).startswith("Infer's RacerD checked the Java code")
    # PMD reads Java too, but it is not a race detector.
    unchecked = coverage.assess([_ran("pmd")], detection)
    assert not unchecked.races_checked
    assert coverage.race_limit(unchecked).startswith("No check of this run finds a data race.")
    assert "outside Java" in coverage.race_limit(checked) and "outside Java" in coverage.race_limit(unchecked)


@pytest.mark.parametrize(("tool", "path", "head", "read"), [
    # Bandit, Ruff, and ESLint pick files by suffix, so a script that only a shebang names is not theirs.
    ("bandit", "bin/tool", b"#!/usr/bin/env python3\n", False),
    ("ruff", "bin/tool", b"#!/usr/bin/env python3\n", False),
    ("eslint", "bin/serve", b"#!/usr/bin/env node\n", False),
    ("shellcheck", "bin/run", b"#!/bin/bash\n", True),
    ("bandit", "app.py", b"", True),
    ("bandit", "tests/test_app.py", b"", True),
    ("bandit", "types.pyi", b"", False),
    ("ruff", "types.pyi", b"", True),
    ("ruff", "gui.pyw", b"", False),
    ("ruff", "notes.ipynb", b"", True),
    ("dotnet", "Program.cs", b"", True),
    ("dotnet", "build.csx", b"", False),
])
def test_a_check_reads_the_files_that_its_runner_picks(
    tmp_path: Path, tool: str, path: str, head: bytes, read: bool
) -> None:
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_bytes(head)
    from forepass.runners.code_security.templates import glob_pattern
    detection = file_kinds.detect(tmp_path, [path], matcher=glob_pattern)
    assert (coverage.assess([_ran(tool)], detection).unread_total == 0) is read


def test_the_race_limit_names_the_classes_that_racerd_checks() -> None:
    checked = coverage.assess([_ran("infer")], _detected({"Main.java": "Java"}))
    assert "in each class that takes a lock or carries @ThreadSafe" in coverage.race_limit(checked)


def test_a_run_with_no_detection_counts_each_category_of_its_checks() -> None:
    found = coverage.assess([_ran("pit")])
    assert found.unread is None
    assert {row.number for row in found.categories if row.checks} == {"10"}
    # Opengrep's categories come from its claims, so they count too when the run did not detect its files.
    with_rules = coverage.assess([_ran("opengrep")], opengrep=coverage.opengrep_claims(_RULES))
    assert {"3", "4"} <= {row.number for row in with_rules.categories if row.checks}


def test_not_tested_names_an_unread_language_and_an_unexamined_category(tmp_path: Path) -> None:
    outcome = _code_run(tmp_path, {
        "app.py": "x = 1\n", "lib.rs": "fn main() {}\n", "data.csv": "a\n", "odd.we|rd": "x\n",
        "web/page.j2": "{{ name }}\n",
    }, {"forepass/jinja": '{"file": "web/page.j2", "checked": true}\n'})
    text = outcome.layout.report_path("not_tested").read_text(encoding="utf-8")
    assert "## Categories that no check examined" in text
    assert "- 17, data integrity" in text and "- 3, AI-specific security" in text
    unread = text.split("## Files that no check read")[1]
    # The Jinja check read the template, which the track found by its suffix.
    assert "| Rust | 1 |" in unread and "| Python |" not in unread and "| Jinja |" not in unread
    assert "No language, by suffix: .csv (1), .we?rd (1) | 2 |" in text and "| source | 3 |" in text
    assert "`forepass live`" in text and "No check of this run finds a data race." in text
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))["coverage"]
    assert "17" in record["unexamined_categories"] and record["unread_languages"] == {"Rust": 1}
    assert record["unread_kinds"] == {"source": 3} and record["categories"]["19"]["read"] == ["Python", "templates"]
    assert record["unread_files"] == 3 and "weird" not in json.dumps(record) and "we|rd" not in json.dumps(record)
    html = outcome.layout.report_path("report").read_text(encoding="utf-8")
    assert "<li>17, data integrity</li>" in html and "<tr><td>Rust</td><td>1</td></tr>" in html
    assert "No check of this run finds a data race." in html


def test_not_tested_says_that_a_narrowed_scope_is_not_counted(tmp_path: Path) -> None:
    outcome = _code_run(tmp_path, {
        "app.py": "x = 1\n", "skip/lib.rs": "fn main() {}\n", "forepass.toml": 'exclude_paths = ["skip"]\n',
    })
    text = outcome.layout.report_path("not_tested").read_text(encoding="utf-8")
    assert "This report counts none of them." in text and "| Rust |" not in text
