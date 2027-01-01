# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6cd5a386-f7ec-4a44-aa85-837e5c927b20
# Created: 2026

# COMPONENT: ForePassCategoriesTests
# PURPOSE: Verifies the map from a tool and a rule to a taxonomy category.
# RELATES: [[ForePassCategories]]
# FLOW: pytest -> CategoryMap.category_of(tool, rule) -> category or None

"""Tests for the taxonomy category map."""

import re
from pathlib import Path

import pytest

from forepass.normalizer import categories


@pytest.mark.parametrize(
    ("tool", "rule", "expected"),
    [
        ("trufflehog", "secret.aws", "1"),
        ("gitleaks", "secret.generic-api-key", "1"),
        ("detect-secrets", "secret.hex-high-entropy-string", "1"),
        ("bandit", "bandit.B602", "1"),
        ("eslint", "security/detect-eval-with-expression", "1"),
        ("eslint", "no-unsanitized/property", "1"),
        ("dotnet", "SCS0002", "1"),
        ("dotnet", "CA3001", "1"),
        ("dotnet", "CA5351", "1"),
        ("dotnet", "dotnet.analyzer-disabled", "1"),
        ("dotnet", "dotnet.generated-code", "1"),
        ("dotnet", "CA1849", "8"),
        ("dotnet", "CA2000", "8"),
        ("dotnet", "CA2213", "8"),
        ("dotnet", "CA1001", "8"),
        ("dotnet", "RCS1021", "6"),
        ("opengrep", "forepass.python.dangerous-eval", "1"),
    ],
)
def test_each_runner_rule_maps_to_its_category(tool: str, rule: str, expected: str) -> None:
    assert categories.CategoryMap().category_of(tool, rule) == expected


def test_an_unknown_rule_is_uncategorized() -> None:
    category_map = categories.CategoryMap()
    assert category_map.category_of("eslint", "no-console") is None
    assert category_map.category_of("unknown-tool", "x") is None


def test_an_opengrep_rule_takes_the_category_of_its_pack() -> None:
    category_map = categories.CategoryMap(
        opengrep_packs={"sprintf-unescaped": "elttam", "bad-exponentiation": "dgryski-semgrep-go"})
    assert category_map.category_of("opengrep", "sprintf-unescaped") == "1"
    # The Go pack maps each rule on its own.
    assert category_map.category_of("opengrep", "bad-exponentiation") == "19"


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ("use-hmac-equal", "1"),
        ("wrong-lock-unlock", "4"),
        ("os-error-is-not-exist", "5"),
        ("deprecated-ioutil-readall", "6"),
        ("rows-not-closed", "8"),
        ("go-fuzz-to-native-fuzzing", "10"),
        ("parseint-downcast", "11"),
        ("odd-comparison-xor-eq-zero", "19"),
    ],
)
def test_a_go_rule_maps_to_its_own_category(rule: str, expected: str) -> None:
    category_map = categories.CategoryMap(opengrep_packs={rule: "dgryski-semgrep-go"})
    assert category_map.category_of("opengrep", rule) == expected


def test_each_bundled_opengrep_rule_has_a_category() -> None:
    # A rule pack update that adds a rule fails here until the map names it.
    rules_dir = Path(__file__).resolve().parents[3] / "rules" / "opengrep"
    packs = categories.load_opengrep_packs(rules_dir)
    category_map = categories.CategoryMap(opengrep_packs=packs)
    uncategorized = sorted(rule for rule in packs if category_map.category_of("opengrep", rule) is None)
    assert uncategorized == []
    assert sum(1 for pack in packs.values() if pack == "dgryski-semgrep-go") == 66


def test_the_opengrep_packs_are_read_from_the_rules_folder(tmp_path: Path) -> None:
    (tmp_path / "forepass").mkdir()
    (tmp_path / "forepass" / "starters.yaml").write_text("rules:\n  - id: forepass.x\n", encoding="utf-8")
    pack = tmp_path / "vendor" / "elttam" / "go"
    pack.mkdir(parents=True)
    (pack / "rules.yml").write_text("rules:\n  - id: alpha\n    message: m\n  - id: beta\n", encoding="utf-8")
    flat = tmp_path / "vendor" / "federicodotta"
    flat.mkdir(parents=True)
    (flat / "one.yaml").write_text("rules:\n- id: gamma\n", encoding="utf-8")
    assert categories.load_opengrep_packs(tmp_path) == {
        "forepass.x": "forepass",
        "alpha": "elttam",
        "beta": "elttam",
        "gamma": "federicodotta",
    }


def test_the_rows_of_the_forepass_rules_are_read_from_their_metadata(tmp_path: Path) -> None:
    (tmp_path / "forepass").mkdir()
    (tmp_path / "forepass" / "java.yaml").write_text(
        "rules:\n"
        "  - id: forepass.java.a\n    metadata:\n      forepass-row: T08-03\n"
        "  - id: forepass.java.b\n    metadata:\n      forepass-row: eight\n"
        "  - id: forepass.java.c\n",
        encoding="utf-8",
    )
    (tmp_path / "forepass" / "broken.yaml").write_text("rules: [\n", encoding="utf-8")
    vendor = tmp_path / "vendor" / "elttam"
    vendor.mkdir(parents=True)
    (vendor / "x.yaml").write_text("rules:\n  - id: v\n    metadata:\n      forepass-row: T01-01\n", encoding="utf-8")
    # The T03-07 rule has no YAML, since ForePass derives it from collector rules in code (#473).
    assert categories.load_opengrep_rows(tmp_path) == {
        "forepass.java.a": "T08-03", "forepass.ai.java.vector-search-without-tenant-filter": "T03-07"
    }
    assert categories.load_opengrep_rows(tmp_path / "absent") == {}


def test_a_forepass_rule_with_a_row_takes_the_row_category() -> None:
    category_map = categories.CategoryMap(
        opengrep_packs={"forepass.java.t": "forepass"}, opengrep_rows={"forepass.java.t": "T08-03"}
    )
    assert category_map.category_of("opengrep", "forepass.java.t") == "8"
    assert categories.row_category("T16-10") == "16"
    assert categories.row_category("16-10") is None


def test_each_forepass_java_and_keycloak_rule_names_a_taxonomy_row() -> None:
    rules_dir = Path(__file__).resolve().parents[3] / "rules" / "opengrep"
    taxonomy_path = Path(__file__).resolve().parents[3] / "specs" / "research" / "01-taxonomy.md"
    taxonomy = taxonomy_path.read_text(encoding="utf-8")
    known_rows = set(re.findall(r"^\| (T\d{2}-\d{2}) \|", taxonomy, flags=re.MULTILINE))
    packs = categories.load_opengrep_packs(rules_dir)
    rows = categories.load_opengrep_rows(rules_dir)
    named = [rule for rule in packs if rule.startswith(("forepass.java.", "forepass.keycloak."))]
    assert len(named) == 9
    assert {rule for rule in named if rows.get(rule) not in known_rows} == set()
    category_map = categories.opengrep_category_map(rules_dir)
    assert category_map.category_of("opengrep", "forepass.java.outbound-call-without-timeout") == "8"
    assert category_map.category_of("opengrep", "forepass.java.secret-in-log") == "9"
    assert category_map.category_of("opengrep", "forepass.java.in-memory-replay-guard") == "16"
    assert category_map.category_of("opengrep", "forepass.keycloak.authenticator-clears-user") == "1"


def test_the_opengrep_java_rules_merge_with_the_tools_that_report_their_line() -> None:
    assert categories.same_issue_key("forepass.keycloak.authenticator-clears-user") == categories.same_issue_key(
        "javac.deprecation"
    )
    assert categories.same_issue_key("forepass.java.redirect-built-by-concatenation") == categories.same_issue_key(
        "spotbugs.security.UNVALIDATED_REDIRECT"
    )
    # Each pair only overlaps, so a suppression of one rule never covers the other.
    assert categories.twin_key("javac.deprecation") == "javac.deprecation"
    assert categories.twin_key("spotbugs.security.UNVALIDATED_REDIRECT") == "spotbugs.security.UNVALIDATED_REDIRECT"


def test_a_missing_rules_folder_gives_no_packs(tmp_path: Path) -> None:
    assert categories.load_opengrep_packs(tmp_path / "absent") == {}


def test_each_category_has_a_name() -> None:
    assert categories.CATEGORY_NAMES["1"] == "code security"
    assert categories.CATEGORY_NAMES["8"] == "performance and resource use"
    assert categories.CATEGORY_NAMES["19"] == "logic correctness"
    assert len(categories.CATEGORY_NAMES) == 19


def _eslint_config_rules() -> dict[str, str]:
    """Reads each rule and level of the ForePass ESLint config from its logicRules table."""
    config_path = Path(__file__).resolve().parents[3] / "containers" / "eslint" / "eslint.config.mjs"
    config = config_path.read_text(encoding="utf-8")
    table = config[config.index("const logicRules = {"):config.index("};", config.index("const logicRules = {"))]
    return dict(re.findall(r'^\s*"([^"]+)": "(error|warn)",$', table, flags=re.MULTILINE))


def test_each_eslint_logic_rule_in_the_config_is_category_19() -> None:
    rules = _eslint_config_rules()
    assert len(rules) > 40
    assert {rule for rule in rules if categories.CategoryMap().category_of("eslint", rule) != "19"} == set()
    assert set(rules) == set(categories._ESLINT_LOGIC_RULES)


@pytest.mark.parametrize("rule", ["no-undef", "no-redeclare", "no-dupe-class-members"])
def test_the_eslint_rules_that_misread_typescript_stay_off(rule: str) -> None:
    assert rule not in _eslint_config_rules()


def test_a_forepass_logic_rule_is_category_19() -> None:
    rules_dir = Path(__file__).resolve().parents[3] / "rules" / "opengrep"
    category_map = categories.CategoryMap(opengrep_packs=categories.load_opengrep_packs(rules_dir))
    logic = [rule for rule in categories.load_opengrep_packs(rules_dir) if rule.startswith("forepass.logic.")]
    assert "forepass.logic.csharp.orderby-discards-sort" in logic
    assert {category_map.category_of("opengrep", rule) for rule in logic} == {"19"}
    assert category_map.category_of("opengrep", "forepass.python.dangerous-eval") == "1"


def test_each_group_of_dotnet_rules_keeps_one_category_and_no_rule_covers_another() -> None:
    category_map = categories.CategoryMap()
    by_key: dict[str, set[str | None]] = {}
    for rule_id, key in categories.SAME_ISSUE_RULES.items():
        if key.startswith("csharp-"):
            by_key.setdefault(key, set()).add(category_map.category_of("dotnet", rule_id))
    # The merged view takes one member's category, so a group of two categories would depend on order (#298).
    assert len(by_key) == 26
    # Roslynator's rules span three categories: performance, logic, and maintainability (#544).
    assert [category_map.category_of("dotnet", rule) for rule in ("RCS1077", "RCS1215", "RCS1001")] == ["8", "19", "6"]
    assert {key: found for key, found in by_key.items() if len(found) != 1 or None in found} == {}
    # No two .NET rules report exactly one issue, so a suppression of one never covers another.
    dotnet_rules = [rule for rule, key in categories.SAME_ISSUE_RULES.items() if key.startswith("csharp-")]
    assert all(categories.twin_key(rule) == rule for rule in dotnet_rules)
