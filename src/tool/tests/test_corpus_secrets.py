# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 93f56872-95f1-4221-b87e-80d591eea93d
# Created: 2026

# COMPONENT: ForePassCorpusSecretsTests
# PURPOSE: Tests of the planted secrets of the fixture corpus, and of the tolerance of generic secret rules (#300).
# RELATES: [[ForePassCorpusSecrets]] [[ForePassFixtureCorpus]]
# FLOW: pytest -> secret_files, compare, render_report, the detect-secrets inventory with a fake image
# SECURITY: Writes only under pytest's temporary folder. No container starts. No test prints a planted value.

"""Tests of the planted secrets of the fixture corpus."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from forepass.tracks import corpus, corpus_inventory, corpus_secrets
from tool_outputs import full_lock


def _cases(language: str = "python") -> dict[str, list[corpus.Case]]:
    files = corpus_secrets.secret_files(language, "full")
    return {name: corpus.read_cases_of_text(name, text) for name, text in files.items()}


def test_each_recipe_writes_a_defective_case_and_a_clean_case_of_its_rule() -> None:
    cases = _cases()
    assert len([name for name in cases if not name.startswith("secrets/markers/")]) == len(corpus_secrets.RECIPES)
    for recipe in corpus_secrets.RECIPES:
        name = f"secrets/{recipe.tool}/{recipe.rule.removeprefix('secret.').replace('-', '_')}.py"
        named = {(case.tool, case.rule, case.defective) for case in cases[name]}
        assert (recipe.tool, recipe.rule, True) in named and (recipe.tool, recipe.rule, False) in named, name
        for other in recipe.also:
            tool, rule = other.split(":", 1)
            assert (tool, rule, True) in named, (name, other)


@pytest.mark.parametrize(("name", "marker", "owner", "line"), [
    ("trufflehog_ignore", "# trufflehog:ignore", "trufflehog", 5),
    ("gitleaks_allow", "# gitleaks:allow", "gitleaks", 5),
    ("allowlist_secret", "# pragma: allowlist secret", "detect-secrets", 5),
    ("allowlist_nextline", "# pragma: allowlist nextline secret", "detect-secrets", 5),
])
def test_a_marker_of_a_secret_scanner_hides_the_secret_from_its_own_scanner_alone(
        name: str, marker: str, owner: str, line: int) -> None:
    path = f"secrets/markers/{name}.py"
    text = corpus_secrets.secret_files("python", "full")[path]
    cases = {(case.tool, case.rule, case.line, case.defective) for case in _cases()[path]}
    scanners = {("detect-secrets", "secret.github-token"), ("gitleaks", "secret.github-pat"),
                ("trufflehog", "secret.github")}
    # The tool honors its own marker by default, so only that scanner drops the secret, and ForePass reports the marker.
    assert cases == {(tool, rule, line, tool != owner) for tool, rule in scanners} | {
        ("forepass", "forepass.suppression-comment", text.splitlines().index(
            next(item for item in text.splitlines() if marker in item)) + 1, True)}
    planted = text.splitlines()[line - 1]
    assert re.search(r'"ghp_[A-Za-z0-9]{36}"', planted)


def test_each_value_is_the_same_in_each_run_and_differs_from_its_near_miss() -> None:
    first = corpus_secrets.secret_files("python", "full")
    assert first == corpus_secrets.secret_files("python", "full")
    for recipe in corpus_secrets.RECIPES:
        defective, clean = recipe.build(corpus_secrets.random.Random(f"{recipe.tool}:{recipe.rule}"))
        assert defective.value != clean.value, recipe.rule
        # A value sits in a double-quoted string of each language, so it holds no quote and no backslash.
        assert not {'"', "\\"} & set(defective.value + clean.value), recipe.rule
        # ESLint reports a template placeholder in a plain string of TypeScript, so no value holds one.
        assert "${" not in defective.value + clean.value, recipe.rule


def test_each_file_tolerates_the_generic_rules_and_an_uncommon_provider_runs_only_in_the_full_set(
        monkeypatch: pytest.MonkeyPatch) -> None:
    rare = corpus_secrets.Recipe("trufflehog", "secret.rare", lambda rng: (
        corpus_secrets.Line("value", "rare-" + corpus_secrets._draw(rng, corpus_secrets._ALNUM, 20)),
        corpus_secrets.Line("value", "rare")), common=False)
    monkeypatch.setattr(corpus_secrets, "RECIPES", (*corpus_secrets.RECIPES[:1], rare))
    files = corpus_secrets.secret_files("python", "full")
    assert all("corpus-allow: generic-secrets" in text for text in files.values())
    assert "corpus-set: full" in files["secrets/trufflehog/rare.py"]
    assert not any("corpus-set: full" in text for name, text in files.items() if "rare" not in name)


def test_a_typescript_file_declares_each_name_in_a_block_of_its_own() -> None:
    # A file declares the same name for its planted line and its near miss, which TypeScript allows in two blocks.
    for name, text in corpus_secrets.secret_files("typescript", "full").items():
        declarations = [line for line in text.splitlines() if "const " in line and not line.startswith("//")]
        assert all(re.match(r'\{ const \w+ = "[^"]*"; \}', line) for line in declarations), name


def test_a_csharp_file_declares_each_name_in_a_block_of_a_method_and_keeps_its_first_line() -> None:
    for name, text in corpus_secrets.secret_files("csharp", "full").items():
        lines = text.splitlines()
        # A TruffleHog case of the "first" layout plants its secret on line 1, so the wrapper comes after it.
        assert lines[0].startswith("//") and lines[1] == "namespace Corpus;", name
        # A class that only its file sees, so each file can use the same name.
        assert "file static class Secrets" in lines and lines[-2:] == ["    }", "}"], name
        declarations = [line for line in lines if "const string" in line]
        # Each declaration reads nothing, so it names the compiler's warning CS0219 as its case (#546).
        # A value can hold "//", such as an address, and the annotation still goes after the block.
        case = re.compile(r'\{ const string \w+ = "[^"]*"; \}  //.* here-ruleid: dotnet:CS0219$')
        assert declarations and all(case.match(line) for line in declarations), name


def test_each_language_writes_its_own_syntax() -> None:
    for language, suffix, comment in (("typescript", ".ts", "// ruleid:"), ("csharp", ".cs", "// ruleid:")):
        files = corpus_secrets.secret_files(language, "full")
        assert files and all(name.endswith(suffix) and comment in text for name, text in files.items())


# ---- Generic secret rules ----

def _hit(tool: str, rule: str, path: str = "secrets/a.py", line: int = 3) -> corpus.Hit:
    return corpus.Hit(tool, rule, path, line)


def test_a_secret_rule_on_a_marked_file_fails_nothing_and_the_report_counts_it() -> None:
    hits = [_hit("detect-secrets", "secret.base64-high-entropy-string"), _hit("gitleaks", "secret.generic-api-key"),
            _hit("trufflehog", "secret.github"), _hit("bandit", "bandit.B105"),
            _hit("bandit", "bandit.B105", path="other.py"), _hit("ruff", "ruff.F821")]
    outcome = corpus.compare("python", [], hits, {}, lambda _language, _tool: frozenset(),
                             generic=frozenset({"secrets/a.py"}))
    assert [hit.rule for hit in outcome.tolerated] == [
        "secret.base64-high-entropy-string", "secret.generic-api-key", "secret.github", "bandit.B105"]
    # A rule of another tool, and a secret rule outside a marked file, still count as unexpected.
    assert [hit.rule for hit in outcome.unexpected] == ["bandit.B105", "ruff.F821"]
    report = corpus.render_report(corpus.CorpusOutcome(languages=[outcome]), "full")
    assert "Secret rules reported 4 line(s) of planted secrets that no case names." in report
    assert "| `gitleaks:secret.generic-api-key` | 1 |" in report


def test_a_clean_case_of_a_generic_rule_still_fails_on_a_finding() -> None:
    cases = [corpus.Case("secrets/a.py", 3, "detect-secrets", "secret.base64-high-entropy-string", False)]
    hits = [_hit("detect-secrets", "secret.base64-high-entropy-string")]
    outcome = corpus.compare("python", cases, hits, {"detect-secrets": "RAN"}, lambda _language, _tool: frozenset(),
                             generic=frozenset({"secrets/a.py"}))
    assert outcome.false == hits and outcome.tolerated == []


def test_the_marker_names_each_file_that_tolerates_generic_rules(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("# corpus-allow: generic-secrets\nx = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("x = 1\n", encoding="utf-8")
    assert corpus.generic_files(tmp_path) == frozenset({"a.py"})


# ---- The detect-secrets inventory ----

class _Python:
    def __init__(self, stdout: str, exit_code: int = 0) -> None:
        self.stdout, self.exit_code, self.calls = stdout, exit_code, []

    def run(self, args: list[str], *, timeout: float | None = None):
        from forepass.core import process

        self.calls.append(list(args))
        return process.CommandResult(exit_code=self.exit_code, stdout=self.stdout, stderr="")


def test_the_detect_secrets_inventory_reads_the_secret_types_of_its_image_offline() -> None:
    image = _Python(json.dumps(["GitHub Token", "Public IP (ipv4)", "NPM tokens"]))
    inventory = corpus_inventory.Inventory(full_lock(), image, "docker")
    assert inventory("python", "detect-secrets") == frozenset(
        {"secret.github-token", "secret.public-ip-ipv4", "secret.npm-tokens"})
    assert "--network" in image.calls[0] and "none" in image.calls[0]
    assert "python" in image.calls[0]


@pytest.mark.parametrize("stdout", ["not json", "[]", "{}"])
def test_a_detect_secrets_image_that_lists_nothing_gives_no_inventory(stdout: str) -> None:
    inventory = corpus_inventory.Inventory(full_lock(), _Python(stdout), "docker")
    assert inventory("python", "detect-secrets") is None
