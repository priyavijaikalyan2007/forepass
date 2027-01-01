# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: bf46a24b-1254-4891-9bbe-eef7b0da88fa
# Created: 2026

# COMPONENT: ForePassFixtureCorpusTests
# PURPOSE: Tests of the fixture corpus runner and its inventory (#301).
# RELATES: [[ForePassFixtureCorpus]] [[ForePassCorpusInventory]]
# FLOW: pytest -> read_cases, compare, run_corpus with a fake Bandit, the inventory with fake images
# SECURITY: Writes only under pytest's temporary folder. No container starts, except in the image test, which runs
#           only when FOREPASS_IMAGE_TESTS=1.

"""Tests of `forepass tools corpus`."""

import json
import os
import re
import shutil
from pathlib import Path

import pytest

from forepass import cli
from forepass.core import process
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners.code_security import dotnet
from forepass.tracks import corpus, corpus_inventory
from tool_outputs import RoutingRunner, full_lock

_CASE = """import subprocess


def run(command):
    # ruleid: bandit:bandit.B602
    return subprocess.call(command, shell=True)


def run_list(arguments):
    # ok: bandit:bandit.B602
    return subprocess.call(arguments)
"""


def _bandit(*records: tuple[str, int]) -> str:
    """Returns Bandit's JSON report with one record for each test and line, in the file of _CASE."""
    return json.dumps({"errors": [], "metrics": {}, "results": [
        {"filename": "/scan/bandit/shell.py", "line_number": line, "test_id": test, "issue_severity": "HIGH",
         "issue_text": "A finding.", "more_info": ""} for test, line in records]})


def _corpus(tmp_path: Path, text: str = _CASE) -> Path:
    root = tmp_path / "corpus"
    (root / "python" / "bandit").mkdir(parents=True)
    (root / "python" / "bandit" / "shell.py").write_text(text, encoding="utf-8")
    return root


def _inventory(rules: frozenset[str] | None = frozenset({"bandit.B602"})):
    return lambda _language, tool: rules if tool == "bandit" else frozenset()


def _run(tmp_path: Path, bandit: str, rules: frozenset[str] | None = frozenset({"bandit.B602"}),
         text: str = _CASE, case_set: str = "full") -> corpus.CorpusOutcome:
    return corpus.run_corpus(out=str(tmp_path / "out"), corpus=_corpus(tmp_path, text), lock=full_lock(),
                             command_runner=RoutingRunner({"forepass/bandit": bandit}), inventory=_inventory(rules),
                             case_set=case_set, generate=_none)


def _none(_language: str, _folder: Path, _case_set: str, _inventory: object = None) -> list[str]:
    return []


# ---- Annotations ----

def test_each_annotation_names_the_next_line_and_stacks_and_splits_at_commas(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "x = 1\n# ruleid: bandit:bandit.B602, opengrep:rule.one\n# ok: ruff:ruff.F401\ncall()\n", encoding="utf-8")
    assert corpus.read_cases(tmp_path) == [
        corpus.Case("a.py", 4, "bandit", "bandit.B602", True),
        corpus.Case("a.py", 4, "opengrep", "rule.one", True),
        corpus.Case("a.py", 4, "ruff", "ruff.F401", False),
    ]


def test_an_annotation_at_the_end_of_a_file_names_no_line(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n# ruleid: bandit:bandit.B602\n", encoding="utf-8")
    with pytest.raises(ForePassError, match="ends after an annotation"):
        corpus.read_cases(tmp_path)


def test_a_file_annotation_names_the_file_as_line_0_and_leaves_the_next_line_alone(tmp_path: Path) -> None:
    (tmp_path / ".bandit").write_text(
        "# ruleid: bandit:bandit.B101\n# file-ruleid: forepass:forepass.suppression-file\nskips = B101\n",
        encoding="utf-8")
    (tmp_path / "base.json").write_text('{"note": "file-ok: forepass:forepass.suppression-file"}\n', encoding="utf-8")
    assert corpus.read_cases(tmp_path) == [
        corpus.Case(".bandit", 0, "forepass", "forepass.suppression-file", True),
        corpus.Case(".bandit", 3, "bandit", "bandit.B101", True),
        corpus.Case("base.json", 0, "forepass", "forepass.suppression-file", False),
    ]


def test_a_here_annotation_names_its_own_line_and_leaves_the_pending_ones_for_it(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "# ruleid: ruff:ruff.F821\nx = y  # here-ruleid: bandit:bandit.B101\n# z = 1 # here-ok: bandit:bandit.B101\n",
        encoding="utf-8")
    assert corpus.read_cases(tmp_path) == [
        corpus.Case("a.py", 2, "bandit", "bandit.B101", True),
        corpus.Case("a.py", 2, "ruff", "ruff.F821", True),
        corpus.Case("a.py", 3, "bandit", "bandit.B101", False),
    ]


def test_a_finding_with_no_line_matches_a_file_annotation() -> None:
    cases = [corpus.Case(".bandit", 0, "forepass", "forepass.suppression-file", True)]
    hits = [corpus.Hit("forepass", "forepass.suppression-file", ".bandit", 0)]
    rules = frozenset({"forepass.suppression-file"})
    outcome = corpus.compare("python", cases, hits, {"forepass": "RAN"}, lambda _language, _tool: rules)
    assert (outcome.missed, outcome.unexpected) == ([], [])


def test_a_word_that_only_ends_in_ruleid_is_no_annotation(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("# myruleid: bandit:bandit.B602\nx = 1\n", encoding="utf-8")
    assert corpus.read_cases(tmp_path) == []


def test_the_common_set_drops_each_file_that_runs_only_in_the_full_set(tmp_path: Path) -> None:
    (tmp_path / "rare.py").write_text("# corpus-set: full\n# ruleid: a:b\nx = 1\n", encoding="utf-8")
    (tmp_path / "common.py").write_text("# ruleid: a:b\nx = 1\n", encoding="utf-8")
    assert corpus.drop_full_only(tmp_path) == ["rare.py"]
    assert sorted(path.name for path in tmp_path.iterdir()) == ["common.py"]


# ---- The comparison ----

def test_the_comparison_sorts_each_finding_and_each_case() -> None:
    cases = [corpus.Case("a.py", 5, "bandit", "bandit.B602", True),
             corpus.Case("a.py", 9, "bandit", "bandit.B602", False),
             corpus.Case("a.py", 12, "bandit", "bandit.B105", True),
             corpus.Case("b.py", 1, "gitleaks", "secret.x", True)]
    hits = [corpus.Hit("bandit", "bandit.B602", "a.py", 9), corpus.Hit("bandit", "bandit.B603", "a.py", 9),
            corpus.Hit("bandit", "bandit.B105", "a.py", 12)]
    outcome = corpus.compare("python", cases, hits, {"bandit": "RAN", "gitleaks": "FAILED"},
                             lambda _language, tool: frozenset({"bandit.B602", "bandit.B105", "bandit.B101"})
                             if tool == "bandit" else None)
    assert outcome.missed == [corpus.Case("a.py", 5, "bandit", "bandit.B602", True)]
    assert outcome.false == [corpus.Hit("bandit", "bandit.B602", "a.py", 9)]
    assert outcome.unexpected == [corpus.Hit("bandit", "bandit.B603", "a.py", 9)]
    assert outcome.unchecked == [corpus.Case("b.py", 1, "gitleaks", "secret.x", True)]
    assert outcome.gaps == {"bandit": (["bandit.B101"], ["bandit.B101", "bandit.B105"])}
    assert outcome.uninventoried == ["gitleaks"]
    assert outcome.runners == {"bandit": "RAN", "gitleaks": "FAILED"}


def test_a_tool_that_ran_with_no_case_still_has_its_rules_listed() -> None:
    outcome = corpus.compare("python", [], [], {"ruff": "RAN", "eslint": "SKIPPED"},
                             lambda _language, tool: frozenset({"ruff.F821"}) if tool == "ruff" else frozenset())
    assert outcome.gaps == {"ruff": (["ruff.F821"], ["ruff.F821"])}


# ---- A whole run ----

def test_a_corpus_whose_cases_all_hold_passes(tmp_path: Path) -> None:
    outcome = _run(tmp_path, _bandit(("B602", 6)))
    assert outcome.exit_code == corpus.EXIT_PASSED, outcome.report
    data = json.loads((tmp_path / "out" / corpus.DATA_NAME).read_text(encoding="utf-8"))
    assert data["exit_code"] == 0 and data["languages"][0]["cases"] == 2
    assert (tmp_path / "out" / corpus.REPORT_NAME).read_text(encoding="utf-8") == outcome.report
    # The corpus itself never changes. The run copies it.
    [targets] = (tmp_path / "out").glob("targets-*")
    assert (targets / "python" / "bandit" / "shell.py").is_file()


def test_a_run_into_the_path_of_a_deleted_output_folder_copies_the_corpus_to_new_paths(tmp_path: Path) -> None:
    # On macOS, a container can see a folder that the host made again at the same path as empty (#533).
    _run(tmp_path, _bandit(("B602", 6)))
    [first] = (tmp_path / "out").glob("targets-*")
    shutil.rmtree(tmp_path / "out")
    shutil.rmtree(tmp_path / "corpus")
    outcome = _run(tmp_path, _bandit(("B602", 6)))
    [second] = (tmp_path / "out").glob("targets-*")
    assert outcome.exit_code == corpus.EXIT_PASSED and first.name != second.name


@pytest.mark.parametrize(("bandit", "where"), [
    (_bandit(), "Defective cases with no finding"),
    (_bandit(("B602", 6), ("B602", 11)), "Clean cases with a finding"),
    (_bandit(("B602", 6), ("B404", 1)), "Findings that no case names"),
])
def test_a_case_that_fails_fails_the_run_and_the_report_names_it(tmp_path: Path, bandit: str, where: str) -> None:
    outcome = _run(tmp_path, bandit)
    assert outcome.exit_code == corpus.EXIT_WRONG
    section = outcome.report.split(f"### {where}", 1)[1].split("###", 1)[0]
    assert "`bandit:bandit.B" in section


def test_a_rule_with_no_case_or_a_tool_with_no_inventory_leaves_the_run_incomplete(tmp_path: Path) -> None:
    assert _run(tmp_path / "a", _bandit(("B602", 6)), rules=frozenset({"bandit.B602", "bandit.B101"})).exit_code \
        == corpus.EXIT_INCOMPLETE
    outcome = _run(tmp_path / "b", _bandit(("B602", 6)), rules=None)
    assert outcome.exit_code == corpus.EXIT_INCOMPLETE
    assert "No inventory lists the rules of these tools yet: bandit." in outcome.report


def test_a_tool_that_did_not_run_leaves_its_cases_unchecked(tmp_path: Path) -> None:
    outcome = _run(tmp_path, "not json")
    assert outcome.exit_code == corpus.EXIT_INCOMPLETE
    assert outcome.languages[0].runners == {"bandit": "FAILED"}
    assert len(outcome.languages[0].unchecked) == 2


def test_the_common_set_runs_no_case_of_a_file_marked_full(tmp_path: Path) -> None:
    outcome = _run(tmp_path, _bandit(), text="# corpus-set: full\n" + _CASE, case_set="common")
    assert outcome.languages[0].cases == 0
    assert "The run used the case set `common`." in outcome.report
    # A rule whose cases the common set skipped is no gap, so the run passes, and the report counts it.
    assert outcome.exit_code == corpus.EXIT_PASSED and outcome.languages[0].gaps["bandit"] == ([], [])
    assert "The common set skipped the cases of 1 rule(s) of uncommon providers." in outcome.report


def test_the_report_lists_each_rule_with_no_case_on_a_line_of_its_own(tmp_path: Path) -> None:
    rules = frozenset({"bandit.B602", "bandit.B101", "bandit.B102"})
    outcome = _run(tmp_path, _bandit(("B602", 6)), rules=rules)
    assert "  - These rules have no defective case:\n    - `bandit.B101`\n    - `bandit.B102`" in outcome.report


def _bandit_files(*records: tuple[str, int]) -> str:
    """Returns Bandit's JSON report with a B602 record for each file and line."""
    return json.dumps({"errors": [], "metrics": {}, "results": [
        {"filename": f"/scan/{name}", "line_number": line, "test_id": "B602", "issue_severity": "HIGH",
         "issue_text": "A finding.", "more_info": ""} for name, line in records]})


def _generator(text: str):
    def generate(language: str, folder: Path, case_set: str, _inventory: object = None) -> list[str]:
        assert language == "python" and case_set in ("full", "common")
        (folder / "generated").mkdir()
        (folder / "generated" / "made.py").write_text(text, encoding="utf-8")
        return ["generated/made.py"]
    return generate


@pytest.mark.parametrize("case_set", ["full", "common"])
def test_a_generated_case_runs_from_the_copy_alone(tmp_path: Path, case_set: str) -> None:
    root = _corpus(tmp_path)
    bandit = _bandit_files(("bandit/shell.py", 6), ("generated/made.py", 2))
    outcome = corpus.run_corpus(out=str(tmp_path / "out"), corpus=root, lock=full_lock(),
                                command_runner=RoutingRunner({"forepass/bandit": bandit}), inventory=_inventory(),
                                case_set=case_set, generate=_generator("# ruleid: bandit:bandit.B602\nx = 1\n"))
    assert outcome.exit_code == corpus.EXIT_PASSED, outcome.report
    assert outcome.languages[0].cases == 3
    assert not (root / "python" / "generated").exists()


def test_a_corpus_run_reads_no_setting_of_the_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []
    real = corpus.code.run_code_track

    def run(**kwargs):
        seen.append(Path(kwargs["global_config"]))
        return real(**kwargs)

    monkeypatch.setattr(corpus.code, "run_code_track", run)
    _run(tmp_path, _bandit(("B602", 6)))
    # The run's own file, in its output folder, and never the shipped config/global.toml that the user can edit.
    assert seen and all(path.parent == tmp_path / "out" for path in seen)
    assert all(line.startswith("#") for path in seen for line in path.read_text(encoding="utf-8").splitlines())


def test_a_corpus_folder_with_a_forepass_toml_is_refused(tmp_path: Path) -> None:
    root = _corpus(tmp_path)
    (root / "python" / "forepass.toml").write_text('[network]\ntrufflehog = "bridge"\n', encoding="utf-8")
    with pytest.raises(ForePassError, match="holds a forepass.toml"):
        corpus.run_corpus(out=str(tmp_path / "out"), corpus=root, lock=full_lock(), command_runner=RoutingRunner(),
                          inventory=_inventory(), generate=_none)


def test_the_common_set_drops_a_generated_file_marked_full(tmp_path: Path) -> None:
    outcome = corpus.run_corpus(out=str(tmp_path / "out"), corpus=_corpus(tmp_path), lock=full_lock(),
                                command_runner=RoutingRunner({"forepass/bandit": _bandit(("B602", 6))}),
                                inventory=_inventory(), case_set="common",
                                generate=_generator("# corpus-set: full\n# ruleid: bandit:bandit.B602\nx = 1\n"))
    assert outcome.exit_code == corpus.EXIT_PASSED, outcome.report
    assert outcome.languages[0].cases == 2


@pytest.mark.parametrize(("kwargs", "message"), [
    ({"case_set": "most"}, "must be one of full, common"),
    ({"languages": ["cobol"]}, "has no folder cobol"),
])
def test_an_unknown_set_or_language_stops_the_run(tmp_path: Path, kwargs: dict, message: str) -> None:
    with pytest.raises(ForePassError, match=message):
        corpus.run_corpus(out=str(tmp_path / "out"), corpus=_corpus(tmp_path), lock=full_lock(),
                          command_runner=RoutingRunner(), inventory=_inventory(), generate=_none, **kwargs)


def test_a_folder_that_is_not_empty_is_refused(tmp_path: Path) -> None:
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "keep.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ForePassError, match="is not empty"):
        corpus.run_corpus(out=str(tmp_path / "out"), corpus=_corpus(tmp_path), lock=full_lock(),
                          command_runner=RoutingRunner(), inventory=_inventory(), generate=_none)


def test_the_command_stops_with_status_2_on_an_unknown_language(tmp_path: Path,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["tools", "corpus", "--out", str(tmp_path / "out"), "--language", "cobol"]) == 2
    assert "has no folder cobol" in capsys.readouterr().err


def test_the_command_needs_an_output_folder(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["tools", "corpus"]) == corpus.EXIT_ERROR == 2
    assert "needs --out" in capsys.readouterr().err


# ---- The inventory ----

class _Images:
    """Answers each image command with the output for its first matching part."""

    def __init__(self, answers: dict[str, str]) -> None:
        self.answers = answers
        self.calls: list[list[str]] = []

    def run(self, args: list[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        for part, stdout in self.answers.items():
            if any(part in arg for arg in args):
                return process.CommandResult(exit_code=0, stdout=stdout, stderr="")
        return process.CommandResult(exit_code=1, stdout="", stderr="")


def test_the_inventory_reads_bandit_and_eslint_from_their_images_offline() -> None:
    images = _Images({
        "--help": "The following tests were discovered and loaded:\n  B101  assert_used\n  B602  subprocess_shell\n",
        "corpus.ts": json.dumps({"rules": {"no-dupe-keys": [2], "no-debugger": [0],
                                            "@typescript-eslint/no-misused-new": "error"}}),
        "corpus.js": json.dumps({"rules": {"no-dupe-keys": [2], "valid-typeof": "warn", "no-var": "off"}}),
    })
    inventory = corpus_inventory.Inventory(full_lock(), images, "docker")
    assert inventory("python", "bandit") == frozenset({"bandit.B101", "bandit.B602"})
    assert inventory("typescript", "eslint") == frozenset({"no-dupe-keys", "@typescript-eslint/no-misused-new",
                                                           "valid-typeof"})
    assert inventory("typescript", "bandit") == frozenset() and inventory("python", "eslint") == frozenset()
    assert "ruff.unsupported-syntax" in inventory("python", "ruff")
    assert inventory("python", "trufflehog") is None
    assert inventory("csharp", "forepass") == frozenset({"forepass.suppression-comment", "forepass.suppression-file"})
    assert all("--network" in call and "none" in call for call in images.calls)
    # Each answer is cached, so a second question starts no container.
    calls = len(images.calls)
    inventory("python", "bandit")
    assert len(images.calls) == calls


_DOTNET_DEFAULTS = "CA5351\tInfo\tTrue\nRCS1001\tInfo\tFalse\nRCS1005\tHidden\tTrue\n"


class _DotnetBuild:
    """Answers the image's table of rule defaults and a restore, and writes a build's SARIF log, as the image does."""

    def __init__(self, log: str, build_exit: int = 0, defaults: str = _DOTNET_DEFAULTS) -> None:
        self.log, self.build_exit, self.defaults = log, build_exit, defaults
        self.calls: list[list[str]] = []

    def run(self, args: list[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        if args[-1] == dotnet.RULE_DEFAULTS:
            return process.CommandResult(exit_code=0, stdout=self.defaults, stderr="")
        if "build" in args and self.build_exit == 0:
            mount = next(value for value in args if value.endswith(":/work:rw") or value.endswith(":/work"))
            log = Path(mount.split(":")[0]) / "out" / "Stub.csproj" / "net10.0.sarif"
            log.parent.mkdir(parents=True)
            log.write_text(self.log, encoding="utf-8")
        return process.CommandResult(exit_code=self.build_exit if "build" in args else 0, stdout="", stderr="")


def test_the_dotnet_inventory_builds_a_stub_offline_and_reads_its_rules() -> None:
    log = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "csc", "rules": [
        {"id": "CA5351", "defaultConfiguration": {"level": "note"}},
        {"id": "RCS1001", "defaultConfiguration": {"enabled": False, "level": "note"}},
        {"id": "RCS1005", "defaultConfiguration": {"level": "note"}}]}},
        "results": []}]})
    build = _DotnetBuild(log)
    inventory = corpus_inventory.Inventory(full_lock(), build, "docker")
    # RCS1005 is Hidden by default, which the log writes as "note", and the build never reports it (#540).
    # Each compiler warning that ForePass names counts too, since the log has no descriptor for one (#546).
    assert inventory("csharp", "dotnet") == frozenset(
        {"CA5351", "CS0472", "CS1717", "CS1718", "dotnet.analyzer-disabled", "dotnet.analyzer-failed",
         "dotnet.generated-code", *categories.DOTNET_COMPILER_MAINTAINABILITY})
    # The build runs as under the grant "offline": with the network off for the restore too (#537).
    assert [call[call.index("--network") + 1] for call in build.calls] == ["none", "none", "none"]
    assert inventory("python", "dotnet") == frozenset()
    assert corpus_inventory.Inventory(full_lock(), _DotnetBuild(log, build_exit=1), "docker")(
        "csharp", "dotnet") is None
    # An image with no table, or a table with no row for a reported rule, gives no inventory at all.
    for defaults in ("", "CA5351\tInfo\tTrue\n"):
        assert corpus_inventory.Inventory(full_lock(), _DotnetBuild(log, defaults=defaults), "docker")(
            "csharp", "dotnet") is None


def test_a_corpus_run_grants_the_csharp_copy_an_offline_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "corpus"
    (root / "csharp").mkdir(parents=True)
    (root / "csharp" / "Empty.cs").write_text("namespace Empty;\n", encoding="utf-8")
    seen = {}
    real = corpus.code.run_code_track

    def run(**kwargs):
        grant = Path(kwargs["target"]) / "forepass.toml"
        seen[Path(kwargs["target"]).name] = grant.read_text(encoding="utf-8") if grant.exists() else None
        return real(**kwargs)

    monkeypatch.setattr(corpus.code, "run_code_track", run)
    (root / "python").mkdir()
    corpus.run_corpus(out=str(tmp_path / "out"), corpus=root, lock=full_lock(), command_runner=RoutingRunner(),
                      inventory=_inventory(), generate=_none)
    # The corpus builds its own C# code, so it consents to the build and keeps the network off (#298).
    assert 'dotnet = "offline"' in seen["csharp"] and seen["python"] is None
    assert not (root / "csharp" / "forepass.toml").exists()


def test_an_image_that_fails_gives_no_inventory() -> None:
    inventory = corpus_inventory.Inventory(full_lock(), _Images({}), "docker")
    assert inventory("python", "bandit") is None and inventory("typescript", "eslint") is None


def test_the_opengrep_inventory_reads_the_rules_of_each_language(tmp_path: Path) -> None:
    (tmp_path / "r.yaml").write_text(
        "rules:\n  - id: py.one\n    languages: [python]\n  - id: ts.one\n    languages: [typescript, javascript]\n"
        "  - id: java.one\n    languages: [java]\n", encoding="utf-8")
    assert corpus_inventory.opengrep_rules("python", tmp_path) == frozenset({"py.one"})
    assert corpus_inventory.opengrep_rules("typescript", tmp_path) == frozenset({"ts.one"})
    assert "forepass.python.subprocess-shell-true" in corpus_inventory.opengrep_rules("python")


# ---- The corpus that ForePass ships ----

def test_each_case_of_the_shipped_corpus_names_a_line() -> None:
    for folder in sorted(item for item in corpus.corpus_root().iterdir() if item.is_dir()):
        assert corpus.read_cases(folder), folder


@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1",
                    reason="Set FOREPASS_IMAGE_TESTS=1 to run the corpus.")
def test_each_case_of_the_shipped_corpus_holds_with_the_pinned_tools(tmp_path: Path) -> None:
    outcome = corpus.run_corpus(out=str(tmp_path / "out"))
    for item in outcome.languages:
        assert (item.missed, item.false, item.unexpected, item.unchecked) == ([], [], [], []), outcome.report
    # Each rule of each tool that runs on Python, TypeScript, and C# has both cases, or an exemption. So a case that
    # stops holding shows as a gap here.
    for language in ("python", "typescript", "csharp"):
        item = next(item for item in outcome.languages if item.language == language)
        assert item.uninventoried == [] and item.left_out == {}, outcome.report
        assert {tool: gap for tool, gap in item.gaps.items() if gap != ([], [])} == {}, outcome.report


def test_the_report_follows_the_language_rules(tmp_path: Path) -> None:
    from test_report_language import _problems

    outcome = _run(tmp_path, _bandit(("B602", 11), ("B404", 1)), rules=frozenset({"bandit.B602", "bandit.B101"}))
    assert _problems(tmp_path / "out" / corpus.REPORT_NAME) == [], outcome.report


def test_a_generated_case_goes_only_into_the_copy(tmp_path: Path) -> None:
    from forepass.tracks import corpus_generated

    written = corpus_generated.write("python", tmp_path, "full")
    assert written[0] == "generated/b613_trojan_source.py"
    assert written[1:] and all(path.startswith("generated/secrets/") for path in written[1:])
    text = (tmp_path / written[0]).read_text(encoding="utf-8")
    assert chr(0x202E) in text and "# ruleid: bandit:bandit.B613" in text
    assert corpus.read_cases(tmp_path)[0] == corpus.Case(written[0], 6, "bandit", "bandit.B613", True)
    csharp = corpus_generated.write("csharp", tmp_path / "cs", "full")
    # The generated C# files build in a project of their own, so a compile error there hides no case of the corpus.
    assert "generated/Generated.csproj" in csharp
    project = (tmp_path / "cs" / "generated" / "Generated.csproj").read_text(encoding="utf-8")
    assert "<TargetFramework>net10.0</TargetFramework>" in project
    typescript = corpus_generated.write("typescript", tmp_path / "ts", "full")
    assert all(path.endswith(".ts") for path in typescript)
    # The security plugin's rules for hidden characters need a character that the repository refuses.
    bidi = (tmp_path / "ts" / "generated" / "security_bidi_characters.ts").read_text(encoding="utf-8")
    invisible = (tmp_path / "ts" / "generated" / "security_invisible_characters.ts").read_text(encoding="utf-8")
    assert chr(0x202E) in bidi and "// ruleid: eslint:security/detect-bidi-characters" in bidi
    assert chr(0x3164) in invisible and "// ruleid: eslint:security/detect-invisible-characters" in invisible
    assert not any(chr(0x3164) in path.read_text(encoding="utf-8") for path in corpus.corpus_root().rglob("*.ts"))
    # No file of the shipped corpus holds the character, since the repository refuses it.
    assert not any(chr(0x202E) in path.read_text(encoding="utf-8")
                   for path in corpus.corpus_root().rglob("*.py"))


# ---- Exemptions ----

def test_an_exemption_holds_only_for_its_version_and_excuses_its_rule(tmp_path: Path) -> None:
    path = tmp_path / "exemptions.toml"
    path.write_text('[[exemption]]\ntool = "bandit"\nrule = "bandit.B101"\nversion = "1.9.4"\nreason = "R."\n\n'
                    '[[exemption]]\ntool = "bandit"\nrule = "bandit.B102"\nversion = "0.1"\nreason = "R."\n',
                    encoding="utf-8")
    held, lapsed = corpus.holding(corpus.read_exemptions(path), full_lock())
    assert [item.rule for item in held] == ["bandit.B101"] and [item.rule for item in lapsed] == ["bandit.B102"]
    outcome = corpus.compare("python", [], [], {"bandit": "RAN"},
                             lambda _language, _tool: frozenset({"bandit.B101", "bandit.B102"}), held)
    assert outcome.gaps == {"bandit": (["bandit.B102"], ["bandit.B102"])}
    assert corpus.read_exemptions(tmp_path / "none.toml") == []


def test_an_exemption_with_no_reason_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "exemptions.toml"
    path.write_text('[[exemption]]\ntool = "bandit"\nrule = "bandit.B101"\nversion = "1.9.4"\n', encoding="utf-8")
    with pytest.raises(ForePassError, match="needs a tool, a rule, a version, and a reason"):
        corpus.read_exemptions(path)


def test_the_report_names_each_exemption_and_each_that_lapsed(tmp_path: Path) -> None:
    root = _corpus(tmp_path)
    (root / "exemptions.toml").write_text(
        '[[exemption]]\ntool = "bandit"\nrule = "bandit.B101"\nversion = "1.9.4"\nreason = "It cannot fire."\n\n'
        '[[exemption]]\ntool = "bandit"\nrule = "bandit.B103"\nversion = "0.1"\nreason = "Old."\n',
        encoding="utf-8")
    outcome = corpus.run_corpus(out=str(tmp_path / "out"), corpus=root, lock=full_lock(),
                                command_runner=RoutingRunner({"forepass/bandit": _bandit(("B602", 6))}),
                                inventory=_inventory(frozenset({"bandit.B602", "bandit.B101"})), generate=_none)
    assert outcome.exit_code == corpus.EXIT_PASSED, outcome.report
    assert "- `bandit:bandit.B101` in version 1.9.4. It cannot fire." in outcome.report
    assert "- `bandit:bandit.B103` in version 0.1. tools.lock pins another version" in outcome.report


def test_the_report_of_the_shipped_exemptions_follows_the_language_rules(tmp_path: Path) -> None:
    from test_report_language import _problems

    exemptions = corpus.read_exemptions(corpus.corpus_root() / corpus.EXEMPTIONS_NAME)
    report = tmp_path / "corpus.md"
    report.write_text(corpus.render_report(corpus.CorpusOutcome(exempted=exemptions), "full"), encoding="utf-8")
    assert exemptions and _problems(report) == []


# The analyzer packages whose versions the .NET exemptions rest on. tools.lock pins only the SDK line, 10.0, so a
# new analyzer version would leave each exemption holding. This table makes the change fail a test instead.
_DOTNET_EXEMPTION_PINS = {
    "RCS1200": ("Roslynator.Analyzers", "Roslynator"),
    "SCS0000": ("SecurityCodeScan.VS2019", "Security Code Scan"),
}


def test_each_dotnet_exemption_names_the_analyzer_version_that_the_image_pins() -> None:
    exemptions = {item.rule: item for item in corpus.read_exemptions(corpus.corpus_root() / corpus.EXEMPTIONS_NAME)
                  if item.tool == "dotnet"}
    props = (corpus.corpus_root().parent / "containers" / "dotnet" / "analyzers.props").read_text(encoding="utf-8")
    for rule, (package, name) in _DOTNET_EXEMPTION_PINS.items():
        pinned = re.search(rf'Include="{re.escape(package)}" Version="([^"]+)"', props)
        # A new version needs a new probe, and a reason that names the version it tested.
        assert pinned and f"{name} {pinned.group(1)}" in exemptions[rule].reason, rule


def test_each_exemption_of_the_shipped_corpus_holds_for_the_pinned_tools() -> None:
    exemptions = corpus.read_exemptions(corpus.corpus_root() / corpus.EXEMPTIONS_NAME)
    held, lapsed = corpus.holding(exemptions, full_lock())
    assert exemptions and lapsed == [], lapsed
