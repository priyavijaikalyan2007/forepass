# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9dd9a3b3-1e24-40ed-86e6-72789574a7f7
# Created: 2026

# COMPONENT: ForePassCorpusGitleaksTests
# PURPOSE: Tests of the RE2 sampler and of the gitleaks cases of the fixture corpus (#300).
# RELATES: [[ForePassCorpusRegex]] [[ForePassCorpusGitleaks]] [[ForePassCorpusSecrets]]
# FLOW: pytest -> to_python, sample, read_config, report_lines, the gitleaks files of a small config of its own
# SECURITY: Writes nothing. No container starts. The small config names no real provider, and no test prints a value.

"""Tests of the RE2 sampler and of the gitleaks cases."""

from __future__ import annotations

import random
import re

import pytest

from forepass.core import process
from forepass.tracks import corpus, corpus_gitleaks, corpus_inventory, corpus_regex, corpus_secrets
from tool_outputs import full_lock

# A small config in the form of gitleaks' default config, with a rule of each kind.
_CONFIG = r"""title = "gitleaks config"

[allowlist]
stopwords = ["abcdefghijklmnopqrstuvwxyz"]
regexes = ['''^(?:true|false)$''']

[[rules]]
id = "demo-token"
regex = '''\b(demo_[a-z0-9]{24})\b'''
keywords = ["demo_"]
entropy = 3

[[rules]]
id = "demo-curl"
regex = '''\bdemo\b(?:.*|.*(?:[\r\n]{1,2}.*){1,5})[ \t]--token=([a-z0-9]{16})'''
keywords = ["demo"]

[[rules]]
id = "demo-php"
regex = '''(?i)["']secret_key["']\s*=>\s*["'](sk_[a-z0-9]{20})["']'''
path = '''(?i)\.php$'''
keywords = ["sk_"]

[[rules]]
id = "demo-store"
path = '''(?i)\.p12$'''

# One branch needs a line break, which no line can hold, so each draw takes the other branch.
[[rules]]
id = "demo-lines"
regex = '''\bq(?:[\r\n]x|y)([a-z0-9]{16})'''
keywords = ["q"]

# Each draw needs a line break, so the rule gets no file.
[[rules]]
id = "demo-break"
regex = '''\bq[\r\n]([a-z0-9]{16})'''
keywords = ["q"]

# Each draw reads as an annotation of the corpus, so the rule gets no file.
[[rules]]
id = "demo-annotation"
regex = '''(ok: [a-z]{3}:[a-z]{3} [a-z0-9]{16})'''
keywords = ["ok"]
"""


def _config() -> dict:
    config = corpus_gitleaks.read_config(_CONFIG + "\n\x00\x00binary")
    assert config is not None
    return config


def _rule(rule_id: str) -> dict:
    return next(rule for rule in _config()["rules"] if rule["id"] == rule_id)


# ---- The RE2 sampler ----

@pytest.mark.parametrize(("pattern", "matching", "other"), [
    ("a(?i)b", "aB", "AB"),
    ("(?:a(?i)b|c)", "C", "A"),
    ("x(?i)a|b", "B", "y"),
    ("(?:\"(?i)k\"|'(?i)k')", "'K'", "\"K'"),
])
def test_an_inline_flag_holds_to_the_end_of_its_group_across_each_alternative(pattern: str, matching: str,
                                                                             other: str) -> None:
    converted = re.compile(corpus_regex.to_python(pattern))
    assert converted.fullmatch(matching) and not converted.fullmatch(other)


def test_a_posix_class_and_the_end_of_text_become_python_syntax() -> None:
    # Python 3.11 refuses RE2's \z, so the conversion writes \Z.
    assert corpus_regex.to_python(r"[[:alnum:]]{3}\z") == r"[a-zA-Z0-9]{3}\Z"


def test_a_class_of_line_breaks_alone_cannot_be_drawn() -> None:
    with pytest.raises(corpus_regex.SampleError):
        corpus_regex.sample(r"a[\r\n]b", random.Random(1))


@pytest.mark.parametrize("seed", range(8))
def test_an_alternation_gives_way_to_a_branch_that_can_be_drawn(seed: int) -> None:
    # TruffleHog's keyword prefix is such an alternation: (?:.|[\n\r]).
    drawn = corpus_regex.sample(r"k(?:[\r\n]|.)(?:[\r\n]x|y)z", random.Random(seed))
    assert drawn.text == "k.yz"


def test_a_repeat_that_may_draw_nothing_draws_once_before_a_word_boundary() -> None:
    pattern = r"(?i:demo)(?:.|[\n\r]){0,40}?\b([a-z0-9]{8})\b"
    for seed in range(8):
        drawn = corpus_regex.sample(corpus_regex.to_python(pattern), random.Random(seed))
        assert drawn.text.startswith("demo.")
        assert re.search(corpus_regex.to_python(pattern), drawn.text)


@pytest.mark.parametrize("pattern", [
    r"\b(ghx_[A-Za-z0-9]{36})\b",
    r"(?i)[\w.-]{0,50}?(?:demo)(?:[ \t\w.-]{0,20})[\s'\"]{0,3}(?:=|>|:{1,3}=)[\x60'\"\s=]{0,5}([a-z0-9]{40})"
    r"(?:[\x60'\"\s;]|$)",
    r"hooks.example.com/services/[A-Za-z0-9+/]{43,56}",
    r"(?:[^a-z]x){2}\d+",
])
def test_each_drawn_string_matches_its_pattern_on_one_line(pattern: str) -> None:
    for seed in range(20):
        drawn = corpus_regex.sample(corpus_regex.to_python(pattern), random.Random(seed))
        assert re.search(corpus_regex.to_python(pattern), drawn.text), drawn.text
        assert "\n" not in drawn.text and "\r" not in drawn.text


def test_the_secret_takes_its_length_and_letters_while_the_rest_stays_short() -> None:
    drawn = corpus_regex.sample(r"a.b(.{8,})", random.Random(1), secret_group=1, secret_length=24)
    start, end = drawn.groups[1]
    assert drawn.text[:3] == "a.b" and end - start == 24
    assert drawn.text[start:end].isalnum()
    assert corpus_regex.sample(r"a.b(.{8,})", random.Random(1), secret_group=1).text == drawn.text


def test_a_class_with_no_member_that_the_sampler_may_draw_is_refused() -> None:
    with pytest.raises(corpus_regex.SampleError):
        corpus_regex.sample("[\"']", random.Random(1))
    assert corpus_regex.sample("[\"']", random.Random(1), alphabet=corpus_regex.COMMENT_SAFE).text in ("\"", "'")


def test_entropy_counts_bits_for_each_character() -> None:
    assert corpus_regex.entropy("") == 0 and corpus_regex.entropy("aaaa") == 0
    assert corpus_regex.entropy("abcd") == pytest.approx(2.0)


# ---- The config ----

def test_the_config_ends_at_the_first_byte_that_is_not_text() -> None:
    assert [rule["id"] for rule in _config()["rules"]] == [
        "demo-token", "demo-curl", "demo-php", "demo-store", "demo-lines", "demo-break", "demo-annotation"]
    # A tool that drops the NUL byte leaves the next control character as the end.
    assert corpus_gitleaks.read_config(_CONFIG + "\n\x01\x02junk = [") is not None
    assert corpus_gitleaks.read_config("no config") is None
    assert corpus_gitleaks.read_config('title = "gitleaks config"\nrules = []\n') is None
    assert corpus_gitleaks.rule_ids(_config()) == frozenset(
        {"secret.demo-token", "secret.demo-curl", "secret.demo-php", "secret.demo-store", "secret.demo-lines",
         "secret.demo-break", "secret.demo-annotation"})


# ---- The steps of gitleaks ----

def test_a_finding_needs_the_keyword_the_entropy_and_no_allowlist() -> None:
    config, rule = _config(), _rule("demo-token")
    assert corpus_gitleaks.report_lines(rule, config, "x\ndemo_a1b2c3d4e5f6g7h8i9j0k1l2\n", "a.py") == {2}
    # Too little entropy.
    assert corpus_gitleaks.report_lines(rule, config, "demo_aaaaaaaaaaaaaaaaaaaaaaaa", "a.py") == set()
    # No keyword: the pattern holds one, so a line without it cannot match either.
    assert corpus_gitleaks.report_lines(rule, config, "x_a1b2c3d4e5f6g7h8i9j0k1l2", "a.py") == set()
    # A global stopword.
    stop = dict(config, allowlist={"stopwords": ["a1b2"]})
    assert corpus_gitleaks.report_lines(rule, stop, "demo_a1b2c3d4e5f6g7h8i9j0k1l2", "a.py") == set()


def test_a_match_with_no_keyword_in_the_file_gives_no_finding() -> None:
    rule = dict(_rule("demo-token"), keywords=["zzz"])
    assert corpus_gitleaks.report_lines(rule, _config(), "demo_a1b2c3d4e5f6g7h8i9j0k1l2", "a.py") == set()
    assert corpus_gitleaks.report_lines(rule, _config(), "zzz demo_a1b2c3d4e5f6g7h8i9j0k1l2", "a.py") == {1}


def test_an_allowlist_with_the_and_condition_needs_each_check() -> None:
    rule = dict(_rule("demo-token"), allowlists=[{"condition": "AND", "paths": [r"\.md$"], "regexes": ["a1b2"]}])
    text = "demo_a1b2c3d4e5f6g7h8i9j0k1l2"
    assert corpus_gitleaks.report_lines(rule, _config(), text, "a.py") == {1}
    assert corpus_gitleaks.report_lines(rule, _config(), text, "a.md") == set()


def test_a_match_that_spans_lines_counts_on_the_line_where_it_starts() -> None:
    text = "# ruleid: gitleaks:secret.demo-curl\n# demo --token=a1b2c3d4e5f6g7h8\n"
    assert corpus_gitleaks.report_lines(_rule("demo-curl"), _config(), text, "a.py") == {1}


def test_a_rule_with_a_path_reports_only_a_file_that_the_path_matches() -> None:
    text = "'secret_key' => 'sk_a1b2c3d4e5f6g7h8i9j0'"
    assert corpus_gitleaks.report_lines(_rule("demo-php"), _config(), text, "x/case.php") == {1}
    assert corpus_gitleaks.report_lines(_rule("demo-php"), _config(), text, "x/case.py") == set()


# ---- The files ----

def test_each_rule_gets_files_whose_cases_hold_by_the_steps_of_gitleaks() -> None:
    files = corpus_secrets._gitleaks_files(_config(), "#", ".py")
    # The rules whose draws need a line break or read as annotations get no file, and the report lists them as gaps.
    assert sorted(files) == [
        "secrets/gitleaks/demo_curl.py", "secrets/gitleaks/demo_lines.py", "secrets/gitleaks/demo_php/case.php",
        "secrets/gitleaks/demo_store/case.p12", "secrets/gitleaks/demo_store/case.p12.txt",
        "secrets/gitleaks/demo_token.py",
    ]
    for name, text in files.items():
        cases = corpus.read_cases_of_text(name, text)
        rule = _rule(cases[0].rule.removeprefix("secret."))
        if "regex" not in rule:
            assert [(case.line, case.defective) for case in cases] in ([(0, True)], [(0, False)])
            continue
        defective = [case.line for case in cases if case.defective]
        assert corpus_gitleaks.report_lines(rule, _config(), text, "generated/" + name) == set(defective), name
        assert "corpus-allow: generic-secrets" in text


def test_a_file_whose_drawn_line_reads_as_an_annotation_is_refused() -> None:
    rule = "secret.demo-token"
    assert corpus_secrets.render_case("gitleaks", "#", rule, "demo_a1", "demo_a", False, "a.py") is not None
    annotation = "ok: ruff:ruff.F401"
    assert corpus_secrets.render_case("gitleaks", "#", rule, annotation, "demo_a", False, "a.py") is None


def test_a_rule_whose_name_holds_its_keyword_names_its_own_lines() -> None:
    text = corpus_secrets._gitleaks_files(_config(), "#", ".py")["secrets/gitleaks/demo_curl.py"]
    assert "# here-ruleid: gitleaks:secret.demo-curl" in text and "# here-ok: gitleaks:secret.demo-curl" in text


def test_a_rule_for_a_file_of_another_kind_writes_that_kind_of_comment() -> None:
    files = corpus_secrets._gitleaks_files(_config(), "#", ".py")
    php = next(text for name, text in files.items() if name.endswith(".php"))
    assert php.startswith("<?php\n") and "// ruleid: gitleaks:secret.demo-php" in php
    names = [name for name in files if "demo_store" in name]
    assert any(re.search(r"\.p12$", name) for name in names) and any(name.endswith(".txt") for name in names)


def test_a_rule_of_an_uncommon_provider_runs_only_in_the_full_set() -> None:
    files = corpus_secrets._gitleaks_files(_config(), "#", ".py")
    assert all("corpus-set: full" in text for text in files.values())
    assert corpus_secrets.is_common("github-pat") and corpus_secrets.is_common("aws")
    assert not corpus_secrets.is_common("demo-token") and not corpus_secrets.is_common("awsome-key")


# ---- The inventory ----

class _Image:
    def __init__(self, stdout: str, exit_code: int = 0) -> None:
        self.stdout, self.exit_code, self.calls = stdout, exit_code, []

    def run(self, args: list[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        return process.CommandResult(exit_code=self.exit_code, stdout=self.stdout, stderr="")


def test_the_gitleaks_inventory_reads_the_config_from_the_binary_offline_and_once() -> None:
    image = _Image("junk\n" + _CONFIG + "\n" + chr(0xFFFD) * 2 + "A")
    inventory = corpus_inventory.Inventory(full_lock(), image, "docker")
    assert inventory("python", "gitleaks") == corpus_gitleaks.rule_ids(_config())
    assert inventory.gitleaks_config() is not None and len(image.calls) == 1
    assert "--network" in image.calls[0] and "none" in image.calls[0] and "/usr/bin/gitleaks" in image.calls[0][-1]


def test_a_gitleaks_image_that_fails_gives_no_inventory() -> None:
    inventory = corpus_inventory.Inventory(full_lock(), _Image("", exit_code=1), "docker")
    assert inventory("python", "gitleaks") is None and inventory.gitleaks_config() is None
