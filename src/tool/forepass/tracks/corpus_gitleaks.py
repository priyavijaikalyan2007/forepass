# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a2336284-4b0c-400b-a8dc-61dc0679108a
# Created: 2026

# COMPONENT: ForePassCorpusGitleaks
# PURPOSE: Reads the default rules of the pinned gitleaks from its own binary, and builds a planted secret and a near
#          miss for each rule (#300).
# RELATES: [[ForePassCorpusSecrets]] [[ForePassCorpusRegex]] [[ForePassGitleaksRunner]]
# FLOW: the pinned image -> default_config -> cases(config) -> the files of corpus_secrets
# SECURITY: The image runs offline and read-only. Each value is random, and no service issued it.

"""The gitleaks cases of the fixture corpus.

gitleaks compiles its default rules into its binary as one block of TOML text.
ForePass extends those rules and disables none, so the block is both the
inventory and the source of each case. Nothing of it is copied into the
repository: each corpus run reads it from the pinned image.

For each rule, `cases` draws a string that the rule's pattern matches, and
checks the whole file with the same steps that gitleaks takes: the keyword,
the pattern, the secret's group, the entropy, and each allowlist. The rule
must report the planted line and no other. A draw that fails takes the next
seed. The near miss is the same line with a shorter secret, a secret with no
entropy, or the secret alone, whichever gitleaks would not report.
"""

from __future__ import annotations

import random
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

from forepass.tracks import corpus_regex

# The start of the default config in the binary. The binary's next byte after the config is a NUL, which some tools
# drop, so the config ends at the first control character or the first byte that is not text.
CONFIG_START = 'title = "gitleaks config"'
_CONFIG_END = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]")
_TRIES = 200


@dataclass(frozen=True)
class Case:
    """The files of one gitleaks rule, by their names, which hold its planted secret and its near miss."""

    rule: str
    files: dict[str, str]


# Builds the file of a rule from its two lines: the rule, the planted line, the near miss, whether each line names
# itself, and the file's name. Returns the text and the number of each line, or None when the text does not read as
# its two cases.
Render = Callable[[str, str, str, bool, str], "tuple[str, int, int] | None"]
# Builds the files of a rule that matches a file's name alone: the rule, and the names of the file that it reports and
# of the file that it does not.
RenderNames = Callable[[str, str, str], dict[str, str]]


def read_config(binary_text: str) -> dict | None:
    """Returns the default config from the text of the gitleaks binary, or None when it holds none."""
    start = binary_text.find(CONFIG_START)
    if start < 0:
        return None
    end = _CONFIG_END.search(binary_text, start)
    try:
        config = tomllib.loads(binary_text[start:end.start() if end else len(binary_text)])
    except tomllib.TOMLDecodeError:
        return None
    rules = config.get("rules")
    return config if isinstance(rules, list) and rules else None


def rule_ids(config: dict) -> frozenset[str]:
    """Returns ForePass's rule for each default rule, such as secret.github-pat."""
    return frozenset(f"secret.{rule['id']}" for rule in config["rules"] if isinstance(rule, dict) and "id" in rule)


def cases(config: dict, name: str, render: Render, render_names: RenderNames) -> tuple[list[Case], list[str]]:
    """Builds the files of each rule.

    A rule with a pattern gets one file, named `name` unless the rule asks for a file name of its own. The file must
    give a finding of its rule on the planted line and on no other line, by the steps of gitleaks. A rule that matches
    a file's name alone gets a file that it reports and a file that it does not.

    Returns:
        The cases, and the id of each rule that no draw satisfied, which the report then lists as a gap.
    """
    built, failed = [], []
    for rule in config["rules"]:
        if "regex" in rule:
            case = _case(rule, config, _file_name(rule, name), render)
        else:
            case = _name_case(rule, render_names)
        if case is None:
            failed.append(rule["id"])
        else:
            built.append(case)
    return built, failed


def _file_name(rule: dict, name: str) -> str:
    """Returns a file name that the rule's path pattern matches, in a folder of the rule's own, or the given name."""
    if not rule.get("path"):
        return name
    drawn = corpus_regex.sample(corpus_regex.to_python(rule["path"]), random.Random(f"gitleaks:{rule['id']}:path"))
    base = drawn.text.lstrip("/").lower()
    folder = name.rsplit("/", 1)[0]
    return f"{folder}/{rule['id'].replace('-', '_')}/{'case' + base if base.startswith('.') else base}"


def _name_case(rule: dict, render_names: RenderNames) -> Case | None:
    path = rule.get("path")
    if not path:
        return None
    pattern = _compiled(path)
    name = _file_name(rule, "generated/secrets/gitleaks/case")
    other = name + ".txt"
    if pattern is None or not pattern.search(name) or pattern.search(other):
        return None
    return Case(f"secret.{rule['id']}", render_names(f"secret.{rule['id']}", name, other))


def _case(rule: dict, config: dict, path: str, render: Render) -> Case | None:
    pattern = _compiled(rule["regex"])
    if pattern is None:
        return None
    group = int(rule.get("secretGroup", 0) or 1)
    rule_id = f"secret.{rule['id']}"
    for attempt in range(_TRIES):
        rng = random.Random(f"gitleaks:{rule['id']}:{attempt}")
        try:
            drawn = corpus_regex.sample(pattern.pattern, rng, secret_group=group, secret_length=32,
                                        alphabet=corpus_regex.COMMENT_SAFE)
        except corpus_regex.SampleError:
            continue  # The draw took a branch that it cannot draw, such as a line break, so take the next seed.
        line = drawn.text
        keywords = rule.get("keywords", [])
        offset = 0
        if keywords and not any(keyword.lower() in line.lower() for keyword in keywords):
            # gitleaks looks for a keyword anywhere in the file, and some patterns do not hold one.
            line = f"{keywords[0]} {line}"
            offset = len(keywords[0]) + 1
        span = drawn.groups.get(group)
        clean = _near_miss(rule, config, line, (span[0] + offset, span[1] + offset) if span else None, path)
        if clean is None:
            continue
        for here in (False, True):
            built = render(rule_id, line, clean, here, path)
            if built is not None and report_lines(rule, config, built[0], path) == {built[1]}:
                return Case(rule_id, {path: built[0]})
    return None


def _near_miss(rule: dict, config: dict, line: str, span: tuple[int, int] | None, path: str) -> str | None:
    """Returns a line close to the planted one that gitleaks would not report."""
    start, end = span or (0, len(line))
    secret = line[start:end]
    candidates = [
        line[:start] + secret[: max(1, len(secret) // 2)] + line[end:],
        line[:start] + secret[:3] + line[end:],
        line[:start] + "x" * len(secret) + line[end:],
        secret[: max(1, len(secret) // 2)],
    ]
    for candidate in candidates:
        if candidate != line and not report_lines(rule, config, candidate, path):
            return candidate
    return None


def report_lines(rule: dict, config: dict, text: str, path: str) -> set[int]:
    """Returns the line of each finding that gitleaks would give the text with the rule, by the steps of detect.go.

    gitleaks matches each pattern against the whole file, so a match can start on one line and end on a later one. A
    finding's line is the line where its match starts.
    """
    keywords = [keyword.lower() for keyword in rule.get("keywords", [])]
    if keywords and not any(keyword in text.lower() for keyword in keywords):
        return set()
    if rule.get("path") and not (_compiled(rule["path"]) or re.compile("$^")).search(path):
        return set()
    pattern = _compiled(rule["regex"])
    if pattern is None:
        return set()
    lines = set()
    for match in pattern.finditer(text):
        found = match.group(0).strip("\n")
        groups = pattern.search(found)
        secret = found
        if groups is not None and groups.lastindex:
            wanted = int(rule.get("secretGroup", 0) or 0)
            secret = (groups.group(wanted) or "") if wanted else next((value for value in groups.groups() if value),
                                                                      found)
        if rule.get("entropy") and corpus_regex.entropy(secret) <= float(rule["entropy"]):
            continue
        start = text.rfind("\n", 0, match.start()) + 1
        end = text.find("\n", match.start())
        line = text[start:end if end >= 0 else len(text)]
        allowlists = [config.get("allowlist", {}), *rule.get("allowlists", [])]
        if any(_allowed(allowlist, secret, found, line, path) for allowlist in allowlists if allowlist):
            continue
        lines.add(text.count("\n", 0, match.start()) + 1)
    return lines


def _allowed(allowlist: dict, secret: str, match: str, line: str, path: str) -> bool:
    target = {"match": match, "line": line}.get(allowlist.get("regexTarget", ""), secret)
    regexes = [_compiled(pattern) for pattern in allowlist.get("regexes", [])]
    regex_allowed = any(pattern is not None and pattern.search(target) for pattern in regexes)
    stopword = any(word.lower() in secret.lower() for word in allowlist.get("stopwords", []))
    if allowlist.get("condition", "").upper() == "AND":
        checks = []
        if allowlist.get("paths"):
            checks.append(any(re.search(corpus_regex.to_python(item), path) for item in allowlist["paths"]))
        if allowlist.get("regexes"):
            checks.append(regex_allowed)
        if allowlist.get("stopwords"):
            checks.append(stopword)
        return bool(checks) and all(checks)
    return regex_allowed or stopword


@lru_cache(maxsize=None)
def _compiled(pattern: str) -> re.Pattern[str] | None:
    try:
        return re.compile(corpus_regex.to_python(pattern))
    except re.error:
        return None
