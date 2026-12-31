#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7dc113d0-2a39-40e4-b33d-43ed2cb7113a
# Created: 2026

# COMPONENT: ForePassLanguageCheck
# PURPOSE: Checks Markdown prose against the limits of instructions/LANGUAGE.md that a script can check.
# RELATES: [[ForePassUserDocs]]
# FLOW: Markdown files -> paragraphs, list items, and table cells -> sentences -> one line per problem
# SECURITY: Reads the named files only. A maintainer or an agent runs it. ForePass itself never runs it.

"""Checks Markdown prose against the limits of LANGUAGE.md that a script can check.

It reports a sentence over 25 words, a paragraph over six sentences, a
semicolon, a contraction, an em dash, a Latin abbreviation, and a phrasal
verb that LANGUAGE.md names, such as "leave out" or "turn off". It skips code
blocks and code spans. A table cell counts as its own unit, and is exempt from
the paragraph limit.

A script cannot check every rule of LANGUAGE.md. A clean result does not show
that the text is plain, accurate, or well ordered.

Usage:
    scripts/check_language.py docs/forepass/*.md
    scripts/check_language.py --since <commit> docs/forepass/*.md

With `--since`, it checks only the units that hold a line that changed since
the commit. It exits with status 1 when it finds a problem.
"""

import argparse
import re
import subprocess
import sys
from collections.abc import Iterator

MAX_WORDS = 25
MAX_SENTENCES = 6
_PHRASAL = re.compile(
    r"\b(leaves?|left|leaving|turns?|turned|turning|look(?:s|ed)?|call(?:s|ed)?|set(?:s)?|find(?:s)?|carr(?:y|ies|ied)"
    r"|point(?:s|ed)?|gives?)\s+(?:(?:it|them|that|both|(?:a|an|the|this|each|its)\s+[\w-]+)\s+)?"
    r"(out|off|on|into|up|way)\b",
    re.IGNORECASE,
)
_PHRASAL_PAIRS = {
    ("leave", "out"), ("turn", "off"), ("turn", "on"), ("look", "into"), ("call", "off"), ("set", "up"),
    ("find", "out"), ("carry", "out"), ("point", "out"), ("give", "way"),
}
_CONTRACTION = re.compile(r"\b\w+(?:n't|'re|'ll|'ve|'d)\b|\b(?:it's|that's|there's|let's|what's)\b", re.IGNORECASE)
_LATIN = re.compile(r"(?<!\w)(?:e\.g\.|i\.e\.|etc\.|vs\.)", re.IGNORECASE)
# A sentence ends at ".", "!", or "?" before a space. A version such as 3.9 has no space after its dot.
_SENTENCE_END = re.compile(r"(?:(?<=[.!?])|(?<=[.!?][\"”’)]))\s+(?=\S)")
_STEMS = {"leaves": "leave", "left": "leave", "leaving": "leave", "turns": "turn", "turned": "turn",
          "turning": "turn", "looks": "look", "looked": "look", "calls": "call", "called": "call", "sets": "set",
          "finds": "find", "carries": "carry", "carried": "carry", "points": "point", "pointed": "point",
          "gives": "give"}


def _changed_lines(base: str, path: str) -> set[int]:
    """Returns the line numbers of a file that changed since a commit."""
    diff = subprocess.run(["git", "diff", "-U0", base, "--", path], capture_output=True, text=True, check=False)
    changed, line = set(), 0
    for row in diff.stdout.splitlines():
        hunk = re.match(r"@@ -\S+ \+(\d+)", row)
        if hunk:
            line = int(hunk.group(1))
        elif row.startswith("+") and not row.startswith("+++"):
            changed.add(line)
            line += 1
        elif not row.startswith("-"):
            line += 1
    return changed


def _units(lines: list[str]) -> Iterator[tuple[int, int, str, bool]]:
    """Yields the first line, last line, text, and whether it is a table cell, of each unit of prose."""
    block: list[str] = []
    start = 0
    in_code = False

    def flush(end: int) -> Iterator[tuple[int, int, str, bool]]:
        if block:
            yield start, end, " ".join(block), False
            block.clear()

    for number, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if stripped.startswith("```"):
            yield from flush(number - 1)
            in_code = not in_code
            continue
        if in_code:
            continue
        if stripped.startswith("|"):
            yield from flush(number - 1)
            for cell in stripped.strip("|").split("|"):
                if cell.strip() and not set(cell.strip()) <= set("-: "):
                    yield number, number, cell.strip(), True
            continue
        if not stripped or stripped.startswith(("#", "<!--", "-->", ">")):
            yield from flush(number - 1)
            continue
        if re.match(r"^(?:[-*]|\d+\.)\s", stripped):
            yield from flush(number - 1)
        if not block:
            start = number
        block.append(re.sub(r"^(?:[-*]|\d+\.)\s+", "", stripped))
    yield from flush(len(lines))


def _prose(text: str) -> str:
    """Returns the text with each code span replaced by one word, and each link by its label."""
    text = re.sub(r"`[^`]*`", "CODE", text)
    return re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)


def check(path: str, changed: set[int] | None) -> list[str]:
    """Returns one line for each problem of a file."""
    problems = []
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    for first, last, text, cell in _units(lines):
        if changed is not None and not any(first <= number <= last for number in changed):
            continue
        prose = _prose(text)
        sentences = [sentence for sentence in _SENTENCE_END.split(prose) if sentence.strip()]
        if len(sentences) > MAX_SENTENCES and not cell:
            problems.append(f"{path}:{first}: a paragraph of {len(sentences)} sentences")
        for sentence in sentences:
            words = len(re.findall(r"[\w'’-]+", sentence))
            if words > MAX_WORDS:
                problems.append(f"{path}:{first}: a sentence of {words} words: {sentence}")
        for name, pattern in (("a semicolon", re.compile(";")), ("a contraction", _CONTRACTION),
                              ("an em dash", re.compile("—")), ("a Latin abbreviation", _LATIN)):
            match = pattern.search(prose)
            if match:
                problems.append(f"{path}:{first}: {name}: {prose[max(0, match.start() - 60):match.end() + 60]}")
        for match in _PHRASAL.finditer(prose):
            verb = match.group(1).lower()
            if (_STEMS.get(verb, verb), match.group(2).lower()) in _PHRASAL_PAIRS:
                problems.append(f"{path}:{first}: a phrasal verb: {match.group(0)}")
    return problems


def main() -> int:
    """Checks each named file and prints each problem."""
    parser = argparse.ArgumentParser(description="Checks Markdown prose against the LANGUAGE.md limits.")
    parser.add_argument("--since", help="Check only the units that changed since this commit.")
    parser.add_argument("files", nargs="+")
    arguments = parser.parse_args()
    problems = []
    for path in arguments.files:
        changed = _changed_lines(arguments.since, path) if arguments.since else None
        problems.extend(check(path, changed))
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
