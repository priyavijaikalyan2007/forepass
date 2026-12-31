# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 726b88fd-f67e-4c23-aa01-c91c007cf4f4
# Created: 2026

# COMPONENT: ForePassCorpusTrufflehog
# PURPOSE: Plants a secret and a near miss for each default detector of the pinned TruffleHog, and keeps each draw
#          that the pinned binary reports as planted (#300).
# RELATES: [[ForePassCorpusSecrets]] [[ForePassCorpusRegex]] [[ForePassCorpusTrufflehogTable]]
#          [[ForePassCorpusTrufflehogRecipes]]
# FLOW: corpus/trufflehog-detectors.toml -> draw per detector -> render -> the pinned binary -> the files that hold
# SECURITY: Each value is drawn from a seeded generator, and no service issued it. The binary runs with no network,
#           and with no verification, so no value reaches a live service.

"""Plants a secret for each default detector of TruffleHog.

The table `corpus/trufflehog-detectors.toml` lists the default detectors of
the pinned TruffleHog, with each one's keywords and patterns. A script
derives it from TruffleHog's source at the pinned tag.

For each detector, a draw writes a line that each of its patterns matches,
and a near miss that breaks each part's secret, so that no pattern matches it. TruffleHog checks a
value with steps that its patterns do not show, such as a checksum or a
decoded part. So the pinned binary decides. The run scans each draw with it,
and draws again for each detector that it did not report on the planted
line alone. A detector that no draw satisfies gets no file, and the report
lists its rule as a gap.
"""

from __future__ import annotations

import random
import re
import string
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from forepass.tracks import corpus_regex, corpus_trufflehog_recipes

TABLE_NAME = "trufflehog-detectors.toml"
FOLDER = "secrets/trufflehog"

# The layouts of a detector's case files, attempt by attempt. "lines" puts each annotation above its case, and "here"
# on its case's line. "first" puts the planted line and the near miss each on the first line of a file of its own.
# TruffleHog reports the line where the reported value first stands, and the first line when the value is not in the
# text, such as a user and a password joined by a colon.
LAYOUTS = ("lines", "here", "first")
# The draws for each detector: three in each layout. From the fourth attempt on, a secret holds letters and digits
# alone, since a URL's parts break on a drawn @ or colon.
_ATTEMPTS = 9
# The draws of one pattern until one matches it. A draw can miss its own pattern, such as a class with a hyphen next to
# a word boundary.
_LOCAL_TRIES = 20
_ALNUM = frozenset(string.ascii_letters + string.digits)

# A finding of the binary: the detector's name, the file in the scanned folder, and the line.
Finding = tuple[str, str, int]
# Scans the files, by their path, with the pinned binary, and returns its findings, or None when the binary cannot run.
Oracle = Callable[[dict[str, str]], "list[Finding] | None"]
# Builds the case files of a draw from the rule, the planted line, the near miss, the layout, and the file's name.
# Returns each file's text, by its name, with the lines where the detector must report and no other, or None.
Render = Callable[[str, str, str, str, str], "dict[str, tuple[str, frozenset[int]]] | None"]


@dataclass(frozen=True)
class Draw:
    """A planted line, and a near miss that breaks its secret."""

    defective: str
    clean: str


def read_table(path: Path) -> dict | None:
    """Returns the table of detectors, or None when it does not exist."""
    if not path.is_file():
        return None
    return tomllib.loads(path.read_text(encoding="utf-8"))


def rule_of(detector: dict) -> str:
    """Returns ForePass's rule for a detector, as the normalizer names it from TruffleHog's DetectorName."""
    return f"secret.{detector['name'].lower()}"


def rule_ids(table: dict) -> frozenset[str]:
    """Returns the rule of each detector. Detectors of several versions share their name, and so their rule."""
    return frozenset(rule_of(detector) for detector in table["detector"])


def file_name(detector: dict, suffix: str) -> str:
    """Returns the case file of a detector, named by its package, such as secrets/trufflehog/aws_access_keys.py."""
    slug = detector["package"].removeprefix("pkg/detectors/").replace("/", "_")
    return f"{FOLDER}/{slug}{suffix}"


def draw(detector: dict, attempt: int) -> Draw | None:
    """Draws a planted line and a near miss for a detector, or None when no pattern can be drawn.

    A detector with a recipe in `corpus_trufflehog_recipes` takes its lines from the recipe.
    """
    rng = random.Random(f"trufflehog:{detector['package']}:{attempt}")
    recipe = corpus_trufflehog_recipes.RECIPES.get(detector["package"])
    if recipe is not None:
        return Draw(*recipe(rng))
    alphabet = corpus_regex.COMMENT_SAFE if attempt < len(LAYOUTS) else _ALNUM
    parts: list[tuple[re.Pattern, corpus_regex.Sample]] = []
    for pattern in detector["patterns"].values():
        drawn = _draw_pattern(corpus_regex.to_python(pattern), rng, alphabet)
        if drawn is not None:
            parts.append(drawn)
    if not parts:
        return None
    texts = [sample.text for _compiled, sample in parts]
    keywords = detector.get("keywords", [])
    joined = " ".join(texts)
    # TruffleHog runs a detector only on a chunk that holds one of its keywords.
    prefix = "" if not keywords or any(word.lower() in joined.lower() for word in keywords) else f"{keywords[0]} = "
    # A pattern that the near miss still matches would fire on it, or pair it with a part of the planted line, so the
    # near miss breaks the secret of each part, until no pattern matches it. A broad pattern, such as a user name of
    # any word, matches each such break. Then the part breaks its own pattern, or stays as it is when nothing breaks
    # it, and the binary decides. TruffleHog reports such a detector only when it finds each part.
    compiled = [pattern for pattern, _sample in parts]
    broken_parts = []
    for own, sample in parts:
        candidates = list(_near_misses(sample))
        broken = next((text for text in candidates if not any(item.search(text) for item in compiled)), None) or \
            next((text for text in candidates if not own.search(text)), sample.text)
        broken_parts.append(broken)
    if broken_parts == texts:
        return None
    return Draw(prefix + joined, prefix + " ".join(broken_parts))


def _draw_pattern(python: str, rng: random.Random,
                  alphabet: frozenset[str]) -> tuple[re.Pattern, corpus_regex.Sample] | None:
    try:
        compiled = re.compile(python)
    except re.error:
        return None
    for _ in range(_LOCAL_TRIES):
        try:
            drawn = corpus_regex.sample(python, rng, secret_length=32, alphabet=alphabet)
        except corpus_regex.SampleError:
            return None
        if compiled.search(drawn.text):
            return compiled, drawn
    return None


def _near_misses(sample: corpus_regex.Sample) -> Iterable[str]:
    """Yields lines that break the secret of a draw and keep the rest, such as the keyword before it."""
    start, end = sample.groups.get(1) or (0, len(sample.text))
    if start == end:
        start, end = 0, len(sample.text)
    secret = sample.text[start:end]
    for broken in (secret[: max(1, len(secret) // 2)], secret[:3], "x" * len(secret)):
        yield sample.text[:start] + broken + sample.text[end:]


def calibrate(detectors: list[dict], render: Render, oracle: Oracle,
              suffix: str) -> tuple[dict[str, str], list[str]]:
    """Returns the files of each detector that the binary reports on its planted line alone, by the file's path.

    Each attempt draws again for the detectors that no earlier attempt satisfied, and scans all of them in one run.

    Returns:
        The files, and the package of each detector that no draw satisfied.
    """
    files: dict[str, str] = {}
    pending = list(detectors)
    for attempt in range(_ATTEMPTS):
        batch: dict[str, tuple[dict, dict[str, tuple[str, frozenset[int]]]]] = {}
        for detector in pending:
            drawn = draw(detector, attempt)
            if drawn is None:
                continue
            layout = LAYOUTS[attempt % len(LAYOUTS)]
            built = render(rule_of(detector), drawn.defective, drawn.clean, layout, file_name(detector, suffix))
            if built is not None:
                batch[detector["package"]] = (detector, built)
        if not batch:
            continue
        found = oracle({name: text for _detector, built in batch.values() for name, (text, _lines) in built.items()})
        if found is None:
            break  # The binary could not run, so no draw is known to hold.
        for package, (detector, built) in batch.items():
            if all({line for detector_name, path, line in found if detector_name == detector["name"] and path == name}
                   == lines for name, (_text, lines) in built.items()):
                files.update({name: text for name, (text, _lines) in built.items()})
                pending = [item for item in pending if item["package"] != package]
        if not pending:
            break
    return files, [detector["package"] for detector in pending]
