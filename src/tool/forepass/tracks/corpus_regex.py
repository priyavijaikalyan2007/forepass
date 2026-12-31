# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 33e891c2-65a7-455e-91c0-852211513099
# Created: 2026

# COMPONENT: ForePassCorpusRegex
# PURPOSE: Converts a scanner's RE2 pattern to Python's syntax, and draws a string that the pattern matches, for the
#          planted secrets of the fixture corpus (#300).
# RELATES: [[ForePassCorpusSecrets]]
# FLOW: a rule's pattern -> to_python -> sample(rng) -> the text, and the span of the secret's group
# SECURITY: Reads patterns only. The drawn text is random, and no service issued it.

"""Draws a string that a pattern matches.

gitleaks and TruffleHog write their patterns in Go's RE2 syntax. Python's
`re` reads most of it. `to_python` rewrites the rest: an inline flag such as
`(?i)` in the middle of a pattern becomes a scoped group, and a POSIX class
such as `[[:alnum:]]` becomes its ranges.

`sample` walks the parsed pattern. Each repeat takes its least count, so the
text stays short, except in the secret's group, where a repeat takes enough
characters for the entropy that a scanner asks for. A repeat that may draw
nothing draws once before a word boundary, so that the boundary can fall
after it. Whitespace becomes a
space, so the text stays on one line. An alternation takes another branch
when one needs a line break, and a draw that needs a line break fails. Any character becomes a dot outside the
secret, and a letter or a digit in it.
"""

from __future__ import annotations

import random
import re
import string
from dataclasses import dataclass

try:  # Python 3.11 and later.
    from re import _constants as _c, _parser as _p  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - older versions
    import sre_constants as _c  # type: ignore[no-redef]
    import sre_parse as _p  # type: ignore[no-redef]

_POSIX = {
    "alnum": "a-zA-Z0-9", "alpha": "a-zA-Z", "digit": "0-9", "lower": "a-z", "upper": "A-Z", "space": r"\s",
    "xdigit": "0-9A-Fa-f", "word": r"\w", "punct": r"!-/:-@\[-`{-~",
}
# The characters that a drawn string may hold: printable, with no quote, backslash, or line break, so the text fits in
# a comment or a double-quoted string of each corpus language.
_SAFE = frozenset(string.ascii_letters + string.digits + " !#$%&()*+,-./:;<=>?@[]^_{|}~")
# The characters that a drawn string may hold in a comment, where a quote or a backslash does no harm.
COMMENT_SAFE = _SAFE | frozenset("\"'`\\")
_LETTERS = string.ascii_letters + string.digits
_MAX_REPEAT = 4096


class SampleError(ValueError):
    """Raised when a pattern holds a part that the sampler cannot draw."""


@dataclass(frozen=True)
class Sample:
    """A drawn string, and the span of each group in it, by the group's number."""

    text: str
    groups: dict[int, tuple[int, int]]


def to_python(pattern: str) -> str:
    """Rewrites an RE2 pattern in Python's syntax."""
    pattern = re.sub(r"\[:(\w+):\]", lambda match: _POSIX.get(match.group(1), match.group(0)), pattern)
    pattern = pattern.replace(r"\z", r"\Z")
    return _scope_inline_flags(pattern)


def _scope_inline_flags(pattern: str) -> str:
    """Turns each inline flag after the start, such as `a(?i)b`, into a scoped group, such as `a(?i:b)`.

    In RE2, the flag holds to the end of the group that holds it, across each `|` in that group. Python accepts a
    global flag only at the start, so each `|` closes the scoped groups of its group and opens them again after it.
    """
    out: list[str] = []
    # For the pattern and each open group, the flags of the scoped groups that it holds open.
    scopes: list[list[str]] = [[]]
    index, in_class = 0, False
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            out.append(pattern[index:index + 2])
            index += 2
            continue
        if in_class:
            in_class = char != "]" or out[-1] in ("[", "[^")
            out.append(char)
            index += 1
            continue
        if char == "[":
            opener = "[^" if pattern.startswith("[^", index) else "["
            out.append(opener)
            in_class = True
            index += len(opener)
            continue
        flag = re.match(r"\(\?([a-zA-Z-]+)\)", pattern[index:])
        if flag and index > 0:
            out.append(f"(?{flag.group(1)}:")
            scopes[-1].append(flag.group(1))
            index += len(flag.group(0))
            continue
        if char == "(":
            scopes.append([])
        elif char == ")" and len(scopes) > 1:
            out.append(")" * len(scopes.pop()))
        elif char == "|" and scopes[-1]:
            out.append(")" * len(scopes[-1]) + "|" + "".join(f"(?{flags}:" for flags in scopes[-1]))
            index += 1
            continue
        out.append(char)
        index += 1
    out.append(")" * len(scopes[0]))
    return "".join(out)


def sample(pattern: str, rng: random.Random, secret_group: int = 1, secret_length: int = 24,
           alphabet: frozenset[str] = _SAFE) -> Sample:
    """Draws a string that the pattern matches.

    Args:
        pattern: A pattern in Python's syntax.
        rng: The seeded generator.
        secret_group: The group that holds the secret. A repeat in it takes at least `secret_length` characters, as
            far as the repeat allows.
        secret_length: The length that a repeat of the secret's group aims for.
        alphabet: The characters that the string may hold, other than a pattern's own literals.

    Raises:
        SampleError: If the pattern holds a part that the sampler cannot draw, such as a lookaround.
    """
    drawer = _Drawer(rng, secret_group, secret_length, alphabet)
    text = drawer.draw(list(_p.parse(pattern).data), in_secret=False)
    return Sample(text, drawer.groups)


class _Drawer:
    def __init__(self, rng: random.Random, secret_group: int, secret_length: int, alphabet: frozenset[str]) -> None:
        self.rng = rng
        self.alphabet = alphabet
        self.secret_group = secret_group
        self.secret_length = secret_length
        self.groups: dict[int, tuple[int, int]] = {}
        self.out: list[str] = []

    def draw(self, items: list, in_secret: bool) -> str:
        for index, (op, value) in enumerate(items):
            # A repeat that may draw nothing, just before a word boundary, draws once. Then the boundary can fall
            # between the repeat's character, such as a dot, and the word after it.
            before_boundary = index + 1 < len(items) and items[index + 1] == (_c.AT, _c.AT_BOUNDARY)
            self._one(op, value, in_secret, before_boundary)
        return "".join(self.out)

    def _length(self) -> int:
        return sum(len(part) for part in self.out)

    def _one(self, op, value, in_secret: bool, before_boundary: bool = False) -> None:
        if op is _c.LITERAL:
            self.out.append(chr(value))
        elif op is _c.NOT_LITERAL:
            self.out.append(self._pick([char for char in _LETTERS if ord(char) != value]))
        elif op is _c.ANY:
            # Outside the secret, a dot, since a pattern often writes the dot of a host name, such as hooks.slack.com,
            # as any character. In the secret, a letter or a digit, for its entropy.
            self.out.append(self._pick(list(_LETTERS)) if in_secret else ".")
        elif op is _c.IN:
            self.out.append(self._pick(_class_members(value, self.alphabet)))
        elif op is _c.BRANCH:
            # A branch that the sampler cannot draw, such as a line break, gives way to the next, in a seeded order.
            branches = list(value[1])
            self.rng.shuffle(branches)
            for number, branch in enumerate(branches):
                mark, groups = len(self.out), dict(self.groups)
                try:
                    self.draw(list(branch), in_secret)
                    break
                except SampleError:
                    del self.out[mark:]
                    self.groups = groups
                    if number == len(branches) - 1:
                        raise
        elif op is _c.SUBPATTERN:
            group, _add, _remove, body = value
            start = self._length()
            self.draw(list(body), in_secret or group == self.secret_group)
            if group is not None:
                self.groups[group] = (start, self._length())
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT, getattr(_c, "POSSESSIVE_REPEAT", None)):
            low, high, body = value
            high = _MAX_REPEAT if high is _c.MAXREPEAT else high
            count = 1 if before_boundary and low == 0 and high >= 1 else low
            if in_secret:
                width = max(1, _width(list(body)))
                count = min(high, max(low, -(-self.secret_length // width)))
            for _ in range(count):
                self.draw(list(body), in_secret)
        elif op is _c.AT:
            return  # An anchor or a word boundary draws nothing. The caller pads the text with spaces.
        elif op is _c.GROUPREF:
            start, end = self.groups.get(value, (0, 0))
            self.out.append("".join(self.out)[start:end])
        elif op is getattr(_c, "ATOMIC_GROUP", None):
            self.draw(list(value), in_secret)
        else:
            raise SampleError(f"The sampler cannot draw the part {op}.")

    def _pick(self, members: list[str]) -> str:
        if not members:
            raise SampleError("A character class has no member that the sampler may draw.")
        return self.rng.choice(members)


def _width(items: list) -> int:
    """Returns the least number of characters that a part draws."""
    low, _high = _p.SubPattern(_p.State(), items).getwidth()
    return low


def _class_members(items: list, alphabet: frozenset[str]) -> list[str]:
    """Returns the characters of a class that the sampler may draw, in a stable order."""
    negate = bool(items) and items[0][0] is _c.NEGATE
    chosen: set[str] = set()
    for op, value in items[1:] if negate else items:
        if op is _c.LITERAL:
            chosen.add(chr(value))
        elif op is _c.RANGE:
            low, high = value
            chosen.update(chr(code) for code in range(low, min(high, 126) + 1))
        elif op is _c.CATEGORY:
            chosen.update(_category(value))
    if negate:
        chosen = set(alphabet) - chosen
    # A class of line breaks alone has no member, so the draw fails, and the caller tries another seed.
    return sorted(char for char in chosen if char in alphabet)


def _category(code) -> set[str]:
    if code in (_c.CATEGORY_DIGIT, getattr(_c, "CATEGORY_UNI_DIGIT", None)):
        return set(string.digits)
    if code in (_c.CATEGORY_WORD, getattr(_c, "CATEGORY_UNI_WORD", None)):
        return set(string.ascii_letters + string.digits + "_")
    if code in (_c.CATEGORY_SPACE, getattr(_c, "CATEGORY_UNI_SPACE", None)):
        return {" "}
    if code in (_c.CATEGORY_NOT_DIGIT, getattr(_c, "CATEGORY_UNI_NOT_DIGIT", None)):
        return set(_SAFE) - set(string.digits)
    if code in (_c.CATEGORY_NOT_WORD, getattr(_c, "CATEGORY_UNI_NOT_WORD", None)):
        return set(_SAFE) - set(string.ascii_letters + string.digits + "_")
    if code in (_c.CATEGORY_NOT_SPACE, getattr(_c, "CATEGORY_UNI_NOT_SPACE", None)):
        return set(_SAFE) - {" "}
    return set()


def entropy(text: str) -> float:
    """Returns the Shannon entropy of the text, in bits for each character, as gitleaks computes it."""
    import math

    if not text:
        return 0.0
    counts = {char: text.count(char) for char in set(text)}
    return -sum(count / len(text) * math.log2(count / len(text)) for count in counts.values())
