# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 37759b90-df3c-452a-8a64-18cdff898615
# Created: 2026

# COMPONENT: ForePassCorpusRuffRuffRules
# PURPOSE: The cases of Ruff's own rules, RUF008 to RUF071, and of the version checks YTT101 to YTT303 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import collections
import dataclasses
import decimal
import enum
import os
import sys

import pytest
import six


@dataclasses.dataclass
class Settings:
    # ruleid: ruff:ruff.RUF008
    names: list = []
    # ok: ruff:ruff.RUF008
    labels: list = dataclasses.field(default_factory=list)


def default_names():
    return ["default"]


@dataclasses.dataclass
class Named:
    # ruleid: ruff:ruff.RUF009
    names: list = default_names()
    # ok: ruff:ruff.RUF009
    label: str = "default"


@dataclasses.dataclass
class Initialized:
    value: dataclasses.InitVar[int] = 0

    # ruleid: ruff:ruff.RUF033
    def __post_init__(self, value=1):
        self.total = value


@dataclasses.dataclass
class InitializedWell:
    value: dataclasses.InitVar[int] = 0

    # ok: ruff:ruff.RUF033
    def __post_init__(self, value):
        self.total = value


# ruleid: ruff:ruff.RUF049
@dataclasses.dataclass
class Shade(enum.Enum):
    LIGHT = 1


# ok: ruff:ruff.RUF049
class Tone(enum.Enum):
    LIGHT = 1


def collections_of(keys, value):
    # ruleid: ruff:ruff.RUF016
    first = [1, 2]["a"]
    # ok: ruff:ruff.RUF016
    second = [1, 2][0]
    # ruleid: ruff:ruff.RUF024
    third = dict.fromkeys(keys, [])
    # ok: ruff:ruff.RUF024
    fourth = dict.fromkeys(keys, 0)
    # ruleid: ruff:ruff.RUF026
    fifth = collections.defaultdict(default_factory=list)
    # ok: ruff:ruff.RUF026
    sixth = collections.defaultdict(list)
    # ruleid: ruff:ruff.RUF032
    seventh = decimal.Decimal(1.1)
    # ok: ruff:ruff.RUF032
    eighth = decimal.Decimal("1.1")
    # ruleid: ruff:ruff.RUF034
    ninth = value if keys else value
    # ok: ruff:ruff.RUF034
    tenth = value if keys else None
    # ruleid: ruff:ruff.RUF060
    eleventh = value in []
    # ok: ruff:ruff.RUF060
    twelfth = value in keys
    return first, second, third, fourth, fifth, sixth, seventh, eighth, ninth, tenth, eleventh, twelfth


def asserts(value, items):
    # ruleid: ruff:ruff.RUF018, bandit:bandit.B101
    assert (count := len(items))
    # ok: ruff:ruff.RUF018
    # ruleid: bandit:bandit.B101
    assert items
    # ruleid: ruff:ruff.RUF030, bandit:bandit.B101
    assert value, print("The value is not set.")
    # ok: ruff:ruff.RUF030
    # ruleid: bandit:bandit.B101
    assert value, "The value is not set."
    # ruleid: ruff:ruff.RUF040, bandit:bandit.B101
    assert len(items), 2
    # ok: ruff:ruff.RUF040
    # ruleid: bandit:bandit.B101
    assert len(items) == 2
    return count


def raises():
    # ruleid: ruff:ruff.RUF043
    with pytest.raises(ValueError, match="a.b"):
        int("a.b")
    # ok: ruff:ruff.RUF043
    with pytest.raises(ValueError, match=r"a\.b"):
        int("a.b")


def permissions(path):
    # ruleid: ruff:ruff.RUF064
    os.chmod(path, 644)
    # ok: ruff:ruff.RUF064
    os.chmod(path, 0o644)


def prefixes(paths):
    # ruleid: ruff:ruff.RUF071
    common = os.path.commonprefix(paths)
    # ok: ruff:ruff.RUF071
    shared = os.path.commonpath(paths)
    return common, shared


def versions():
    # ruleid: ruff:ruff.YTT101
    first = sys.version[:3]
    # ruleid: ruff:ruff.YTT102
    second = sys.version[2]
    # ruleid: ruff:ruff.YTT302
    third = sys.version >= "3"
    # ruleid: ruff:ruff.YTT201
    fourth = sys.version_info[0] == 3
    # ruleid: ruff:ruff.YTT202
    fifth = six.PY3
    # ruleid: ruff:ruff.YTT203
    sixth = sys.version_info[1] >= 7
    # ruleid: ruff:ruff.YTT204
    seventh = sys.version_info.minor >= 7
    # ruleid: ruff:ruff.YTT301
    eighth = sys.version[0] == "3"
    # ruleid: ruff:ruff.YTT103
    ninth = sys.version > "3.10"
    # ruleid: ruff:ruff.YTT303
    tenth = sys.version[:1]
    # ok: ruff:ruff.YTT101, ruff:ruff.YTT102, ruff:ruff.YTT103, ruff:ruff.YTT201, ruff:ruff.YTT202
    # ok: ruff:ruff.YTT203, ruff:ruff.YTT204, ruff:ruff.YTT301, ruff:ruff.YTT302, ruff:ruff.YTT303
    good = sys.version_info >= (3, 7)
    return first, second, third, fourth, fifth, sixth, seventh, eighth, ninth, tenth, good
