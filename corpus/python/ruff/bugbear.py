# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 40f47478-5979-4eb9-9102-cfe0a6f1ed82
# Created: 2026

# COMPONENT: ForePassCorpusRuffBugbear
# PURPOSE: The cases of Ruff's flake8-bugbear rules, B002 to B039 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import contextlib
import contextvars
import itertools
import os
import re


def counters(value):
    # ruleid: ruff:ruff.B002
    doubled = ++value
    # ok: ruff:ruff.B002
    positive = +value
    return doubled, positive


def environment(settings):
    # ruleid: ruff:ruff.B003
    os.environ = settings
    # ok: ruff:ruff.B003
    os.environ.update(settings)


def trim(text):
    # ruleid: ruff:ruff.B005
    wrong = text.strip("foo")
    # ok: ruff:ruff.B005
    right = text.strip("xyz")
    # ruleid: ruff:ruff.PLE1310, ruff:ruff.B005
    literal = "bar foo baz".strip("bar baz ")
    # ok: ruff:ruff.PLE1310, ruff:ruff.B005
    literal_well = "bar foo baz".strip("abrz ")
    return wrong, right, literal, literal_well


# ruleid: ruff:ruff.B006
def collect(item, into=[]):
    into.append(item)
    return into


# ok: ruff:ruff.B006
def collect_new(item, into=None):
    into = [] if into is None else into
    into.append(item)
    return into


def asserts(value):
    # ruleid: ruff:ruff.B011, bandit:bandit.B101
    assert False
    # ok: ruff:ruff.B011
    # ruleid: bandit:bandit.B101
    assert value


def jump(action):
    try:
        action()
    finally:
        # ruleid: ruff:ruff.B012
        return None


def jump_not(action):
    try:
        action()
    finally:
        # ok: ruff:ruff.B012
        action()


def comparisons(value):
    # ruleid: ruff:ruff.B015
    value == 1
    # ok: ruff:ruff.B015
    return value == 1


def raises(value):
    if value:
        # ruleid: ruff:ruff.B016
        raise "an error"
    # ok: ruff:ruff.B016
    raise ValueError("an error")


def expressions(record):
    # ruleid: ruff:ruff.B018
    record.name
    # ok: ruff:ruff.B018
    return record.name


def loops(items):
    # ruleid: ruff:ruff.B020, ruff:ruff.PLR1704
    for items in items:
        print(items)
    # ok: ruff:ruff.B020
    for item in items:
        print(item)


def documented():
    # ruleid: ruff:ruff.B021
    f"""A docstring with a {__name__} value."""


def documented_well():
    # ok: ruff:ruff.B021
    """A plain docstring."""


def suppressed(action):
    # ruleid: ruff:ruff.B022
    with contextlib.suppress():
        action()
    # ok: ruff:ruff.B022
    with contextlib.suppress(ValueError):
        action()


def callbacks(values):
    functions = []
    for value in values:
        # ruleid: ruff:ruff.B023
        functions.append(lambda: value)
    for value in values:
        # ok: ruff:ruff.B023
        functions.append(lambda value=value: value)
    return functions


def handlers(action):
    try:
        action()
    except ValueError:
        pass
    # ruleid: ruff:ruff.B025
    except ValueError:
        pass
    try:
        action()
    # ruleid: ruff:ruff.B029
    except ():
        pass
    try:
        action()
    # ruleid: ruff:ruff.B030
    except 1:
        pass
    try:
        action()
    # ok: ruff:ruff.B025, ruff:ruff.B029, ruff:ruff.B030
    except (ValueError, TypeError):
        pass


def groups(items, key):
    for _name, group in itertools.groupby(items, key):
        first = list(group)
        # ruleid: ruff:ruff.B031
        second = list(group)
        print(first, second)
    for _name, group in itertools.groupby(items, key):
        # ok: ruff:ruff.B031
        print(list(group))


def annotations(table):
    # ruleid: ruff:ruff.B032
    table["key"]: 1
    # ok: ruff:ruff.B032
    table["key"] = 1


def sets():
    # ruleid: ruff:ruff.B033
    repeated = {1, 1}
    # ok: ruff:ruff.B033
    distinct = {1, 2}
    return repeated, distinct


def substitutions(text):
    # ruleid: ruff:ruff.B034
    first = re.sub("a", "b", text, 1)
    # ok: ruff:ruff.B034
    second = re.sub("a", "b", text, count=1)
    return first, second


def comprehensions(values):
    # ruleid: ruff:ruff.B035
    static = {"key": value for value in values}
    # ok: ruff:ruff.B035
    keyed = {value: value for value in values}
    return static, keyed


# ruleid: ruff:ruff.B039
SHARED = contextvars.ContextVar("shared", default=[])
# ok: ruff:ruff.B039
SINGLE = contextvars.ContextVar("single", default=None)
