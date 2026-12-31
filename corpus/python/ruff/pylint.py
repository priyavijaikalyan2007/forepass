# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 18e8aa60-415d-4419-ae62-4c34bf2cc8da
# Created: 2026

# COMPONENT: ForePassCorpusRuffPylint
# PURPOSE: The cases of Ruff's Pylint rules, and of PIE794 and PIE796 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import enum
import functools
import logging
import os


class Opening:
    def __init__(self, items):
        self.items = items
        # ruleid: ruff:ruff.PLE0100
        yield items


class Returning:
    def __init__(self, items):
        self.items = items
        # ruleid: ruff:ruff.PLE0101
        return items


class Fine:
    # ok: ruff:ruff.PLE0100, ruff:ruff.PLE0101
    def __init__(self, items):
        self.items = items


def scopes():
    total = 0

    def inner():
        nonlocal total
        # ruleid: ruff:ruff.PLE0115
        global total

    def inner_fine():
        # ok: ruff:ruff.PLE0115, ruff:ruff.PLE0117
        nonlocal total
        total += 1

    def unbound():
        # ruleid: ruff:ruff.PLE0117
        nonlocal missing

    return inner, inner_fine, unbound


def late_global():
    # ruleid: ruff:ruff.PLE0118
    print(level)
    global level
    level = 1


def early_global():
    global level
    # ok: ruff:ruff.PLE0118
    print(level)


class Slotted:
    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name
        # ruleid: ruff:ruff.PLE0237
        self.age = 1
        # ok: ruff:ruff.PLE0237
        self.name = name.strip()


# ruleid: ruff:ruff.PLE0241
class Doubled(Slotted, Slotted):
    pass


# ok: ruff:ruff.PLE0241
class Single(Slotted):
    pass


class Specials:
    # ruleid: ruff:ruff.PLE0302
    def __len__(self, extra):
        return extra

    # ok: ruff:ruff.PLE0302
    def __iter__(self):
        return iter(())


class Lengths:
    def __len__(self):
        # ruleid: ruff:ruff.PLE0303
        return -1

    def __bool__(self):
        # ruleid: ruff:ruff.PLE0304
        return 1

    def __index__(self):
        # ruleid: ruff:ruff.PLE0305
        return "one"

    def __str__(self):
        # ruleid: ruff:ruff.PLE0307
        return 1

    def __bytes__(self):
        # ruleid: ruff:ruff.PLE0308
        return "text"

    def __hash__(self):
        # ruleid: ruff:ruff.PLE0309
        return "text"


class GoodLengths:
    def __len__(self):
        # ok: ruff:ruff.PLE0303
        return 1

    def __bool__(self):
        # ok: ruff:ruff.PLE0304
        return True

    def __index__(self):
        # ok: ruff:ruff.PLE0305
        return 1

    def __str__(self):
        # ok: ruff:ruff.PLE0307
        return "text"

    def __bytes__(self):
        # ok: ruff:ruff.PLE0308
        return b"text"

    def __hash__(self):
        # ok: ruff:ruff.PLE0309
        return 1


def indexes():
    # ruleid: ruff:ruff.PLE0643
    beyond = [1, 2][5]
    # ok: ruff:ruff.PLE0643
    within = [1, 2][1]
    return beyond, within


def reraise(value):
    if value:
        # ruleid: ruff:ruff.PLE0704
        raise
    try:
        return int(value)
    except ValueError:
        # ok: ruff:ruff.PLE0704
        raise


def keywords(function):
    # ruleid: ruff:ruff.PLE1132
    function(a=1, **{"a": 2})
    # ok: ruff:ruff.PLE1132
    function(a=1, **{"b": 2})


def waits(task):
    # ruleid: ruff:ruff.PLE1142
    await task


async def waits_well(task):
    # ok: ruff:ruff.PLE1142
    await task


def logs(value):
    # ruleid: ruff:ruff.PLE1205
    logging.info("The value is %s.", value, value)
    # ruleid: ruff:ruff.PLE1206
    logging.info("The values are %s and %s.", value)
    # ok: ruff:ruff.PLE1205, ruff:ruff.PLE1206
    logging.info("The value is %s.", value)


def formats(value):
    # ruleid: ruff:ruff.PLE1300
    first = "{:z}".format(value)
    # ruleid: ruff:ruff.PLE1307
    second = "%d" % "text"
    # ok: ruff:ruff.PLE1300, ruff:ruff.PLE1307
    third = "%d" % 1
    return first, second, third


def variables():
    # ruleid: ruff:ruff.PLE1507
    first = os.getenv(1)
    # ruleid: ruff:ruff.PLW1508
    second = os.getenv("NAME", 1)
    # ok: ruff:ruff.PLE1507, ruff:ruff.PLW1508
    third = os.getenv("NAME", "default")
    return first, second, third


class Dispatching:
    # ruleid: ruff:ruff.PLE1519
    @functools.singledispatch
    def handle(self, value):
        return value

    # ok: ruff:ruff.PLE1519
    @functools.singledispatchmethod
    def handle_well(self, value):
        return value


# ruleid: ruff:ruff.PLE1520
@functools.singledispatchmethod
def handle_function(value):
    return value


# ok: ruff:ruff.PLE1520
@functools.singledispatch
def handle_function_well(value):
    return value


async def generates(values):
    # ruleid: ruff:ruff.PLE1700
    yield from values


def generates_well(values):
    # ok: ruff:ruff.PLE1700
    yield from values


def warnings(values, value):
    for item in values:
        print(item)
    # ruleid: ruff:ruff.PLW0120
    else:
        print("done")
    # ruleid: ruff:ruff.PLW0127
    value = value
    # ruleid: ruff:ruff.PLW0128
    first, first = 1, 2
    # ruleid: ruff:ruff.PLW0129, bandit:bandit.B101
    assert "a message"
    # ruleid: ruff:ruff.PLW0131
    (count := 1)
    # ruleid: ruff:ruff.PLW0133
    ValueError("an error")
    # ruleid: ruff:ruff.PLW0177
    nan = value == float("nan")
    # ok: ruff:ruff.PLW0127, ruff:ruff.PLW0128, ruff:ruff.PLW0129, ruff:ruff.PLW0131, ruff:ruff.PLW0133
    # ok: ruff:ruff.PLW0177
    other, second = value, count
    for item in values:
        if item:
            break
    # ok: ruff:ruff.PLW0120
    else:
        print("none")
    return first, nan, other, second


class Base:
    def method(self):
        return 1


class Child(Base):
    def method(self):
        # ruleid: ruff:ruff.PLW0245
        first = super.method()
        # ok: ruff:ruff.PLW0245
        second = super().method()
        return first, second

    def rebind(self, value):
        # ruleid: ruff:ruff.PLW0642
        self = value
        # ok: ruff:ruff.PLW0642
        other = value
        return self, other


def exceptions(action):
    try:
        action()
    # ruleid: ruff:ruff.PLW0711, ruff:ruff.B030
    except ValueError or TypeError:
        pass
    try:
        action()
    # ok: ruff:ruff.PLW0711
    except (ValueError, TypeError):
        pass


def opens(path):
    # ruleid: ruff:ruff.PLW1501
    first = open(path, "rwx")
    # ok: ruff:ruff.PLW1501
    second = open(path, "rb")
    return first, second


def compare(value):
    # ruleid: ruff:ruff.PLR0124
    first = value == value
    # ruleid: ruff:ruff.PLR0133
    second = 1 == 1
    # ok: ruff:ruff.PLR0124, ruff:ruff.PLR0133
    third = value == 1
    return first, second, third


def redefine(item, items):
    # ruleid: ruff:ruff.PLR1704
    for item in items:
        print(item)
    # ok: ruff:ruff.PLR1704
    for other in items:
        print(other)


def generator(values):
    for value in values:
        yield value
    # ruleid: ruff:ruff.PLR1708
    raise StopIteration
    # ok: ruff:ruff.PLR1708
    return


class Colors(enum.Enum):
    RED = 1
    # ruleid: ruff:ruff.PIE796
    CRIMSON = 1
    # ok: ruff:ruff.PIE796
    BLUE = 2


class Fields:
    name = "a"
    # ruleid: ruff:ruff.PIE794
    name = "b"
    # ok: ruff:ruff.PIE794
    label = "c"
