# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9e92927e-a67d-4d6b-97a5-82315ef1c59c
# Created: 2026

# COMPONENT: ForePassCorpusRuffPyflakes
# PURPOSE: The cases of Ruff's Pyflakes rules, F501 to F901 (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

import sys

# ruleid: ruff:ruff.F822
__all__ = ["formats", "missing_name"]


def formats(value, key):
    # ruleid: ruff:ruff.F501
    first = "%(a)" % {"a": value}
    # ruleid: ruff:ruff.F502
    second = "%(a)s" % (value,)
    # ruleid: ruff:ruff.F503, ruff:ruff.F507
    third = "%s %s" % {"a": value}
    # ruleid: ruff:ruff.F504
    fourth = "%(a)s" % {"a": value, "b": value}
    # ruleid: ruff:ruff.F505
    fifth = "%(a)s %(b)s" % {"a": value}
    # ruleid: ruff:ruff.F506, ruff:ruff.F502
    sixth = "%s %(a)s" % (value,)
    # ruleid: ruff:ruff.F507
    seventh = "%s %s" % (value,)
    # ruleid: ruff:ruff.F508, ruff:ruff.F506
    eighth = "%(a)*s" % {"a": value}
    # ruleid: ruff:ruff.F509, ruff:ruff.PLE1300
    ninth = "%y" % (value,)
    # ok: ruff:ruff.F501, ruff:ruff.F502, ruff:ruff.F503, ruff:ruff.F504, ruff:ruff.F505
    # ok: ruff:ruff.F506, ruff:ruff.F507, ruff:ruff.F508, ruff:ruff.F509
    good = "%(a)s %(b)s" % {"a": value, "b": value}
    # ruleid: ruff:ruff.F521
    tenth = "{".format(value)
    # ruleid: ruff:ruff.F522
    eleventh = "{a}".format(a=value, b=value)
    # ruleid: ruff:ruff.F523
    twelfth = "{0}".format(value, value)
    # ruleid: ruff:ruff.F524
    thirteenth = "{a} {b}".format(a=value)
    # ruleid: ruff:ruff.F525, ruff:ruff.F523
    fourteenth = "{} {0}".format(value, value)
    # ok: ruff:ruff.F521, ruff:ruff.F522, ruff:ruff.F523, ruff:ruff.F524, ruff:ruff.F525
    better = "{a} {b}".format(a=value, b=value)
    # ruleid: ruff:ruff.F601
    repeated = {"a": value, "a": key}
    # ruleid: ruff:ruff.F602
    repeated_variable = {key: 1, key: 2}
    # ok: ruff:ruff.F601, ruff:ruff.F602
    distinct = {"a": value, key: 2}
    return (first, second, third, fourth, fifth, sixth, seventh, eighth, ninth, good, tenth, eleventh, twelfth,
            thirteenth, fourteenth, better, repeated, repeated_variable, distinct)


def unpack(values):
    # ruleid: ruff:ruff.F622
    *first, *second = values
    # ok: ruff:ruff.F622
    head, *tail = values
    return first, second, head, tail


def checks(value, other):
    # ruleid: ruff:ruff.F631, bandit:bandit.B101
    assert (value, "The value must be set.")
    # ok: ruff:ruff.F631
    # ruleid: bandit:bandit.B101
    assert value, "The value must be set."
    # ruleid: ruff:ruff.F632
    if value is "text":
        return 1
    # ok: ruff:ruff.F632
    if value == "text":
        return 2
    # ruleid: ruff:ruff.F633
    print >> sys.stderr, "a message"
    # ok: ruff:ruff.F633
    print("a message", file=sys.stderr)
    # ruleid: ruff:ruff.F634
    if (value, other):
        return 3
    # ok: ruff:ruff.F634
    if value and other:
        return 4
    return 5


def jumps(values):
    # ruleid: ruff:ruff.F701
    break
    # ruleid: ruff:ruff.F702
    continue
    for value in values:
        # ok: ruff:ruff.F701
        break
    for value in values:
        # ok: ruff:ruff.F702
        continue
    return values


# ruleid: ruff:ruff.F704
yield 1
# ruleid: ruff:ruff.F706
return 2


def produce():
    # ok: ruff:ruff.F704
    yield 1
    # ok: ruff:ruff.F706
    return 2


def handlers(action):
    try:
        action()
    # ruleid: ruff:ruff.F707, bandit:bandit.B110
    except:
        pass
    except ValueError:
        pass
    try:
        action()
    except ValueError:
        pass
    # ok: ruff:ruff.F707
    # ruleid: bandit:bandit.B110
    except Exception:
        pass


def names():
    # ruleid: ruff:ruff.F821
    return undefined_value


def defined():
    # ok: ruff:ruff.F821
    return sys.argv


counter = 0


def shadowed():
    # ruleid: ruff:ruff.F823
    total = counter + 1
    counter = total
    return counter


def shadowed_not():
    # ok: ruff:ruff.F823
    return counter + 1


def not_done():
    # ruleid: ruff:ruff.F901
    raise NotImplemented
    # ok: ruff:ruff.F901
    raise NotImplementedError
