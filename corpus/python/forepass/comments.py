# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 60bf2211-f340-4bf6-9999-8cf64f3bfe60
# Created: 2026

# COMPONENT: ForePassCorpusForePassComments
# PURPOSE: The cases of ForePass's rule for a suppression comment, one for each Python marker (#300).
# RELATES: [[ForePassFixtureCorpus]]

"""A planted defect for the fixture corpus. ForePass never runs this code."""

# ruleid: bandit:bandit.B404
import subprocess


def comments(value, command, items):
    # ruleid: forepass:forepass.suppression-comment
    assert value  # nosec
    # ruleid: forepass:forepass.suppression-comment
    assert command  # nosec B101 -- The tests run without the -O flag.
    # ruleid: forepass:forepass.suppression-comment
    first = undefined_one  # noqa: F821
    # ruleid: forepass:forepass.suppression-comment
    second = undefined_two  # noqa
    # Bandit does not read an Opengrep comment, so it reports the call.
    # ruleid: forepass:forepass.suppression-comment, bandit:bandit.B307
    third = eval(command)  # nosemgrep
    # ruleid: forepass:forepass.suppression-comment, bandit:bandit.B307
    fourth = eval(command)  # nosem: forepass.python.dangerous-eval
    # ruleid: forepass:forepass.suppression-comment, bandit:bandit.B307
    fifth = eval(command)  # noopengrep
    # ruleid: forepass:forepass.suppression-comment
    note = "a value"  # trufflehog:ignore
    # ruleid: forepass:forepass.suppression-comment
    label = "a value"  # gitleaks:allow
    # ruleid: forepass:forepass.suppression-comment
    title = "a value"  # pragma: allowlist secret
    # ruleid: forepass:forepass.suppression-comment
    # pragma: allowlist nextline secret
    caption = "a value"
    # ruleid: forepass:forepass.suppression-comment
    name = "a value"  # forepass:ignore bandit.B101 -- A plain example.
    # ok: forepass:forepass.suppression-comment
    plain = "a value"  # A comment that hides nothing, such as one about nosecurity.
    # ok: forepass:forepass.suppression-comment
    listed = subprocess.list2cmdline(items)  # The noqa_like name hides nothing.
    return first, second, third, fourth, fifth, note, label, title, caption, name, plain, listed


# ruleid: forepass:forepass.suppression-comment
# ruff: disable[F821]
hidden = undefined_three
# ok: forepass:forepass.suppression-comment
# ruff: enable[F821]
shown = len("text")
# ruleid: forepass:forepass.suppression-comment
total = undefined_four  # ruff: ignore[F821]
