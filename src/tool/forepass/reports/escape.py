# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a2927aa7-e5a7-4e62-9d1f-778591946f99
# Created: 2026

# COMPONENT: ForePassEscape
# PURPOSE: Escapes the text of a tool or a target for each kind of output: Markdown, a Markdown code span, and the
#          terminal (#524).
# RELATES: [[ForePassReports]] [[ForePassCli]]
# FLOW: a rule, a path, a message, or a runner's message -> one of these functions -> a report or the terminal
# SECURITY: A tool's message, a rule identifier, and a file name are untrusted. Without an escape, one could add a
#           link or an image that a viewer loads, raw HTML, a new line that starts a heading, a bar that splits a
#           table, or a control or bidirectional character that hides text in a terminal or an editor.

"""Escapes untrusted text for the reports and the terminal.

The reports show text that a tool or a target controls: a rule identifier, a
message, a file path, a runner's message, and a suppression's reason. Each
Markdown report passes such text through `text` or `code`, and the terminal
passes it through `terminal`. The HTML report uses `html.escape`, and the JSON
files hold the text as JSON data.
"""

import re

# The control characters, and the characters that change the direction of text or hide it, such as U+202E. Each
# becomes a question mark, so a reader sees that something was there.
_HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
# The ASCII punctuation that can start a link, an image, raw HTML, an entity, a code span, emphasis, or a table cell.
# CommonMark lets a backslash escape each one.
_MARKDOWN = re.compile(r"([\\`*\[\]<>|!~&])")


def visible(value: object) -> str:
    """Returns text with each control and hidden character replaced by a question mark."""
    return _HIDDEN.sub("?", str(value))


def text(value: object) -> str:
    """Returns untrusted text for Markdown prose or a table cell: on one line, with each special character escaped."""
    return _MARKDOWN.sub(r"\\\1", visible(value))


def code(value: object) -> str:
    """Returns untrusted text as a Markdown code span, which shows it as it is.

    The fence is one backtick longer than the longest run of backticks in the text, so the text cannot close it. A
    bar is escaped, since a table splits a cell at a bar even inside a code span.
    """
    shown = visible(value).replace("|", "\\|")
    longest = max((len(run) for run in re.findall(r"`+", shown)), default=0)
    fence = "`" * (longest + 1)
    padded = f" {shown} " if shown.startswith("`") or shown.endswith("`") or not shown.strip() else shown
    return f"{fence}{padded}{fence}"


def terminal(value: object) -> str:
    """Returns untrusted text for the terminal, with no escape sequence and no hidden character.

    A new line stays, since a message of ForePass can span lines. Each other control character, such as the escape
    that starts a terminal sequence, becomes a question mark.
    """
    return "\n".join(visible(line) for line in str(value).split("\n"))


# An address that a Markdown autolink can hold as it is: HTTPS, with no space, angle bracket, backtick, bar, or hidden
# character.
_LINK = re.compile(r"https://[^\s<>`|\\\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]+")


def link(url: object) -> str:
    """Returns an address as a Markdown autolink, or as a code span when it is not a plain HTTPS address."""
    value = str(url)
    return f"<{value}>" if _LINK.fullmatch(value) else code(value)
