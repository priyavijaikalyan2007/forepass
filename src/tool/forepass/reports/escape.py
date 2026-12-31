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
Markdown report passes a rule or a path through `code` and other such text
through `text`. The terminal passes it through `terminal`. The HTML report uses
`visible` and `html.escape`. The JSON files hold the text as JSON data, with
each character past ASCII written as an escape.
"""

import re

# The control characters, and the characters that change the direction of text or hide it, such as U+202E. Each
# becomes a question mark, so a reader sees that something was there.
_HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
# Whitespace that would end a line, and so a table row or a list item. Each run becomes one space.
_BREAKS = re.compile(r"[\t\n\r\f\v\x85\u2028\u2029]+")
# The ASCII punctuation that can start a link, an image, raw HTML, an entity, a code span, emphasis, or a table cell.
# CommonMark lets a backslash escape each one.
_MARKDOWN = re.compile(r"([\\`*_\[\]<>|!~&])")
# GitHub also links a bare address, a name that starts with "www.", and an email address: the extended autolinks
# of GFM. An escaped colon or dot stops the first two, as GitHub's renderer showed on 30 December 2026. An email
# link forms after the escapes, so an "@" after any character but a space goes in a code span of its own. A "www."
# after a character such as "_" or "(" still links, so only a letter or a digit before it leaves it alone.
_SCHEME = re.compile(r"://")
_WWW = re.compile(r"(?i)(?<![A-Za-z0-9])(www)\.")
_EMAIL_AT = re.compile(r"(?<=\S)@")
# The end of a sentence, as scripts/check_language.py finds it: a stop, an optional closing quote or bracket, then
# space. LANGUAGE.md allows six sentences in a paragraph (#294).
_SENTENCE_END = re.compile(r"(?<=[.!?])([\"\u201d\u2019)]?)\s+(?=\S)")
MAX_SENTENCES = 6


def visible(value: object) -> str:
    """Returns text with each control and hidden character replaced by a question mark."""
    return _HIDDEN.sub("?", str(value))


def one_line(value: object) -> str:
    """Returns text with each run of line breaks and tabs replaced by one space."""
    return _BREAKS.sub(" ", str(value))


def text(value: object) -> str:
    """Returns untrusted text for Markdown prose or a table cell: on one line, with each special character escaped.

    No part of the text can become a link, an image, HTML, an entity, a code span, emphasis, or a new cell.
    """
    escaped = _MARKDOWN.sub(r"\\\1", visible(one_line(value)))
    escaped = _WWW.sub(r"\1\\.", _SCHEME.sub(r"\\://", escaped))
    return _EMAIL_AT.sub("`@`", escaped)


def paragraphs(value: object, limit: int = MAX_SENTENCES) -> list[str]:
    """Splits a long message, such as a runner's, into paragraphs of at most `limit` sentences each.

    The text stays as it is, so each caller escapes each paragraph for its own output. A split at a stop inside a
    path only moves a paragraph break.
    """
    pieces = _SENTENCE_END.split(one_line(value).strip())
    # The split keeps each closing quote, which belongs to the sentence before it.
    sentences = [pieces[index] + (pieces[index + 1] if index + 1 < len(pieces) else "")
                 for index in range(0, len(pieces), 2)]
    return [" ".join(sentences[start:start + limit]) for start in range(0, len(sentences), limit)] or [""]


def code(value: object) -> str:
    """Returns untrusted text as a Markdown code span, which shows it as it is.

    The fence is one backtick longer than the longest run of backticks in the text, so the text cannot close it. A
    bar is escaped, since a table splits a cell at a bar even inside a code span. So outside a table, a bar shows
    as a backslash and a bar. A code span makes no link, so a rule or a path keeps each of its characters.
    """
    shown = visible(one_line(value)).replace("|", "\\|")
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

