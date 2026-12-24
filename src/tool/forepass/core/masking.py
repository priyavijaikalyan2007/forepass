# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b03233b6-38ba-4492-9386-7619e94c40ab
# Created: 2026

# COMPONENT: ForePassMasking
# PURPOSE: Masks the values in free text from a target that have the shape of a key or a token.
# RELATES: [[ForePassPlpgsqlCheckConverter]] [[ForePassComposeConverter]]
# FLOW: runner -> tool error text -> mask_secrets -> finding or runner message
# SECURITY: A run never writes a secret to a report. Free text from a target, such as an error
#           message that its SQL raises or a value that Compose interpolates, can hold one.

"""Masking of key-shaped values in free text from a target."""

import re

# A run of characters that may be a key or a token.
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{16,}")


def mask_secrets(text: str) -> str:
    """Masks each value in a text that has the shape of a key or a token.

    The text comes from the target's SQL, such as the message of an error that
    a schema file raises, so it can hold a secret. A run never writes a secret
    to a report. A masked value is a run of 16 or more letters, digits, and
    "+/=_-" that holds both a letter and a digit, and at most one "_" or "-".
    A file name or a UUID has more separators, so it stays.

    Base64 puts "=" only at the end of a value. So a run with "=" inside it, such as `languageVersion=25` or
    `password=Xk92mPq7Lw3`, is a name and a value, and the run is never shown more than this. Its name shows unless
    it has the shape of a key at any length. Its value shows only when the run as a whole would show, or when the
    value is a number of at most four digits, such as a version or a port. Else the value is masked.
    """
    def shaped(value: str) -> bool:
        letters = any(char.isalpha() for char in value)
        digits = any(char.isdigit() for char in value)
        return letters and digits and value.count("_") + value.count("-") <= 1

    def hidden(item: str, whole: bool) -> bool:
        return shaped(item) or (whole and bool(item) and not (item.isdigit() and len(item) <= 4))

    def masked(match: re.Match[str]) -> str:
        value = match.group(0)
        body = value.rstrip("=")
        whole = shaped(value)
        if "=" not in body:
            return "[masked]" if whole else value
        name, _sign, rest = body.partition("=")
        items = (rest + value[len(body):]).split("=")
        shown = ["[masked]" if shaped(name) else name, *("[masked]" if hidden(item, whole) else item for item in items)]
        return "=".join(shown)

    return _TOKEN.sub(masked, text)
