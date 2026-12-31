# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 8f5972b9-65ed-48be-91f4-9ad7dd77a1b6
# Created: 2026

# COMPONENT: ForePassProse
# PURPOSE: Writes a list of items into a message as sentences, so a message holds no semicolon (#294).
# RELATES: [[ForePassRunners]] [[ForePassToolsCheck]] [[ForePassLanguageCheck]]
# FLOW: a runner or a command -> sentences(items) -> its message
# SECURITY: Changes no item but its last stop. Each caller escapes the message for its output, as before.

"""Lists in ForePass's own messages.

LANGUAGE.md allows no semicolon. A message that names several items, such as
the errors of three modules, writes each one as a sentence of its own.
"""

from collections.abc import Iterable


def sentences(items: Iterable[str]) -> str:
    """Returns each item as a sentence of its own, each ending with one stop, joined by spaces."""
    return " ".join(f"{text.rstrip(' .')}." for text in (str(item).strip() for item in items) if text)
