# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0068d390-2c97-44be-a477-8522b3e98c5d
# Created: 2026

# COMPONENT: ForePassPlaceholderCredentials
# PURPOSE: Drops a connection-string finding whose password is a variable or a template placeholder.
# RELATES: [[ForePassTruffleHogConverter]] [[ForePassDetectSecretsConverter]] [[ForePassLineKeys]]
# FLOW: converter findings + target root -> without_placeholder_credentials -> findings
# SECURITY: Reads the flagged line inside the target root only, in memory. No line text reaches a finding.

"""Connection strings whose password is not a value.

A connection string such as `postgres://app:$pg_pass@db/app` names a shell
variable, not a password. TruffleHog and detect-secrets report it anyway. This
module reads the flagged line and drops the finding when each password on the
line is a placeholder: `$VAR`, `${VAR}`, `{{ name }}`, `%s`, `%(name)s`, or
`<name>`.

Only the connection-string rules are checked. A line can hold a connection
string and another secret, and a rule for that other secret keeps its finding.
A line with no connection string, or one that cannot be read, keeps its finding.
"""

import re
from collections.abc import Iterable, Sequence
from pathlib import Path

from forepass.core import line_keys
from forepass.core.sarif import Finding

# The rules that report a connection string, measured on the pinned tools: the
# TruffleHog detectors that fired on a URI with a password, and the
# detect-secrets basic-auth plugin.
CONNECTION_STRING_RULES = frozenset({
    "secret.postgres",
    "secret.mongodb",
    "secret.rabbitmq",
    "secret.ftp",
    "secret.uri",
    "secret.jdbc",
    "secret.basic-auth-credentials",
})

# The password of a URI, such as postgres://user:PASSWORD@host. A template
# placeholder can hold spaces, so the password runs to the last @ before the host.
_URI_PASSWORD = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@'\"]*:([^@'\"\n]*?)@")

# The password of a key-value connection string, such as JDBC's password=PASSWORD.
_KEY_PASSWORD = re.compile(r"(?i)\b(?:password|pwd)=([^;&\s'\"]*)")

_PLACEHOLDER = re.compile(
    r"\$\w+"  # $VAR
    r"|\$\{[^}]*\}+"  # ${VAR}, and ${{ secrets.NAME }}
    r"|\{\{.*\}\}"  # {{ name }}
    r"|%s|%\(\w+\)s"  # %s and %(name)s
    r"|<[^<>]+>"  # <password>
)


def without_placeholder_credentials(findings: Sequence[Finding], source_root: Path | None) -> list[Finding]:
    """Drops each connection-string finding whose passwords are all placeholders.

    Args:
        findings: The findings of one secrets runner.
        source_root: The target root that the finding paths are relative to,
            or None to keep every finding.

    Returns:
        The findings in their order, without the placeholder connection strings.
    """
    if source_root is None:
        return list(findings)
    root = source_root.resolve()
    lines_by_uri: dict[str, list[str] | None] = {}
    kept: list[Finding] = []
    for finding in findings:
        if finding.rule_id in CONNECTION_STRING_RULES and finding.start_line is not None:
            if finding.uri not in lines_by_uri:
                lines_by_uri[finding.uri] = line_keys.read_lines(root, finding.uri)
            lines = lines_by_uri[finding.uri]
            if (lines is not None and finding.start_line <= len(lines)
                    and is_placeholder_only(lines[finding.start_line - 1])):
                continue
        kept.append(finding)
    return kept


def is_placeholder_only(line: str) -> bool:
    """Returns whether a line holds a connection-string password and each one is a placeholder."""
    passwords = list(_passwords(line))
    return bool(passwords) and all(_PLACEHOLDER.fullmatch(password.strip()) for password in passwords)


def _passwords(line: str) -> Iterable[str]:
    """Yields each connection-string password on a line."""
    for match in _URI_PASSWORD.finditer(line):
        yield match.group(1)
    for match in _KEY_PASSWORD.finditer(line):
        yield match.group(1)
