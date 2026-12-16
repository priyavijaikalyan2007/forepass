# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: cd87ab1a-93ee-4e7b-b02f-7897d5bf1275
# Created: 2026

# COMPONENT: ForePassPlaceholderCredentialTests
# PURPOSE: Verifies that a connection string with a placeholder password gives no finding, and a literal one does.
# RELATES: [[ForePassPlaceholderCredentials]] [[ForePassTruffleHogConverter]] [[ForePassDetectSecretsConverter]]
# FLOW: pytest -> converter(tool output, source_root) -> findings without placeholder connection strings

"""Tests for connection strings whose password is a placeholder."""

import json
from pathlib import Path

import pytest

from forepass.core.sarif import Finding
from forepass.runners.secrets import detect_secrets_sarif, placeholders, trufflehog_sarif

_LINES = [
    'DB="postgres://app:$pg_pass@db.internal:5432/app"',
    'DB="postgres://app:%s@db.internal:5432/app"',
    'DB="postgres://app:Xk9pQ2rT7vLm@db.internal:5432/app"',
]


@pytest.mark.parametrize(
    "line",
    [
        'DB="postgres://app:$pg_pass@db/app"',
        'DB="postgresql://app:${PG_PASS}@db/app"',
        'DB="postgres://app:{{ pg_pass }}@db/app"',
        'DB="postgres://app:%s@db/app"',
        'DB="postgres://app:%(pw)s@db/app"',
        'DB="postgres://app:<password>@db/app"',
        "url: mongodb://app:${{ secrets.MONGO }}@cluster/app",
        "jdbc:sqlserver://db:1433;user=app;password=$PW",
    ],
)
def test_a_placeholder_password_is_not_a_value(line: str) -> None:
    assert placeholders.is_placeholder_only(line)


@pytest.mark.parametrize(
    "line",
    [
        'DB="postgres://app:Xk9pQ2rT7vLm@db/app"',
        'A="postgres://app:$pg_pass@db/app" B="mysql://u:realpw123@h/x"',
        'DB="postgres://app:pre$fix@db/app"',
        "jdbc:sqlserver://db:1433;user=app;password=hunter2",
        "no connection string here",
    ],
)
def test_a_literal_password_or_no_connection_string_is_kept(line: str) -> None:
    assert not placeholders.is_placeholder_only(line)


def _target(tmp_path: Path) -> Path:
    (tmp_path / "conn.sh").write_text("\n".join(_LINES) + "\n", encoding="utf-8")
    return tmp_path


def test_trufflehog_drops_a_placeholder_connection_string(tmp_path: Path) -> None:
    output = "\n".join(
        json.dumps({"SourceMetadata": {"Data": {"Filesystem": {"file": "/scan/conn.sh", "line": line}}},
                    "DetectorName": "Postgres", "Verified": False, "Redacted": ""})
        for line in (1, 2, 3)
    )
    findings = trufflehog_sarif.to_findings(output, mount_prefix="/scan", source_root=_target(tmp_path))
    assert [finding.start_line for finding in findings] == [3]


def test_detect_secrets_drops_a_placeholder_connection_string(tmp_path: Path) -> None:
    output = json.dumps({"results": {"conn.sh": [
        {"type": "Basic Auth Credentials", "filename": "conn.sh", "line_number": line, "hashed_secret": str(line)}
        for line in (1, 2, 3)
    ]}})
    findings = detect_secrets_sarif.to_findings(output, mount_prefix="/scan", source_root=_target(tmp_path))
    assert [finding.start_line for finding in findings] == [3]


def test_another_rule_on_a_placeholder_line_is_kept(tmp_path: Path) -> None:
    finding = Finding(rule_id="secret.github", message="m", uri="conn.sh", start_line=1)
    assert placeholders.without_placeholder_credentials([finding], _target(tmp_path)) == [finding]


def test_without_a_root_or_a_readable_line_each_finding_is_kept(tmp_path: Path) -> None:
    findings = [
        Finding(rule_id="secret.postgres", message="m", uri="conn.sh", start_line=1),
        Finding(rule_id="secret.postgres", message="m", uri="../outside.sh", start_line=1),
        Finding(rule_id="secret.postgres", message="m", uri="conn.sh", start_line=99),
    ]
    assert placeholders.without_placeholder_credentials(findings, None) == findings
    assert placeholders.without_placeholder_credentials(findings, _target(tmp_path)) == findings[1:]
