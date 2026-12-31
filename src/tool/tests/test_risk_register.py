# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7206e966-3cf2-41ce-80ba-53b235c6627e
# Created: 2026

# COMPONENT: ForePassRiskRegisterTests
# PURPOSE: Verifies the accepted-risk register: TOML and JSON input, checks, and the schema.
# RELATES: [[ForePassRiskRegister]]
# FLOW: pytest -> risk_register.load_toml / loads_json -> RiskRegister or a literate error

"""Tests for the accepted-risk register."""

import datetime as dt
import json
from pathlib import Path

import pytest

from forepass.core import risk_register
from forepass.core.errors import ForePassError

_FP = "a" * 64
_FP2 = "b" * 64


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "forepass-risks.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_a_toml_register_loads_each_entry(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        f'[[risk]]\nfingerprint = "{_FP}"\nreason = "The key is a public test key."\nreview_date = 2027-03-01\n\n'
        f'[[risk]]\nfingerprint = "{_FP2}"\nreason = "Reviewed by security."\nreview_date = "2027-06-30"\n',
    )
    register = risk_register.load_toml(path)
    assert register.entries == (
        risk_register.RiskEntry(_FP, "The key is a public test key.", dt.date(2027, 3, 1)),
        risk_register.RiskEntry(_FP2, "Reviewed by security.", dt.date(2027, 6, 30)),
    )
    assert register.get(_FP).reason == "The key is a public test key."
    assert register.get("c" * 64) is None


def test_a_json_register_loads_into_the_same_model(tmp_path: Path) -> None:
    toml = risk_register.load_toml(
        _write(tmp_path, f'[[risk]]\nfingerprint = "{_FP}"\nreason = "R."\nreview_date = 2027-03-01\n')
    )
    document = {"$schema": "forepass-risks.schema.json",
                "risk": [{"fingerprint": _FP, "reason": "R.", "review_date": "2027-03-01"}]}
    assert risk_register.loads_json(json.dumps(document)) == toml


def test_a_target_without_a_register_has_no_entries(tmp_path: Path) -> None:
    assert risk_register.load_for_target(tmp_path).entries == ()


def test_a_target_register_is_read_from_its_root(tmp_path: Path) -> None:
    _write(tmp_path, f'[[risk]]\nfingerprint = "{_FP}"\nreason = "R."\nreview_date = 2027-03-01\n')
    assert len(risk_register.load_for_target(tmp_path).entries) == 1


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ('reason = "R."\nreview_date = 2027-03-01\n', "fingerprint"),
        (f'fingerprint = "{_FP}"\nreview_date = 2027-03-01\n', "reason"),
        (f'fingerprint = "{_FP}"\nreason = "   "\nreview_date = 2027-03-01\n', "reason"),
        (f'fingerprint = "{_FP}"\nreason = "R."\n', "review_date"),
        (f'fingerprint = "{_FP}"\nreason = "R."\nreview_date = "next spring"\n', "review_date"),
        (f'fingerprint = "{_FP}"\nreason = "R."\nreview_date = 2027-03-01T10:00:00\n', "review_date"),
        ('fingerprint = "abc"\nreason = "R."\nreview_date = 2027-03-01\n', "fingerprint"),
        (f'fingerprint = "{_FP}"\nreason = "R."\nreview_date = 2027-03-01\nowner = "me"\n', "owner"),
    ],
)
def test_a_broken_entry_gives_a_literate_error(tmp_path: Path, entry: str, message: str) -> None:
    with pytest.raises(ForePassError, match=message) as raised:
        risk_register.load_toml(_write(tmp_path, "[[risk]]\n" + entry))
    assert "entry 1" in str(raised.value)


def test_a_repeated_fingerprint_is_refused(tmp_path: Path) -> None:
    entry = f'[[risk]]\nfingerprint = "{_FP}"\nreason = "R."\nreview_date = 2027-03-01\n'
    with pytest.raises(ForePassError, match="more than once"):
        risk_register.load_toml(_write(tmp_path, entry + entry))


def test_an_unknown_top_level_key_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ForePassError, match="risks"):
        risk_register.load_toml(_write(tmp_path, "[[risks]]\nreason = 'R.'\n"))


def test_a_file_that_is_not_toml_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ForePassError, match="TOML"):
        risk_register.load_toml(_write(tmp_path, "[[risk]\n"))


def test_the_json_schema_names_the_same_required_fields() -> None:
    schema = json.loads(risk_register.schema_path().read_text(encoding="utf-8"))
    entry = schema["properties"]["risk"]["items"]
    assert sorted(entry["required"]) == sorted(risk_register.ENTRY_FIELDS)
    assert entry["additionalProperties"] is False
    assert set(entry["properties"]) == set(risk_register.ENTRY_FIELDS)
