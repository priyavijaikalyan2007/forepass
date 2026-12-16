# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 59ee24d0-8827-4811-b183-844cd5ea888d
# Created: 2026

# COMPONENT: ForePassRiskRegister
# PURPOSE: Loads and checks the accepted-risk register from TOML or JSON into one model.
# RELATES: [[ForePassNormalizerCore]] [[ForePassConfiguration]]
# FLOW: forepass-risks.toml or a JSON document -> from_mapping -> RiskRegister
# SECURITY: Reads the register and never writes it. Every entry needs a reason and a review date.

"""The accepted-risk register.

The register lists the findings that the user decided not to fix. It lives in
`forepass-risks.toml` in the target root, per decision D31. Each `[[risk]]`
entry names the ForePass fingerprint of a finding, a reason, and a review date.
All three are required.

One model holds the register, whether it comes from the TOML file or from a
JSON document with the same structure, such as one from a backend. The JSON
Schema `schemas/forepass-risks.schema.json` defines the format, per decision
D30. The loader applies the same checks, so it needs no schema library.
"""

import datetime as dt
import json
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from forepass.core.errors import ForePassError

REGISTER_FILE = "forepass-risks.toml"
ENTRY_FIELDS = ("fingerprint", "reason", "review_date")

_TOP_LEVEL_KEYS = frozenset({"risk", "$schema"})
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_SCHEMA_FILE = Path(__file__).resolve().parent.parent / "schemas" / "forepass-risks.schema.json"


@dataclass(frozen=True)
class RiskEntry:
    """One accepted risk.

    Attributes:
        fingerprint: The ForePass fingerprint of the finding.
        reason: Why the user accepts the risk.
        review_date: The date to review the entry again.
    """

    fingerprint: str
    reason: str
    review_date: dt.date

    def expired_on(self, day: dt.date) -> bool:
        """Returns whether the entry has expired on a day, which is after its review date."""
        return day > self.review_date


@dataclass(frozen=True)
class RiskRegister:
    """The accepted-risk register, in file order."""

    entries: tuple[RiskEntry, ...] = ()

    def get(self, fingerprint: str) -> RiskEntry | None:
        """Returns the entry for a fingerprint, or None."""
        for entry in self.entries:
            if entry.fingerprint == fingerprint:
                return entry
        return None


def schema_path() -> Path:
    """Returns the path of the JSON Schema that defines the register."""
    return _SCHEMA_FILE


def load_for_target(target_path: Path) -> RiskRegister:
    """Loads the register from the target root, or returns an empty register.

    Args:
        target_path: The target folder.

    Returns:
        The register, empty when the target has no register file.

    Raises:
        ForePassError: If the register file is malformed.
    """
    path = target_path / REGISTER_FILE
    return load_toml(path) if path.is_file() else RiskRegister()


def load_toml(path: Path) -> RiskRegister:
    """Loads a register from a TOML file.

    Raises:
        ForePassError: If the file is not TOML or an entry is broken.
    """
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise ForePassError(f"The accepted-risk register '{path}' is not valid TOML: {error}.") from error
    return from_mapping(data, source=str(path))


def loads_json(text: str, *, source: str = "the JSON register") -> RiskRegister:
    """Loads a register from a JSON document with the same structure as the TOML file.

    Raises:
        ForePassError: If the text is not JSON or an entry is broken.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise ForePassError(f"The accepted-risk register in {source} is not valid JSON: {error}.") from error
    if not isinstance(data, dict):
        raise ForePassError(f"The accepted-risk register in {source} must be a JSON object.")
    return from_mapping(data, source=source)


def from_mapping(data: Mapping[str, object], *, source: str) -> RiskRegister:
    """Checks a parsed register and builds the model.

    Args:
        data: The parsed TOML or JSON document.
        source: A name for the document, used in each error.

    Returns:
        The register.

    Raises:
        ForePassError: If a key is unknown, or an entry is missing a field, has
            an empty reason, a date that is not a date, a bad fingerprint, or a
            repeated fingerprint.
    """
    unknown = sorted(set(data) - _TOP_LEVEL_KEYS)
    if unknown:
        raise ForePassError(
            f"The accepted-risk register {source} has an unknown key '{unknown[0]}'. "
            "List each accepted risk in a [[risk]] entry."
        )
    raw_entries = data.get("risk", [])
    if not isinstance(raw_entries, list):
        raise ForePassError(f"The accepted-risk register {source} must list its entries as [[risk]] tables.")

    entries: list[RiskEntry] = []
    seen: set[str] = set()
    for number, raw in enumerate(raw_entries, start=1):
        entry = _entry(raw, number, source)
        if entry.fingerprint in seen:
            raise ForePassError(
                f"The accepted-risk register {source}, entry {number}, names the fingerprint "
                f"{entry.fingerprint[:16]} more than once. Keep one entry for each finding."
            )
        seen.add(entry.fingerprint)
        entries.append(entry)
    return RiskRegister(entries=tuple(entries))


def _entry(raw: object, number: int, source: str) -> RiskEntry:
    """Checks one entry and builds it."""
    where = f"The accepted-risk register {source}, entry {number},"
    if not isinstance(raw, dict):
        raise ForePassError(f"{where} must be a table.")
    unknown = sorted(set(raw) - set(ENTRY_FIELDS))
    if unknown:
        known = ", ".join(ENTRY_FIELDS)
        raise ForePassError(f"{where} has an unknown key '{unknown[0]}'. The known keys are: {known}.")

    fingerprint = raw.get("fingerprint")
    if not isinstance(fingerprint, str) or not _FINGERPRINT.match(fingerprint):
        raise ForePassError(
            f"{where} needs a fingerprint: the 64-character forepass/v1 value of the finding in findings.sarif."
        )
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise ForePassError(f"{where} needs a reason that says why the risk is accepted.")
    return RiskEntry(fingerprint=fingerprint, reason=reason.strip(), review_date=_review_date(raw, where))


def _review_date(raw: dict, where: str) -> dt.date:
    """Reads the review date from a TOML date or an ISO date string."""
    value = raw.get("review_date")
    # A TOML date-time is a datetime, which is also a date, so refuse it first.
    if isinstance(value, dt.datetime):
        raise ForePassError(f"{where} has a review_date with a time. Give a date, such as 2027-03-01.")
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str):
        try:
            return dt.date.fromisoformat(value)
        except ValueError:
            pass
    raise ForePassError(f"{where} needs a review_date, such as 2027-03-01.")
