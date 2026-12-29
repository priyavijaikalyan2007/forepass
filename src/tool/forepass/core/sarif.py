# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ad53e3e7-9862-40d4-a525-b4a793e18243
# Created: 2026

# COMPONENT: ForePassSarif
# PURPOSE: Builds a SARIF log from ForePass findings and computes a stable fingerprint.
# RELATES: [[ForePassPackage]] [[ForePassRunner]]
# FLOW: Converter -> Finding list -> sarif.build_log -> SARIF dict -> normalizer
# SECURITY: The fingerprint uses a tool-provided key, never a raw secret value.

"""The shared SARIF model for ForePass.

Each runner's converter produces a list of findings. This module turns a list
into a SARIF log and computes a stable fingerprint for each finding, so two runs
recognize the same finding. A converter may pass a tool-provided key, such as a
redacted detector result, to keep the fingerprint stable when a line moves.
"""

import dataclasses
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
FINGERPRINT_KEY = "forepass/v1"

_FINGERPRINT_SEPARATOR = "\x00"


@dataclass(frozen=True)
class Finding:
    """One finding, before it becomes a SARIF result.

    Attributes:
        rule_id: The rule identifier, stable across runs.
        message: The human-readable message.
        uri: The file path, relative to the target root.
        start_line: The one-based line number, or None when there is none.
        level: The SARIF level: "error", "warning", or "note".
        fingerprint_key: An optional tool-provided key that keeps the
            fingerprint stable when the line moves. It must never be a raw
            secret value.
        properties: Optional SARIF result properties, such as the rule that a
            ForePass comment suppresses. They must never hold a secret value.
    """

    rule_id: str
    message: str
    uri: str
    start_line: int | None = None
    level: str = "warning"
    fingerprint_key: str | None = None
    properties: Mapping[str, object] | None = None


# The result property that holds the address of the rule's own documentation, which the agent brief links (#514).
HELP_URI = "forepass/help_uri"
# A documentation address that a report may show: https, with no space, quote, or angle bracket, and no longer than
# 300 characters. The address comes from a tool's output, so a report shows no other address.
_HELP_URI = re.compile(r"https://(?P<host>[A-Za-z0-9][A-Za-z0-9.\-]*)(?:/[A-Za-z0-9._~%/#:?=&+\-]*)?")
# The one host where each tool that names its rule's page documents its rules: Bandit, Ruff, PMD, and KICS for
# Compose. A report links no address on another host, whatever a result's properties hold.
HELP_HOSTS = frozenset({"bandit.readthedocs.io", "docs.astral.sh", "docs.pmd-code.org", "docs.docker.com"})


def help_properties(url: object, host: str) -> dict[str, str] | None:
    """Returns the result properties that link a rule's documentation, or None for an address that is not safe.

    Args:
        url: The address that the tool gave.
        host: The one host where the tool documents its rules, such as "docs.pmd-code.org".
    """
    return {HELP_URI: url} if host in HELP_HOSTS and _help_host(url) == host else None


def help_uri(result: dict) -> str | None:
    """Returns the documentation address that a SARIF result carries, or None."""
    properties = result.get("properties")
    value = properties.get(HELP_URI) if isinstance(properties, dict) else None
    return value if isinstance(value, str) and _help_host(value) in HELP_HOSTS else None


def _help_host(url: object) -> str | None:
    """Returns the host of a documentation address that a report may show, or None."""
    match = _HELP_URI.fullmatch(url) if isinstance(url, str) and len(url) <= 300 else None
    return match.group("host") if match is not None else None


def suppressed_in_source(result: dict) -> bool:
    """Returns whether a tool marked a SARIF result as suppressed in the source.

    A tool that keeps a suppressed result in its log, such as the .NET compiler
    or Opengrep, marks it with a suppression of kind "inSource".

    Args:
        result: One SARIF result from a tool's log.

    Returns:
        True when the result carries an "inSource" suppression.
    """
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list):
        return False
    return any(isinstance(item, dict) and item.get("kind") == "inSource" for item in suppressions)


def accepted_risk(result: dict) -> bool:
    """Returns whether a SARIF result is marked as an accepted risk.

    ForePass marks a finding that the accepted-risk register covers with a
    suppression of kind "external" and status "accepted".
    """
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list):
        return False
    return any(
        isinstance(item, dict) and item.get("kind") == "external" and item.get("status") == "accepted"
        for item in suppressions
    )


def rule_levels(run: dict) -> dict[str, str]:
    """Returns the default level of each rule that a SARIF run describes.

    SARIF 2.1.0 lets a result leave out its level. The result then takes the
    level in `defaultConfiguration` of its rule. Opengrep writes its results
    that way.

    Args:
        run: One run of a parsed SARIF log.

    Returns:
        The level of each rule identifier that names one.
    """
    driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
    rules = driver.get("rules") if isinstance(driver, dict) else None
    levels: dict[str, str] = {}
    for rule in rules if isinstance(rules, list) else []:
        if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
            continue
        configuration = rule.get("defaultConfiguration")
        level = configuration.get("level") if isinstance(configuration, dict) else None
        if isinstance(level, str):
            levels[rule["id"]] = level
    return levels


def result_level(result: dict, levels: Mapping[str, str]) -> object:
    """Returns the level of a result, or the default level of its rule when it has none."""
    level = result.get("level")
    if level is not None:
        return level
    rule_id = result.get("ruleId")
    return levels.get(rule_id) if isinstance(rule_id, str) else None


def fingerprint(tool_name: str, finding: Finding) -> str:
    """Computes a stable fingerprint for a finding.

    When the finding carries a fingerprint key, the fingerprint uses the tool,
    the rule, the file, and that key, so it stays stable when the line moves.
    Otherwise it falls back to the message and the line.

    Args:
        tool_name: The name of the tool that produced the finding.
        finding: The finding to fingerprint.

    Returns:
        A hexadecimal digest that identifies the finding across runs.
    """
    if finding.fingerprint_key is not None:
        parts = [tool_name, finding.rule_id, finding.uri, finding.fingerprint_key]
    else:
        parts = [tool_name, finding.rule_id, finding.uri, finding.message, str(finding.start_line)]
    payload = _FINGERPRINT_SEPARATOR.join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_log(
    tool_name: str,
    findings: Sequence[Finding],
    *,
    information_uri: str | None = None,
) -> dict:
    """Builds a SARIF log from a tool name and its findings.

    Args:
        tool_name: The name of the tool whose findings these are.
        findings: The findings to include.
        information_uri: An optional link to the tool's documentation.

    Returns:
        A SARIF 2.1.0 log as a dictionary.
    """
    driver: dict = {"name": tool_name, "rules": _rules_of(findings)}
    if information_uri is not None:
        driver["informationUri"] = information_uri

    results = [_result_of(tool_name, finding) for finding in _numbered(findings)]
    return {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def _numbered(findings: Sequence[Finding]) -> list[Finding]:
    """Numbers the findings that share a rule, a file, and a fingerprint key.

    Two findings can share a key, such as one secret in two places in a file,
    or two identical lines that a rule flags. Each place after the first, in
    line order, gets an occurrence number in its key, so neither finding hides
    the other. Two findings at one line with one message are one finding that
    a tool reported twice, so they keep one key.
    """
    places: dict[tuple[str, str, str], set[tuple[int, str]]] = {}
    for finding in findings:
        if finding.fingerprint_key is not None:
            group = (finding.rule_id, finding.uri, finding.fingerprint_key)
            places.setdefault(group, set()).add((finding.start_line or 0, finding.message))
    ranks = {group: {place: rank for rank, place in enumerate(sorted(found))} for group, found in places.items()}

    numbered: list[Finding] = []
    for finding in findings:
        if finding.fingerprint_key is None:
            numbered.append(finding)
            continue
        key = (finding.rule_id, finding.uri, finding.fingerprint_key)
        rank = ranks[key][(finding.start_line or 0, finding.message)]
        key = finding.fingerprint_key if rank == 0 else f"{finding.fingerprint_key}#{rank}"
        numbered.append(dataclasses.replace(finding, fingerprint_key=key))
    return numbered


def _rules_of(findings: Sequence[Finding]) -> list[dict]:
    """Returns the unique rule descriptors, in first-seen order."""
    seen: dict[str, dict] = {}
    for finding in findings:
        if finding.rule_id not in seen:
            seen[finding.rule_id] = {"id": finding.rule_id}
    return list(seen.values())


def _result_of(tool_name: str, finding: Finding) -> dict:
    """Builds one SARIF result from a finding."""
    region: dict = {}
    if finding.start_line is not None:
        region["startLine"] = finding.start_line

    physical_location: dict = {"artifactLocation": {"uri": finding.uri}}
    if region:
        physical_location["region"] = region

    result = {
        "ruleId": finding.rule_id,
        "level": finding.level,
        "message": {"text": finding.message},
        "locations": [{"physicalLocation": physical_location}],
        "partialFingerprints": {FINGERPRINT_KEY: fingerprint(tool_name, finding)},
    }
    if finding.properties:
        result["properties"] = dict(finding.properties)
    return result
