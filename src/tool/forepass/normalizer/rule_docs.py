# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 27bb4d9a-693b-4f47-9ebe-2359fb48fb40
# Created: 2026

# COMPONENT: ForePassRuleDocs
# PURPOSE: Gives the address of a rule's own documentation, and the remedy of each taxonomy category, for the brief.
# RELATES: [[ForePassAgentBrief]] [[ForePassCategories]]
# FLOW: agent_brief -> rule_docs.address(finding) and rule_docs.remedy(rule, category) -> text
# SECURITY: Each address is a fixed scheme with a checked rule code, or a checked https address from the tool.

"""The documentation and the remedy of a rule, for the agent brief (#514).

A tool that names its rule's page in its output, such as Bandit, Ruff, PMD, and KICS, gives the address. For a tool
that does not, the address follows the scheme that the tool documents. ShellCheck prints its wiki address in its own
output, hadolint's README links each rule's wiki page, Error Prone has a page for each bug pattern, Infer lists each
issue type on one page, and Microsoft documents each code analysis rule. Each scheme was checked on 29 December 2026
with a real rule, and a made-up code gives no such page.
"""

import re

from forepass.normalizer.core import MergedFinding

# The rule code that each scheme takes, so that no other text can reach an address.
_SCHEMES = (
    (re.compile(r"shellcheck\.(SC\d{4})"), "https://www.shellcheck.net/wiki/{0}"),
    (re.compile(r"hadolint\.(DL\d{4})"), "https://github.com/hadolint/hadolint/wiki/{0}"),
    (re.compile(r"hadolint\.(SC\d{4})"), "https://www.shellcheck.net/wiki/{0}"),
    (re.compile(r"infer\.([A-Z][A-Z0-9_]{1,80})"), "https://fbinfer.com/docs/all-issue-types/#{lower}"),
    (re.compile(r"(?:dotnet\.)?(CA\d{4})"),
     "https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/{lower}"),
)
# Error Prone's checks have a page each, but NullAway is a plugin with no page there.
_ERROR_PRONE = re.compile(r"errorprone\.([A-Z][A-Za-z0-9]{1,80})")
_NO_ERROR_PRONE_PAGE = frozenset({"NullAway"})

# The remedy of a secret, whichever tool found it.
SECRET_REMEDY = (
    "Remove the secret from the code and rotate it at the provider. Store it in a secret manager and read it at"
    " runtime."
)
_SECRET_TOOLS = frozenset({"trufflehog", "gitleaks", "detect-secrets"})

# The remedy of each taxonomy category, for the rule of each finding in it. The message of each item and the rule's
# documentation give the detail.
CATEGORY_REMEDIES: dict[str, str] = {
    "1": "Change the code so that untrusted data cannot reach the unsafe call that the message names. Use the safe"
         " form of that call.",
    "2": "Remove the setting that weakens the system, or pin the dependency, image, or action to a reviewed version,"
         " as the message names.",
    "3": "Limit what the model and its tools can read and do, and check the data that reaches the model.",
    "4": "Guard the shared state that the message names with one lock or a thread-safe type. Release each lock on"
         " every path.",
    "5": "Make the code meet the contract that the message names, such as the rule for null, equality, or close.",
    "6": "Simplify or remove the code that the message names, so that it reads clearly and does one thing.",
    "7": "Move the code or the dependency so that each component uses only the components that the architecture"
         " allows.",
    "8": "Release or limit the resource that the message names, or replace the costly pattern with its efficient"
         " form.",
    "9": "Keep the personal or sensitive data that the message names out of logs and responses, and protect it at"
         " rest.",
    "10": "Add or correct the test or the documentation that the message names, so that it checks or describes the"
          " real behavior.",
    "11": "Validate and encode the input that the message names where it enters, before any use.",
    "12": "Follow the guide rule that the message names, such as a template or style rule.",
    "13": "Close or protect the exposed endpoint or header that the message names.",
    "14": "Change the cloud setting that the message names to its restricted value.",
    "15": "Tighten the identity setting that the message names, such as a role, a flow, or a session rule.",
    "16": "Add the limit, timeout, health check, or retry that the message names, so that the service survives a"
          " failure.",
    "17": "Make the write that the message names atomic or validated, so that no partial or wrong data stays.",
    "18": "Correct the markup that the message names, so that assistive technology can read and use it.",
    "19": "Correct the expression or the control flow that the message names, so that the code does what it says.",
}


def address(finding: MergedFinding) -> str | None:
    """Returns the address of the documentation of a finding's rule, or None when ForePass knows none."""
    if finding.help_uri is not None:
        return finding.help_uri
    for rule_id in finding.rule_ids:
        for pattern, scheme in _SCHEMES:
            match = pattern.fullmatch(rule_id)
            if match is not None:
                return scheme.format(match.group(1), lower=match.group(1).lower())
        match = _ERROR_PRONE.fullmatch(rule_id)
        if match is not None and match.group(1) not in _NO_ERROR_PRONE_PAGE:
            return f"https://errorprone.info/bugpattern/{match.group(1)}"
    return None


def remedy(finding: MergedFinding) -> str:
    """Returns the remedy for a finding's rule: a secret's, its category's, or the reading of its documentation."""
    if finding.rule_id.startswith("secret.") or set(finding.tools) & _SECRET_TOOLS:
        return SECRET_REMEDY
    if finding.category in CATEGORY_REMEDIES:
        return CATEGORY_REMEDIES[finding.category]
    tools = " and ".join(finding.tools)
    return f"Apply the fix that {tools} gives for {finding.rule_id}, in its documentation and in each item's message."
