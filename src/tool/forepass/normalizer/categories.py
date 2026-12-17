# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f5c5b0b1-3c69-4ed3-8734-66ea7f0da9f9
# Created: 2026

# COMPONENT: ForePassCategories
# PURPOSE: Maps a tool and a rule to the taxonomy category of the rule.
# RELATES: [[ForePassNormalizerCore]] [[ForePassRunWriter]]
# FLOW: normalize -> CategoryMap.category_of(tool, rule) -> category in the result properties

"""The taxonomy category map.

Each finding belongs to one of the 19 categories in
`specs/research/01-taxonomy.md`. The map works by tool and by rule prefix,
because each runner today checks one or two categories. An Opengrep rule takes
the category of its rule pack, except in the Go pack `dgryski-semgrep-go`,
whose rules span several categories and are mapped one by one. A rule that the
map does not name is uncategorized, and the summary counts it, so a gap in the
map stays visible.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core.configuration import NOTE_CATEGORY_CHOICES

CATEGORY_NAMES: dict[str, str] = {
    "1": "code security",
    "2": "supply chain and system security",
    "3": "AI-specific security",
    "4": "concurrency correctness",
    "5": "contracts and interfaces",
    "6": "maintainability",
    "7": "architecture conformance",
    "8": "performance and resource use",
    "9": "data handling and privacy",
    "10": "test and documentation quality",
    "11": "input handling",
    "12": "guide conformance",
    "13": "live exposure",
    "14": "cloud posture",
    "15": "identity posture",
    "16": "resilience and cloud design patterns",
    "17": "data integrity",
    "18": "accessibility",
    "19": "logic correctness",
}

_CODE_SECURITY = "1"
_CONCURRENCY = "4"
_CONTRACTS = "5"
_MAINTAINABILITY = "6"
_PERFORMANCE = "8"
_TEST_QUALITY = "10"
_INPUT_HANDLING = "11"
_GUIDE_CONFORMANCE = "12"
_LOGIC = "19"

# A finding in one of these categories is reported as a note by default, so it
# never fails a run, per decision D33. A rule pack can mark a maintainability or
# a performance rule as an error, such as a deprecated call. The setting
# `note_categories` can keep the tool's level for either one. The Opengrep and
# the .NET converters apply this.
# The configuration owns the list, so the setting checks against the same one.
NOTE_CATEGORIES = frozenset(NOTE_CATEGORY_CHOICES)

# Each of these tools checks code security only, so each rule is category 1.
# The secrets tools serve row T01-07.
_SECURITY_TOOLS = frozenset({"trufflehog", "gitleaks", "detect-secrets", "bandit"})

# ESLint runs the two security plugins and the logic rules of row T19-01.
_ESLINT_SECURITY_PREFIXES = ("security/", "no-unsanitized/")

# The ESLint logic rules, which `containers/eslint/eslint.config.mjs` turns on.
# A test checks that this list matches the config.
_ESLINT_LOGIC_RULES = frozenset(
    {
        "array-callback-return",
        "constructor-super",
        "for-direction",
        "getter-return",
        "no-async-promise-executor",
        "no-class-assign",
        "no-compare-neg-zero",
        "no-cond-assign",
        "no-const-assign",
        "no-constant-binary-expression",
        "no-constant-condition",
        "no-constructor-return",
        "no-dupe-args",
        "no-dupe-else-if",
        "no-dupe-keys",
        "no-duplicate-case",
        "no-empty-character-class",
        "no-ex-assign",
        "no-fallthrough",
        "no-func-assign",
        "no-import-assign",
        "no-invalid-regexp",
        "no-loss-of-precision",
        "no-misleading-character-class",
        "no-new-native-nonconstructor",
        "no-obj-calls",
        "no-promise-executor-return",
        "no-self-assign",
        "no-self-compare",
        "no-setter-return",
        "no-sparse-arrays",
        "no-template-curly-in-string",
        "no-this-before-super",
        "no-unassigned-vars",
        "no-unexpected-multiline",
        "no-unmodified-loop-condition",
        "no-unreachable-loop",
        "no-unsafe-finally",
        "no-unsafe-negation",
        "no-unsafe-optional-chaining",
        "no-useless-backreference",
        "use-isnan",
        "valid-typeof",
        "@typescript-eslint/no-duplicate-enum-values",
        "@typescript-eslint/no-extra-non-null-assertion",
        "@typescript-eslint/no-misused-new",
        "@typescript-eslint/no-non-null-asserted-nullish-coalescing",
        "@typescript-eslint/no-non-null-asserted-optional-chain",
        "@typescript-eslint/no-unsafe-declaration-merging",
    }
)

# The dispose rules that ForePass turns on by ID for row T08-12.
_DOTNET_DISPOSE_RULES = frozenset({"CA2000", "CA2213", "CA1001"})

# The .NET logic rules of row T19-01. `containers/dotnet/forepass.globalconfig`
# turns on each CA and RCS rule, and a test checks that this list matches that
# file. The C# compiler raises each CS warning by default: an always-true null
# test, an assignment to the same variable, and a comparison with itself.
DOTNET_LOGIC_RULES = frozenset(
    {
        "CS0472",
        "CS1717",
        "CS1718",
        "CA1508",
        "CA2011",
        "CA2013",
        "CA2017",
        "CA2018",
        "CA2019",
        "CA2021",
        "CA2022",
        "CA2023",
        "CA2241",
        "CA2242",
        "CA2244",
        "CA2245",
        "CA2246",
        "CA2247",
        "CA2248",
        "CA2259",
        "CA2260",
        "CA2261",
        "CA2264",
        "CA2265",
        "RCS1130",
        "RCS1157",
        "RCS1165",
        "RCS1166",
        "RCS1202",
        "RCS1210",
        "RCS1215",
        "RCS1233",
        "RCS1234",
        "RCS1256",
    }
)

# The ForePass Opengrep rules for row T19-01 share this prefix, so they are category 19.
_FOREPASS_LOGIC_PREFIX = "forepass.logic."

# The Opengrep rule packs whose rules are all about code security.
_OPENGREP_SECURITY_PACKS = frozenset({"forepass", "elttam", "federicodotta"})

# The Go pack checks several categories, so each rule has its own. Each group
# names the taxonomy row or the reason that decides the category.
_GO_PACK = "dgryski-semgrep-go"
_GO_RULES_BY_CATEGORY: dict[str, tuple[str, ...]] = {
    # T01-31: a MAC compared in time that is not constant. T01-10: a MAC or a
    # digest that the code builds wrong, so it does not protect the data.
    _CODE_SECURITY: ("use-hmac-equal", "hmac-needs-new", "hash-sum-without-write"),
    # T04-13: a lock and an unlock of different locks. T04-14: a request
    # context used by a goroutine that outlives the request. T04-04: a
    # placeholder context that drops the caller's cancellation.
    _CONCURRENCY: ("wrong-lock-unlock", "http-request-go-context", "context-todo"),
    # A method that does not implement the interface it means to, a response
    # without its content type, an error check that misses a wrapped error,
    # misuse of the io.Reader contract, and T05-10, a failure that the code
    # hides or reports as the wrong error.
    _CONTRACTS: (
        "marshal-json-pointer-receiver",
        "marshal-json-misspell",
        "unmarshal-json-misspell",
        "marshal-yaml-misspell",
        "unmarshal-yaml-misspell",
        "json-encoder-needs-type",
        "use-net-errclosed",
        "os-error-is-exist",
        "os-error-is-not-exist",
        "os-error-is-permission",
        "os-error-is-timeout",
        "read-io-eof",
        "io-readfull-n",
        "return-nil-err",
        "err-todo",
        "maybe-wrong-err",
    ),
    # A deprecated API, a redundant check, or a form that is harder to read
    # than the plain one. None of them changes what the code does.
    _MAINTAINABILITY: (
        "deprecated-ioutil-nopcloser",
        "deprecated-ioutil-readall",
        "deprecated-ioutil-readdir",
        "deprecated-ioutil-readfile",
        "deprecated-ioutil-tempdir",
        "deprecated-ioutil-tempfile",
        "deprecated-ioutil-writefile",
        "deprecated-ioutil-discard",
        "anonymous-struct-args",
        "err-nil-check",
        "use-err-error",
        "return-nil",
    ),
    # T08-12: rows, a context, a timer, or a transaction that the code never
    # releases. The others do extra work, such as a byte conversion.
    _PERFORMANCE: (
        "rows-not-closed",
        "cancelable-context-not-systematically-cancelled",
        "ctx-done-and-timers",
        "leaky-time-after",
        "newrelic-start-without-end",
        "use-math-bits",
        "use-writer-not-writestring",
        "use-write-not-fprint",
        "use-fprintf-not-write-fsprint",
    ),
    # An old-style fuzz test that the Go toolchain no longer runs.
    _TEST_QUALITY: ("go-fuzz-to-native-fuzzing",),
    # T11-04: a 64-bit parse cut down to 32 bits.
    _INPUT_HANDLING: ("parseint-downcast",),
    # T19-01: an operator, a comparison, a guard, or a format that cannot do
    # what the code intends.
    _LOGIC: (
        "bad-exponentiation",
        "bad-nil-guard",
        "odd-bitwise",
        "odd-comparison-subtract-eq-zero",
        "odd-comparison-subtract-neq-zero",
        "odd-comparison-subtract-lt-zero",
        "odd-comparison-subtract-lte-zero",
        "odd-comparison-subtract-gt-zero",
        "odd-comparison-subtract-gte-zero",
        "odd-comparison-xor-eq-zero",
        "odd-comparison-xor-neq-zero",
        "odd-compound-expression",
        "odd-sequence-ifs",
        "odd-bits-leadingzeros",
        "bad-sort-slice-function",
        "use-strings-join-path",
        "sprintf-host-port",
        "sprintf-mail-address",
        "net-ip-req-remoteaddr",
        "not-after",
        "not-before",
    ),
}
_GO_RULE_CATEGORIES: dict[str, str] = {
    rule: category for category, rules in _GO_RULES_BY_CATEGORY.items() for rule in rules
}

_RULE_ID_LINE = re.compile(r"^\s*-\s*id:\s*['\"]?([^'\"\s#]+)", re.MULTILINE)


@dataclass(frozen=True)
class CategoryMap:
    """Maps a tool and a rule to a taxonomy category.

    Attributes:
        opengrep_packs: The rule pack of each Opengrep rule, by rule identifier.
    """

    opengrep_packs: Mapping[str, str] = field(default_factory=dict)

    def category_of(self, tool_name: str, rule_id: str) -> str | None:
        """Returns the category number of a rule, or None when it is uncategorized.

        Args:
            tool_name: The tool that reported the finding.
            rule_id: The rule identifier, as the converter reports it.

        Returns:
            The category number as a string, such as "1", or None.
        """
        if tool_name in _SECURITY_TOOLS:
            return _CODE_SECURITY
        if tool_name == "forepass" and rule_id in ("forepass.suppression-comment", "forepass.suppression-file"):
            # Row T12-03: a new suppression in the target.
            return _GUIDE_CONFORMANCE
        if tool_name == "eslint":
            if rule_id in _ESLINT_LOGIC_RULES:
                return _LOGIC
            return _CODE_SECURITY if rule_id.startswith(_ESLINT_SECURITY_PREFIXES) else None
        if tool_name == "dotnet":
            return _dotnet_category(rule_id)
        if tool_name == "ruff":
            # The Ruff runner selects only the logic rules of row T19-01.
            return _LOGIC
        if tool_name == "opengrep":
            return self._opengrep_category(rule_id)
        return None

    def _opengrep_category(self, rule_id: str) -> str | None:
        """Returns the category of an Opengrep rule from its rule pack, or from the rule in the Go pack."""
        if rule_id.startswith(_FOREPASS_LOGIC_PREFIX):
            return _LOGIC
        pack = self.opengrep_packs.get(rule_id)
        if pack is None and rule_id.startswith("forepass."):
            pack = "forepass"
        if pack == _GO_PACK:
            return _GO_RULE_CATEGORIES.get(rule_id)
        return _CODE_SECURITY if pack in _OPENGREP_SECURITY_PACKS else None


def _dotnet_category(rule_id: str) -> str | None:
    """Returns the category of a .NET analyzer rule."""
    if rule_id in DOTNET_LOGIC_RULES:
        return _LOGIC
    if rule_id in _DOTNET_DISPOSE_RULES or rule_id.startswith("CA18"):
        return _PERFORMANCE
    if rule_id.startswith("RCS"):
        return _MAINTAINABILITY
    # The runner turns on the security CA rules and Security Code Scan. A
    # disabled-rule finding reports a security rule that the target turned off.
    if rule_id.startswith(("SCS", "CA")) or rule_id == "dotnet.analyzer-disabled":
        return _CODE_SECURITY
    return None


def load_opengrep_packs(rules_dir: Path) -> dict[str, str]:
    """Reads the rule pack of each Opengrep rule from the rules folder.

    A rule under `forepass/` belongs to the pack "forepass". A rule under
    `vendor/<pack>/` belongs to that pack.

    Args:
        rules_dir: The Opengrep rules folder.

    Returns:
        The pack name of each rule identifier. Empty when the folder is absent.
    """
    if not rules_dir.is_dir():
        return {}
    packs: dict[str, str] = {}
    for path in sorted(rules_dir.rglob("*")):
        if path.suffix not in (".yaml", ".yml") or not path.is_file():
            continue
        pack = _pack_of(path.relative_to(rules_dir).parts)
        if pack is None:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for rule_id in _RULE_ID_LINE.findall(text):
            packs.setdefault(rule_id, pack)
    return packs


def _pack_of(parts: tuple[str, ...]) -> str | None:
    """Returns the pack name from a rule file path relative to the rules folder."""
    if len(parts) >= 2 and parts[0] == "forepass":
        return "forepass"
    if len(parts) >= 3 and parts[0] == "vendor":
        return parts[1]
    return None


def category_counts(findings: Iterable, levels: Sequence[str]) -> list[tuple[str, dict[str, int]]]:
    """Counts findings by category and level, in category order.

    Args:
        findings: Findings with a `category` and a `level`, such as merged findings.
        levels: The levels to count, in display order.

    Returns:
        One (label, counts by level) pair for each category with a finding,
        such as "1 code security", then "uncategorized" when present.
    """
    by_category: dict[str | None, dict[str, int]] = {}
    for finding in findings:
        counts = by_category.setdefault(finding.category, {level: 0 for level in levels})
        if finding.level in counts:
            counts[finding.level] += 1
    ordered = sorted((key for key in by_category if key is not None), key=int)
    rows = [(f"{key} {CATEGORY_NAMES.get(key, '')}".strip(), by_category[key]) for key in ordered]
    if None in by_category:
        rows.append(("uncategorized", by_category[None]))
    return rows

