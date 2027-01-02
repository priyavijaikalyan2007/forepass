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

import yaml

from forepass.core import safe_yaml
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
_SUPPLY_CHAIN = "2"
_CONCURRENCY = "4"
_CONTRACTS = "5"
_MAINTAINABILITY = "6"
_ARCHITECTURE = "7"
_PERFORMANCE = "8"
_TEST_QUALITY = "10"
_INPUT_HANDLING = "11"
_GUIDE_CONFORMANCE = "12"
_LIVE_EXPOSURE = "13"
_CLOUD_POSTURE = "14"
_IDENTITY_POSTURE = "15"
_RESILIENCE = "16"
_ACCESSIBILITY = "18"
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
DOTNET_DISPOSE_RULES = frozenset({"CA2000", "CA2213", "CA1001"})

# Each analyzer rule of the .NET image, from `data/dotnet-rules.tsv`, which scripts/refresh_dotnet_rules.py writes
# from the image (#546). Each rule runs at its authors' default severity, per decision D49, unless it is taste or
# stays off for the reason that the file gives.
_DOTNET_RULES_FILE = Path(__file__).resolve().parents[1] / "data" / "dotnet-rules.tsv"


@dataclass(frozen=True)
class DotnetRule:
    """One analyzer rule of the .NET image.

    Attributes:
        category: The category that its analyzer gives it, such as "Design", or "-" for none.
        severity: Its default severity: Hidden, Info, Warning, or Error.
        enabled: Whether it is enabled by default.
        decision: "run", "taste", or "off".
        reason: Why a taste rule or an off rule is not reported, or "-".
    """

    category: str
    severity: str
    enabled: bool
    decision: str
    reason: str


def _read_dotnet_rules() -> dict[str, DotnetRule]:
    rules: dict[str, DotnetRule] = {}
    for line in _DOTNET_RULES_FILE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            rule, category, severity, enabled, decision, reason = line.split("\t")
            rules[rule] = DotnetRule(category, severity, enabled == "on", decision, reason)
    return rules


DOTNET_RULES = _read_dotnet_rules()
DOTNET_TASTE_RULES = frozenset(rule for rule, item in DOTNET_RULES.items() if item.decision == "taste")
DOTNET_OFF_RULES = frozenset(rule for rule, item in DOTNET_RULES.items() if item.decision == "off")
# The ForePass category of each category that the SDK's analyzers give a rule, as PMD's and SpotBugs' categories map
# (#546). Usage follows PMD's best practices, design and documentation follow PMD's, and reliability, globalization,
# and interoperability follow PMD's error-prone category and SpotBugs' correctness and i18n categories. Naming is
# taste, so the runner drops it unless the setting taste_rules keeps it, and it goes where PMD's code style goes.
# The SDK's source generators give ComInterfaceGenerator, an interoperability category.
DOTNET_ANALYZER_CATEGORIES = {
    "Security": _CODE_SECURITY,
    "Performance": _PERFORMANCE,
    "Maintainability": _MAINTAINABILITY,
    "Usage": _MAINTAINABILITY,
    "Design": _GUIDE_CONFORMANCE,
    "Documentation": _GUIDE_CONFORMANCE,
    "Naming": _GUIDE_CONFORMANCE,
    "Reliability": _LOGIC,
    "Globalization": _LOGIC,
    "Interoperability": _LOGIC,
    "ComInterfaceGenerator": _LOGIC,
}
# A compiler warning: CS and four digits from the C# compiler, or BC4 and four digits from the Visual Basic compiler,
# whose errors start with BC3 (#551).
_COMPILER_WARNING = re.compile(r"CS\d{4}|BC4\d{4}")
# The ID that .NET's Obsolete attribute gives a deprecated API in place of CS0618, such as SYSLIB0011 for
# BinaryFormatter. The SYSLIB1xxx range belongs to the source generators, which the rule list holds.
_OBSOLETE_API = re.compile(r"SYSLIB0\d{3}")
# The C# compiler warnings of the maintainability category, named as in Roslyn's ErrorCode.cs (#546). Each other
# compiler warning is a likely logic defect, row T19-01.
DOTNET_COMPILER_MAINTAINABILITY = frozenset({
    # Row T06-09, a deprecated API: WRN_DeprecatedSymbol, WRN_DeprecatedSymbolStr, WRN_NonObsoleteOverridingObsolete,
    # WRN_ObsoleteOverridingNonObsolete, WRN_DeprecatedCollectionInitAddStr, and WRN_DeprecatedCollectionInitAdd.
    "CS0612", "CS0618", "CS0672", "CS0809", "CS1062", "CS1064",
    # Row T06-04, code that nothing uses: WRN_UnreferencedEvent, WRN_UnreferencedLabel, WRN_UnreferencedVar,
    # WRN_UnreferencedField, WRN_UnreferencedVarAssg, WRN_UnreferencedFieldAssg, and WRN_UnreferencedLocalFunction.
    "CS0067", "CS0164", "CS0168", "CS0169", "CS0219", "CS0414", "CS8321",
    # Row T06-17, a documentation comment: WRN_AmbiguousXMLReference, the XML, tag, reference, and include warnings
    # from WRN_XMLParseError to WRN_UnmatchedTypeParamRefTag, and WRN_UnqualifiedNestedTypeInCref.
    "CS0419", "CS1570", "CS1571", "CS1572", "CS1573", "CS1574", "CS1580", "CS1581", "CS1584", "CS1587", "CS1589",
    "CS1590", "CS1591", "CS1592", "CS1710", "CS1711", "CS1712", "CS1723", "CS1734", "CS1735", "CS8018",
    # The Visual Basic compiler's counterparts, named as in Roslyn's Errors.vb (#551). Row T06-09:
    # WRN_UseOfObsoleteSymbol2, WRN_UseOfObsoleteSymbolNoMessage1, WRN_UseOfObsoletePropertyAccessor3 and 2,
    # WRN_NoNonObsoleteConstructorOnBase3 and 4, WRN_RequiredNonObsoleteNewCall3 and 4, and
    # WRN_ObsoleteIdentityDirectCastForValueType. WRN_ObsoleteClassInitialize and WRN_ObsoleteClassTerminate have no
    # message, and no code of the compiler reports them.
    "BC40000", "BC40008", "BC40019", "BC40020", "BC41001", "BC41002", "BC41003", "BC41004", "BC42349",
    # Row T06-04: WRN_UnusedLocal and WRN_UnusedLocalConst.
    "BC42024", "BC42099",
    # Row T06-17: the XML documentation warnings from WRN_XMLDocBadXMLLine to WRN_XMLDocInvalidXMLFragment, and
    # WRN_XMLDocCrefToTypeParameter. WRN_XMLCannotWriteToXMLDocFile2, BC42311, reports a file that the build could not
    # write, as CS1569 does, so it stays with the other warnings. No code of the compiler reports
    # WRN_XMLDocStartTagWithNoEndTag, BC42316, and DocumentationCommentCompiler.Includes.vb writes
    # WRN_XMLDocBadFormedXML, BC42321, only into the documentation file, so neither is here.
    "BC42300", "BC42301", "BC42302", "BC42303", "BC42304", "BC42305", "BC42306", "BC42307", "BC42308", "BC42309",
    "BC42310", "BC42312", "BC42313", "BC42314", "BC42315", "BC42317", "BC42318", "BC42319", "BC42320", "BC42375",
})

# The compiler warnings that the .NET SDK turns off by default, in SDK 10.0.403. Microsoft.NET.Sdk.CSharp.props puts
# CS1701 and CS1702 in NoWarn, for a reference that the build's unification resolves. Roslyn's
# Microsoft.CSharp.Core.targets adds CS8002 for .NET, "because it ignores strong naming". They stay off, as a rule
# that its own release disables does, per decision D49 (#546). Microsoft.NET.Sdk.VisualBasic.props sets the NoWarn of a
# Visual Basic project that sets none to ten warnings of implicit conversion and late binding, which Option Strict
# Custom uses. Microsoft.VisualBasic.Core.targets adds BC41997 for .NET, as the C# targets add CS8002 (#551).
DOTNET_SDK_NOWARN = frozenset({
    "CS1701", "CS1702", "CS8002",
    "BC41997", "BC41999", "BC42016", "BC42017", "BC42018", "BC42019", "BC42020", "BC42021", "BC42022", "BC42032",
    "BC42036",
})

# The Roslynator rules of the performance category (#544). Roslynator's authors gave 14 rules the category
# Performance in `src/Analyzers/Analyzers.xml` up to release 4.3.0, and release 4.4.0 dropped the categories. These
# are the 8 of them that release 5.0.1 still holds. The other 6, such as RCS1082, have the status Disabled there.
# RCS1080, RCS1096, RCS1198, and RCS1231 are off by default, so they run only when a target enables them.
DOTNET_ROSLYNATOR_PERFORMANCE_RULES = frozenset(
    {"RCS1077", "RCS1080", "RCS1096", "RCS1197", "RCS1198", "RCS1231", "RCS1235", "RCS1242"}
)

# The .NET logic rules of row T19-01. `containers/dotnet/forepass.globalconfig`
# turns on each CA and RCS rule, and a test checks that this list matches that
# file. The C# compiler raises each CS warning by default: an always-true null
# test, an assignment to the same variable, and a comparison with itself.
# The ShellCheck checks that find a likely logic defect, for row T19-01. Each
# code and its level was read from the source of the pinned release, v0.12.0.
# The runner reports each error and warning. Each other check is in category 2,
# row T02-15, such as a syntax error, an unquoted expansion, a portability
# defect, or an unsafe command, except the two kinds in _SHELLCHECK_OTHER_ROWS.
SHELLCHECK_LOGIC_RULES = frozenset(
    {
        # Parser: a test of a command's output where its exit code was meant,
        # `$10` read as `$1` and `0`, `$` on the left of an assignment, `==` as a
        # command, a backslash that a comment swallows, a stray `&` or `<`, a
        # shebang without `!`, which is a comment, so another shell runs the
        # script, and a pasted Unicode space, quote, or HTML entity.
        "SC1012", "SC1014", "SC1018", "SC1037", "SC1066", "SC1097", "SC1109", "SC1110",
        "SC1113", "SC1132", "SC1142", "SC1143",
        # A pipeline or a string where a command's output was meant, a loop that
        # runs once, and commas where spaces separate the items.
        "SC2033", "SC2036", "SC2037", "SC2041", "SC2042", "SC2043", "SC2054",
        # A test that is constant, always true, or always false, an operator that
        # does not exist, and a glob where a regex was meant.
        "SC2049", "SC2050", "SC2051", "SC2055", "SC2056", "SC2057", "SC2058",
        "SC2063", "SC2070", "SC2073", "SC2074", "SC2075", "SC2076", "SC2077",
        "SC2078", "SC2079", "SC2080", "SC2158", "SC2159", "SC2193", "SC2194",
        "SC2195", "SC2198", "SC2199", "SC2200", "SC2201", "SC2202", "SC2203",
        "SC2204", "SC2205", "SC2252", "SC2255", "SC2333", "SC2334",
        "SC2071", "SC2072", "SC2081", "SC2122", "SC2144", "SC2157", "SC2245",
        "SC2309", "SC2332",
        # A trap, an alias, or a here document that expands at the wrong time, and
        # a redirection in the wrong order or read as a comparison.
        "SC2064", "SC2065", "SC2069", "SC2087", "SC2139", "SC2142", "SC2262",
        # A double-quoted loop list, a broken find -exec or -o, and an indirection
        # that does not work.
        "SC2066", "SC2067", "SC2082", "SC2146", "SC2227",
        # Output that runs as a command, a path with a space that runs another
        # command, an exec that ends the script, an assignment only a subshell
        # sees, and an exit that leaves only a subshell.
        "SC2083", "SC2084", "SC2091", "SC2092", "SC2093", "SC2097", "SC2098", "SC2104", "SC2106",
        "SC2105", "SC2150",
        # A tilde in quotes, arithmetic without $((..)), a character class without
        # its outer brackets, and && or || inside a single test.
        "SC2088", "SC2099", "SC2100", "SC2101", "SC2107", "SC2108", "SC2109", "SC2110",
        # An assignment that does not assign: set var=value, PATH as a plain name,
        # an array assigned to a string, a glob in an assignment, an export of
        # the value, a read of the wrong name, and += that appends.
        "SC2121", "SC2123", "SC2124", "SC2125", "SC2141", "SC2163", "SC2209",
        "SC2229", "SC2316", "SC2318", "SC2324",
        # Quotes kept in a variable that the shell will not respect, an array
        # read as its first element or as a string, a loop over values where
        # keys were meant, and a variable read but never assigned.
        "SC2089", "SC2090", "SC2128", "SC2154", "SC2178", "SC2179", "SC2302", "SC2303",
        # A return or an exit outside 0 to 255, and a status that wraps.
        "SC2151", "SC2152", "SC2241", "SC2242", "SC2340", "SC2341",
        # A nested loop that overrides its parent's index, local outside a
        # function, an invalid number, and a signal that cannot be trapped.
        "SC2165", "SC2167", "SC2168", "SC2170", "SC2171", "SC2173", "SC2174",
        # Arrays and printf arguments that do not match.
        "SC2180", "SC2182", "SC2183", "SC2190", "SC2191", "SC2192",
        # A redirection with no command, one that overrides a pipe, and output
        # that a command substitution loses.
        "SC2188", "SC2189", "SC2210", "SC2238", "SC2257", "SC2259", "SC2260",
        "SC2261", "SC2327", "SC2328",
        # A glob or a flag used as a command name, piping to a command that reads
        # no input, getopts flags that the case does not match, and case
        # patterns that override or never match.
        "SC2211", "SC2213", "SC2214", "SC2215", "SC2216", "SC2217", "SC2221", "SC2222",
        # A function called before its definition or that calls itself, and sudo
        # with a builtin.
        "SC2218", "SC2232", "SC2264",
        # A function that reads arguments that no caller passes, a command that
        # swallows the loop's input, and sudo that does not cover a redirection.
        "SC2120", "SC2095", "SC2024",
        # mv, cp, or ln with no destination, and chmod -r.
        "SC2224", "SC2225", "SC2226", "SC2253",
        # A translated string that is a variable name, and a trailing comma.
        "SC2247", "SC2256", "SC2258",
        # & or | where && or || was meant.
        "SC2265", "SC2266",
        # A comparison or an assignment that runs as a command, and a merge
        # conflict marker.
        "SC2270", "SC2271", "SC2272", "SC2273", "SC2274", "SC2275", "SC2276",
        "SC2277", "SC2278", "SC2279", "SC2280", "SC2281", "SC2282", "SC2283",
        "SC2284", "SC2285", "SC2286", "SC2287", "SC2288", "SC2289", "SC2290",
        # A parameter expansion that cannot work, and expr arguments that it
        # misreads.
        "SC2296", "SC2297", "SC2299", "SC2300", "SC2301", "SC2304", "SC2307",
        # $? that reads the status of the wrong command, ! in the middle of a
        # pipeline, an invalid nested expansion, and grep -q whose status a
        # pipefail pipeline can lose.
        "SC2319", "SC2320", "SC2326", "SC2298", "SC2337",
    }
)

# Two ShellCheck checks fit other rows: an unused variable is dead code, row
# T06-04, and a Bats `!` that never fails its test is a test with no
# assertion, row T10-01.
_SHELLCHECK_OTHER_ROWS = {"SC2034": _MAINTAINABILITY, "SC2314": _TEST_QUALITY, "SC2315": _TEST_QUALITY}

# The actionlint rules outside category 19. An expression that puts untrusted
# input into a script is row T01-03, and a password written into a workflow is
# row T01-07. A deprecated workflow command is row T06-09, and an unused Python
# name in a run: step is dead code, row T06-04. Each other actionlint rule
# finds a workflow that does not do what it reads as, so it is row T19-01.
_ACTIONLINT_OTHER_ROWS = {
    "actionlint.untrusted-input": _CODE_SECURITY,
    "actionlint.credentials": _CODE_SECURITY,
    "actionlint.deprecated-commands": _MAINTAINABILITY,
    "actionlint.pyflakes-unused": _MAINTAINABILITY,
}

# The hadolint rules that find a Dockerfile that does not do what it reads as,
# for row T19-01. Each rule and its level was read from the source of the
# pinned release, v2.16.1. MAINTAINER, DL4000, is a deprecated instruction, row
# T06-09. Each other hadolint rule is in category 2: rows T02-04, T02-05,
# T02-06, and T02-13 for a moving tag, a root user, a secret, and an unpinned
# install, and row T02-16 for the rest, such as a parse error, DL1000.
HADOLINT_LOGIC_RULES = frozenset(
    {
        # An instruction that hadolint finds out of place: before FROM, a
        # relative WORKDIR, or a relative COPY with no WORKDIR.
        "DL3000", "DL3045", "DL3061",
        # A second CMD, ENTRYPOINT, or HEALTHCHECK, which replaces the first.
        "DL3012", "DL4003", "DL4004",
        # A stage name used twice, or a reserved word, and COPY --from a stage
        # that does not exist or is the current one.
        "DL3022", "DL3023", "DL3024", "DL3063",
        # COPY of several files to a destination that is not a folder, an ENV
        # that reads a variable that it defines, and ONBUILD of FROM or ONBUILD.
        "DL3021", "DL3043", "DL3044",
        # A port outside 0 to 65535.
        "DL3011",
        # An install without -y, which waits for input and fails the build.
        "DL3014", "DL3030", "DL3034", "DL3038",
        # A RUN with a pipe and no pipefail, so a failure before the pipe is lost.
        "DL4006",
    }
)

_HADOLINT_OTHER_ROWS = {"hadolint.DL4000": _MAINTAINABILITY}

# The SQLFluff rules that find a query that does not do what it reads as, for
# row T19-01. Each was listed from `sqlfluff rules` in the pinned image, 4.6.0,
# and kept after the noise run on the SQL of the sample application.
SQLFLUFF_LOGIC_RULES = frozenset(
    {
        # A table alias used twice in one clause, and a set query whose parts
        # give different numbers of columns.
        "AL04", "AM07",
        # A join with no condition, and LIMIT or OFFSET with no ORDER BY, so the
        # rows that come back are not stable.
        "AM08", "AM09",
        # `= NULL` or `<> NULL`, which is never true.
        "CV05",
        # A column alias used inside its own OVER clause.
        "RF07",
        # A redundant constant expression, such as `1 = 1`, and a joined table
        # that the query never uses.
        "ST10", "ST11",
    }
)
# Redundant SQL, for rows T06-05 and T06-04: DISTINCT with GROUP BY, and a
# common table expression that the query never uses. Each is a note.
SQLFLUFF_MAINTAINABILITY_RULES = frozenset({"AM01", "ST03"})
SQLFLUFF_RULE_PREFIX = "sqlfluff."

# The category of each rule of the Cloud Run service file check. Rows T01-07, T02-04, T14-08, and
# T16-08 hold the plain secret, the moving image tag, the default service account, and one instance.
# Row T13-15 holds the public service, T15-08 the bootstrap admin, and T15-09 the Keycloak settings.
CLOUD_RUN_RULE_CATEGORIES = {
    "cloud-run.plain-secret": _CODE_SECURITY,
    "cloud-run.image-not-pinned": _SUPPLY_CHAIN,
    "cloud-run.public-without-invoker-check": _LIVE_EXPOSURE,
    "cloud-run.default-service-account": _CLOUD_POSTURE,
    "cloud-run.bootstrap-admin": _IDENTITY_POSTURE,
    "cloud-run.keycloak-start-dev": _IDENTITY_POSTURE,
    "cloud-run.keycloak-hostname-not-strict": _IDENTITY_POSTURE,
    "cloud-run.keycloak-debug-log": _IDENTITY_POSTURE,
    "cloud-run.single-instance": _RESILIENCE,
}

# The prefix of each plpgsql_check rule identifier, such as
# The PMD rules that the PMD runner enables by default. Each maps to its PMD category and to the taxonomy row that
# it serves. A rule is here only when a row holds its defect and sampled findings on public code held up, as research
# step 11 records. The rest of PMD's Java rules are style or speed advice, and the setting pmd_extra_rules adds them.
PMD_RULE_PREFIX = "pmd."
PMD_RULES: dict[str, tuple[str, str]] = {
    **{
        name: ("errorprone", "T19-01")
        for name in (
            "AssignmentToNonFinalStatic", "AvoidDecimalLiteralsInBigDecimalConstructor", "AvoidMultipleUnaryOperators",
            "AvoidUsingOctalValues", "BrokenNullCheck", "ClassCastExceptionWithToArray",
            "CloneMethodMustImplementCloneable", "CollectionTypeMismatch", "ComparisonWithNaN",
            "ConfusingArgumentToVarargsMethod", "DontUseFloatTypeForLoopIndices", "EqualsNull", "FinalizeOverloaded",
            "IdempotentOperations", "IdenticalConditionalBranches", "ImplicitSwitchFallThrough",
            "InvalidLogMessageFormat", "JumbledIncrementer", "MethodWithSameNameAsEnclosingClass",
            "MisplacedNullCheck", "NonCaseLabelInSwitch", "NonSerializableClass", "OverrideBothEqualsAndHashcode",
            "OverrideBothEqualsAndHashCodeOnComparable", "ProperCloneImplementation", "SimpleDateFormatNeedsLocale",
            "StringBufferInstantiationWithChar", "SuspiciousEqualsMethodName", "SuspiciousHashcodeMethodName",
            "SuspiciousOctalEscape", "UnconditionalIfStatement", "UnusedNullCheckInEquals",
            "UseLocaleWithCaseConversions",
        )
    },
    **{
        name: ("errorprone", "T05-10")
        for name in ("EmptyCatchBlock", "ReturnFromFinallyBlock", "DoNotThrowExceptionInFinally")
    },
    "CloseResource": ("errorprone", "T08-12"),
    "MissingStaticMethodInNonInstantiatableClass": ("errorprone", "T06-04"),
    "UnsupportedJdkApiUsage": ("errorprone", "T06-09"),
    "AvoidCallingFinalize": ("errorprone", "T06-09"),
    "UnnecessaryBooleanAssertion": ("errorprone", "T10-02"),
    **{
        name: ("errorprone", "T10-09")
        for name in ("JUnitJupiterTestNoPrivateModifier", "JUnitSpelling", "JUnitStaticSuite")
    },
    "DoubleCheckedLocking": ("multithreading", "T04-01"),
    "UnsynchronizedStaticFormatter": ("multithreading", "T04-01"),
    "NonThreadSafeSingleton": ("multithreading", "T04-09"),
    "UseNotifyAllInsteadOfNotify": ("multithreading", "T04-11"),
    "DontCallThreadRun": ("multithreading", "T04-11"),
    "HardCodedCryptoKey": ("security", "T01-07"),
    "InsecureCryptoIv": ("security", "T01-10"),
    "UseIOStreamsWithApacheCommonsFileItem": ("performance", "T08-10"),
    "CheckResultSet": ("bestpractices", "T19-01"),
    "AvoidMessageDigestField": ("bestpractices", "T04-01"),
    **{
        name: ("bestpractices", "T06-04")
        for name in (
            "UnusedAssignment", "UnusedFormalParameter", "UnusedLabel", "UnusedLocalVariable", "UnusedPrivateField",
            "UnusedPrivateMethod",
        )
    },
    "PrimitiveWrapperInstantiation": ("bestpractices", "T06-09"),
    **{
        name: ("bestpractices", "T10-09")
        for name in ("UnitTestShouldUseAfterAnnotation", "UnitTestShouldUseBeforeAnnotation")
    },
}
# The category of a rule that the setting pmd_extra_rules adds, from its PMD category. No taxonomy row holds these
# rules. The style categories go to guide conformance, where research step 11 placed them.
PMD_EXTRA_CATEGORIES = {
    "errorprone": "19",
    "multithreading": "4",
    "security": "1",
    "performance": "8",
    "bestpractices": "6",
    "codestyle": "12",
    "design": "12",
    "documentation": "12",
}

# The SpotBugs runner names each rule `spotbugs.<category>.<pattern>`, with SpotBugs' own category in lower case,
# such as `spotbugs.correctness.NP_ALWAYS_NULL`. Find Security Bugs puts each of its patterns in the category
# "security". The user chose SpotBugs' own default set on 21 December 2026, with each category at the level of its
# ForePass category: malicious code, bad practice, style, and performance are maintainability or performance, so
# they are notes per decision D33.
SPOTBUGS_RULE_PREFIX = "spotbugs."
# The Error Prone runner names each check `errorprone.<check>`, such as `errorprone.ReturnValueIgnored`.
ERRORPRONE_RULE_PREFIX = "errorprone."
SPOTBUGS_CATEGORIES = {
    "correctness": "19",
    "mt_correctness": "4",
    "security": "1",
    "malicious_code": "6",
    "bad_practice": "6",
    "style": "6",
    "performance": "8",
    "i18n": "19",
    "experimental": "19",
    "noise": "19",
}
# Security patterns for a lock on an object that other code can reach, which row T04-13 holds.
_SPOTBUGS_UNSAFE_LOCKS = (
    "USO_UNSAFE_ACCESSIBLE_OBJECT_SYNCHRONIZATION", "USO_UNSAFE_EXPOSED_OBJECT_SYNCHRONIZATION",
    "USO_UNSAFE_INHERITABLE_OBJECT_SYNCHRONIZATION", "USO_UNSAFE_METHOD_SYNCHRONIZATION",
    "USO_UNSAFE_OBJECT_SYNCHRONIZATION", "USO_UNSAFE_STATIC_METHOD_SYNCHRONIZATION",
    "USBC_UNSAFE_SYNCHRONIZATION_WITH_ACCESSIBLE_BACKING_COLLECTION",
    "USBC_UNSAFE_SYNCHRONIZATION_WITH_BACKING_COLLECTION",
    "USBC_UNSAFE_SYNCHRONIZATION_WITH_INHERITABLE_BACKING_COLLECTION",
)
# Twins of PMD rules of row T19-01: a clone or serializable class that breaks its contract, and identical
# branches.
_SPOTBUGS_PMD_CONTRACT_TWINS = (
    "CN_IMPLEMENTS_CLONE_BUT_NOT_CLONEABLE", "CN_IDIOM_NO_SUPER_CALL", "SE_BAD_FIELD", "SE_BAD_FIELD_STORE",
    "DB_DUPLICATE_BRANCHES",
)
# The patterns whose category differs from their SpotBugs category. Each reports a defect that the taxonomy places
# in another category, and most are twins of a PMD rule in that category, so the merged view keeps one category.
SPOTBUGS_PATTERN_CATEGORIES = {
    # A null dereference on some path, which SpotBugs files under style. Row T19-01.
    **dict.fromkeys(
        (
            "NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE",
            "NP_NULL_ON_SOME_PATH_MIGHT_BE_INFEASIBLE",
            "NP_DEREFERENCE_OF_READLINE_VALUE",
            "NP_IMMEDIATE_DEREFERENCE_OF_READLINE",
        ),
        "19",
    ),
    # Twins of PMD rules of row T19-01: a self-assignment, a switch case that falls through, and equals without
    # hashCode or the reverse.
    **dict.fromkeys(
        (
            "SA_LOCAL_SELF_ASSIGNMENT",
            "SF_SWITCH_FALLTHROUGH",
            "HE_EQUALS_USE_HASHCODE",
            "HE_EQUALS_NO_HASHCODE",
            "HE_HASHCODE_USE_OBJECT_EQUALS",
            "HE_HASHCODE_NO_EQUALS",
            "HE_INHERITS_EQUALS_USE_HASHCODE",
        ),
        "19",
    ),
    # A resource that is never released. Row T08-12, with PMD's CloseResource.
    **dict.fromkeys(
        (
            "OS_OPEN_STREAM",
            "OS_OPEN_STREAM_EXCEPTION_PATH",
            "ODR_OPEN_DATABASE_RESOURCE",
            "ODR_OPEN_DATABASE_RESOURCE_EXCEPTION_PATH",
            "OBL_UNSATISFIED_OBLIGATION",
            "OBL_UNSATISFIED_OBLIGATION_EXCEPTION_EDGE",
        ),
        "8",
    ),
    # A write to a static field from an instance method, and compareTo without equals. Twins of PMD rules of row
    # T19-01.
    **dict.fromkeys(("ST_WRITE_TO_STATIC_FROM_INSTANCE_METHOD", "EQ_COMPARETO_USE_OBJECT_EQUALS"), "19"),
    # Dead code, row T06-04, and a constructor of a primitive wrapper, which Java 9 deprecated, row T06-09.
    **dict.fromkeys(("UPM_UNCALLED_PRIVATE_METHOD", "URF_UNREAD_FIELD", "UUF_UNUSED_FIELD"), "6"),
    **dict.fromkeys(("DM_NUMBER_CTOR", "DM_FP_NUMBER_CTOR", "DM_BOOLEAN_CTOR"), "6"),
    # A stored entity in a response, row T05-08, internal detail in an error, row T09-04, and a CORS setting that
    # allows any origin, row T02-10.
    "ENTITY_LEAK": "5",
    "INFORMATION_EXPOSURE_THROUGH_AN_ERROR_MESSAGE": "9",
    "PERMISSIVE_CORS": "2",
    # A lock on an object that other code can reach, row T04-13.
    **dict.fromkeys(_SPOTBUGS_UNSAFE_LOCKS, "4"),
    # A check made before the value changes, rows T11-02 and T11-03, and a lossy hex conversion, row T11-04.
    **dict.fromkeys(("MODIFICATION_AFTER_VALIDATION", "NORMALIZATION_AFTER_VALIDATION", "IMPROPER_UNICODE"), "11"),
    **dict.fromkeys(("STRUTS_FORM_VALIDATION", "BAD_HEXA_CONVERSION"), "11"),
    # An assertion with a side effect, a logic defect of row T19-01.
    **dict.fromkeys(("ASE_ASSERTION_WITH_SIDE_EFFECT", "ASE_ASSERTION_WITH_SIDE_EFFECT_METHOD"), "19"),
    # Twins of PMD rules: Unsafe, as UnsupportedJdkApiUsage, row T06-09. A dropped exception, as EmptyCatchBlock,
    # row T05-10. A clone or serializable class that breaks its contract, and identical branches, as
    # CloneMethodMustImplementCloneable, ProperCloneImplementation, NonSerializableClass, and
    # IdenticalConditionalBranches, row T19-01.
    "UNS_UNSAFE_CALL": "6",
    **dict.fromkeys(("DE_MIGHT_DROP", "DE_MIGHT_IGNORE"), "5"),
    **dict.fromkeys(_SPOTBUGS_PMD_CONTRACT_TWINS, "19"),
}

# The taxonomy row of each SpotBugs pattern that a row holds. A pattern's own entry comes first, then a name prefix,
# then the CWE of a security pattern, then its SpotBugs category. Each row is in the pattern's ForePass category.
_SPOTBUGS_CATEGORY_ROWS = {"correctness": "T19-01", "mt_correctness": "T04-01"}
_SPOTBUGS_PATTERN_ROWS = {
    **dict.fromkeys(("RU_INVOKE_RUN", "NO_NOTIFY_NOT_NOTIFYALL"), "T04-11"),
    "LI_LAZY_INIT_STATIC": "T04-09",
    **dict.fromkeys(
        (
            "OS_OPEN_STREAM", "OS_OPEN_STREAM_EXCEPTION_PATH", "ODR_OPEN_DATABASE_RESOURCE",
            "ODR_OPEN_DATABASE_RESOURCE_EXCEPTION_PATH", "OBL_UNSATISFIED_OBLIGATION",
            "OBL_UNSATISFIED_OBLIGATION_EXCEPTION_EDGE",
        ),
        "T08-12",
    ),
    **dict.fromkeys(("DLS_DEAD_LOCAL_STORE", "UPM_UNCALLED_PRIVATE_METHOD", "URF_UNREAD_FIELD", "UUF_UNUSED_FIELD"),
                    "T06-04"),
    **dict.fromkeys(("DM_NUMBER_CTOR", "DM_FP_NUMBER_CTOR", "DM_BOOLEAN_CTOR", "FI_EXPLICIT_INVOCATION"), "T06-09"),
    **dict.fromkeys(
        (
            "NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE", "NP_NULL_ON_SOME_PATH_MIGHT_BE_INFEASIBLE",
            "NP_DEREFERENCE_OF_READLINE_VALUE", "NP_IMMEDIATE_DEREFERENCE_OF_READLINE", "SA_LOCAL_SELF_ASSIGNMENT",
            "SF_SWITCH_FALLTHROUGH", "HE_EQUALS_USE_HASHCODE", "HE_EQUALS_NO_HASHCODE", "HE_HASHCODE_USE_OBJECT_EQUALS",
            "HE_HASHCODE_NO_EQUALS", "HE_INHERITS_EQUALS_USE_HASHCODE", "ST_WRITE_TO_STATIC_FROM_INSTANCE_METHOD",
            "EQ_COMPARETO_USE_OBJECT_EQUALS", "DM_CONVERT_CASE",
        ),
        "T19-01",
    ),
}
# The rows that hold the patterns of no CWE row, by name. Rows T01-37 to T01-41, T06-10 to T06-16, and T08-14 were
# added for them on 21 December 2026.
_SPOTBUGS_GROUPED_ROWS = {
    "T01-04": ("WEAK_FILENAMEUTILS",),
    "T01-30": ("SAML_IGNORE_COMMENTS",),
    "T01-37": (
        "XPATH_INJECTION", "HRS_REQUEST_PARAMETER_TO_COOKIE", "HRS_REQUEST_PARAMETER_TO_HTTP_HEADER",
        "HTTP_RESPONSE_SPLITTING", "SMTP_HEADER_INJECTION", "FORMAT_STRING_MANIPULATION", "POTENTIAL_XML_INJECTION",
        "HTTP_PARAMETER_POLLUTION", "BEAN_PROPERTY_INJECTION", "EXTERNAL_CONFIG_CONTROL",
    ),
    "T01-38": ("UNENCRYPTED_SOCKET", "UNENCRYPTED_SERVER_SOCKET", "SSL_CONTEXT", "DEFAULT_HTTP_CLIENT"),
    "T01-39": (
        "OVERLY_PERMISSIVE_FILE_PERMISSION", "DANGEROUS_PERMISSION_COMBINATION", "ANDROID_WORLD_WRITABLE",
        "ANDROID_EXTERNAL_FILE_ACCESS", "ANDROID_BROADCAST", "ANDROID_WEB_VIEW_JAVASCRIPT_INTERFACE",
        "ANDROID_GEOLOCATION",
    ),
    "T01-40": (
        "SERVLET_CONTENT_TYPE", "SERVLET_HEADER", "SERVLET_HEADER_REFERER", "SERVLET_HEADER_USER_AGENT",
        "SERVLET_PARAMETER", "SERVLET_QUERY_STRING", "SERVLET_SERVER_NAME", "SERVLET_SESSION_ID", "JAXRS_ENDPOINT",
        "JAXWS_ENDPOINT", "SPRING_ENDPOINT", "STRUTS1_ENDPOINT", "STRUTS2_ENDPOINT", "TAPESTRY_ENDPOINT",
        "WICKET_ENDPOINT",
    ),
    "T01-41": (
        "LDAP_ANONYMOUS", "TRUST_BOUNDARY_VIOLATION", "COOKIE_USAGE", "COOKIE_PERSISTENT", "RPC_ENABLED_EXTENSIONS",
        "SCALA_SENSITIVE_DATA_EXPOSURE",
    ),
    "T04-13": _SPOTBUGS_UNSAFE_LOCKS + (
        "DL_SYNCHRONIZATION_ON_BOOLEAN", "DL_SYNCHRONIZATION_ON_BOXED_PRIMITIVE",
        "DL_SYNCHRONIZATION_ON_INTERNED_STRING",
        "DL_SYNCHRONIZATION_ON_SHARED_CONSTANT", "DL_SYNCHRONIZATION_ON_UNSHARED_BOXED_PRIMITIVE",
    ),
    "T05-10": ("DE_MIGHT_DROP", "DE_MIGHT_IGNORE"),
    "T11-02": ("MODIFICATION_AFTER_VALIDATION", "NORMALIZATION_AFTER_VALIDATION", "IMPROPER_UNICODE"),
    "T11-03": ("STRUTS_FORM_VALIDATION",),
    "T11-04": ("BAD_HEXA_CONVERSION",),
    "T19-01": _SPOTBUGS_PMD_CONTRACT_TWINS + (
        "ASE_ASSERTION_WITH_SIDE_EFFECT", "ASE_ASSERTION_WITH_SIDE_EFFECT_METHOD",
        "LG_LOST_LOGGER_DUE_TO_WEAK_REFERENCE",
        "DM_DEFAULT_ENCODING",
    ),
    "T06-01": ("DB_DUPLICATE_SWITCH_CLAUSES",),
    "T06-04": (
        "DLS_DEAD_LOCAL_STORE_IN_RETURN", "DLS_DEAD_LOCAL_STORE_OF_NULL", "DLS_DEAD_LOCAL_STORE_SHADOWS_FIELD",
        "URF_UNREAD_PUBLIC_OR_PROTECTED_FIELD", "UUF_UNUSED_PUBLIC_OR_PROTECTED_FIELD", "UC_USELESS_OBJECT",
        "UC_USELESS_OBJECT_STACK", "UC_USELESS_VOID_METHOD", "UCF_USELESS_CONTROL_FLOW",
        "UCF_USELESS_CONTROL_FLOW_NEXT_LINE", "SA_FIELD_DOUBLE_ASSIGNMENT", "SA_LOCAL_DOUBLE_ASSIGNMENT",
        "DMI_USELESS_SUBSTRING", "DMI_MISLEADING_SUBSTRING", "RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT",
        "USM_USELESS_SUBCLASS_METHOD", "USM_USELESS_ABSTRACT_METHOD",
    ),
    "T06-05": (
        "RI_REDUNDANT_INTERFACES", "ISC_INSTANTIATE_STATIC_CLASS", "US_USELESS_SUPPRESSION_ON_CLASS",
        "US_USELESS_SUPPRESSION_ON_FIELD", "US_USELESS_SUPPRESSION_ON_METHOD",
        "US_USELESS_SUPPRESSION_ON_METHOD_PARAMETER", "US_USELESS_SUPPRESSION_ON_PACKAGE",
    ),
    # Finalization, which JEP 421 deprecated for removal in Java 18, and runFinalizersOnExit, which Java 11 removed.
    "T06-09": (
        "FI_EMPTY", "FI_FINALIZER_NULLS_FIELDS", "FI_FINALIZER_ONLY_NULLS_FIELDS", "FI_MISSING_SUPER_CALL",
        "FI_NULLIFY_SUPER", "FI_USELESS", "FI_PUBLIC_SHOULD_BE_PROTECTED", "DM_RUN_FINALIZERS_ON_EXIT",
        "UNS_UNSAFE_CALL",
    ),
    "T06-10": (
        "EI_EXPOSE_BUF", "EI_EXPOSE_BUF2", "EI_EXPOSE_REP", "EI_EXPOSE_REP2", "EI_EXPOSE_STATIC_BUF2",
        "EI_EXPOSE_STATIC_REP2", "MS_CANNOT_BE_FINAL", "MS_EXPOSE_BUF", "MS_EXPOSE_REP", "MS_FINAL_PKGPROTECT",
        "MS_MUTABLE_ARRAY", "MS_MUTABLE_COLLECTION", "MS_MUTABLE_COLLECTION_PKGPROTECT", "MS_MUTABLE_HASHTABLE",
        "MS_OOI_PKGPROTECT", "MS_PKGPROTECT", "MS_SHOULD_BE_FINAL", "MS_SHOULD_BE_REFACTORED_TO_BE_FINAL",
        "PA_PUBLIC_ARRAY_ATTRIBUTE", "PA_PUBLIC_MUTABLE_OBJECT_ATTRIBUTE", "PA_PUBLIC_PRIMITIVE_ATTRIBUTE",
        "ME_ENUM_FIELD_SETTER", "ME_MUTABLE_ENUM_FIELD", "JCIP_FIELD_ISNT_FINAL_IN_IMMUTABLE_CLASS",
        "PS_PUBLIC_SEMAPHORES",
    ),
    "T06-11": (
        "CT_CONSTRUCTOR_THROW", "MC_OVERRIDABLE_METHOD_CALL_IN_CLONE", "MC_OVERRIDABLE_METHOD_CALL_IN_CONSTRUCTOR",
        "MC_OVERRIDABLE_METHOD_CALL_IN_READ_OBJECT", "VSC_VULNERABLE_SECURITY_CHECK_METHODS",
        "DP_CREATE_CLASSLOADER_INSIDE_DO_PRIVILEGED", "DP_DO_INSIDE_DO_PRIVILEGED",
        "PERM_SUPER_NOT_CALLED_IN_GETPERMISSIONS",
        "REFLC_REFLECTION_MAY_INCREASE_ACCESSIBILITY_OF_CLASS", "REFLF_REFLECTION_MAY_INCREASE_ACCESSIBILITY_OF_FIELD",
        "USC_POTENTIAL_SECURITY_CHECK_BASED_ON_UNTRUSTED_SOURCE", "UI_INHERITANCE_UNSAFE_GETRESOURCE",
    ),
    "T06-12": (
        "RCN_REDUNDANT_COMPARISON_OF_NULL_AND_NONNULL_VALUE", "RCN_REDUNDANT_COMPARISON_TWO_NULL_VALUES",
        "RCN_REDUNDANT_NULLCHECK_OF_NONNULL_VALUE", "RCN_REDUNDANT_NULLCHECK_OF_NULL_VALUE", "UC_USELESS_CONDITION",
        "UC_USELESS_CONDITION_TYPE", "INT_VACUOUS_COMPARISON", "INT_VACUOUS_BIT_OPERATION", "INT_BAD_REM_BY_1",
        "BC_VACUOUS_INSTANCEOF", "NP_LOAD_OF_KNOWN_NULL_VALUE",
    ),
    "T06-13": (
        "CN_IDIOM", "CO_ABSTRACT_SELF", "CO_COMPARETO_INCORRECT_FLOATING", "CO_COMPARETO_RESULTS_MIN_VALUE",
        "CO_SELF_NO_OBJECT", "EQ_ABSTRACT_SELF", "EQ_CHECK_FOR_OPERAND_NOT_COMPATIBLE_WITH_THIS",
        "EQ_GETCLASS_AND_CLASS_CONSTANT", "EQ_SELF_NO_OBJECT", "EQ_DOESNT_OVERRIDE_EQUALS", "EQ_UNUSUAL",
        "BC_EQUALS_METHOD_SHOULD_WORK_FOR_ALL_OBJECTS", "NP_EQUALS_SHOULD_HANDLE_NULL_ARGUMENT",
        "NP_CLONE_COULD_RETURN_NULL", "NP_TOSTRING_COULD_RETURN_NULL", "IT_NO_SUCH_ELEMENT",
        "RV_NEGATING_RESULT_OF_COMPARETO", "DMI_ENTRY_SETS_MAY_REUSE_ENTRY_OBJECTS",
        "PZ_DONT_REUSE_ENTRY_OBJECTS_IN_ITERATORS", "SE_BAD_FIELD_INNER_CLASS", "SE_COMPARATOR_SHOULD_BE_SERIALIZABLE",
        "SE_INNER_CLASS", "SE_NONFINAL_SERIALVERSIONID", "SE_NONLONG_SERIALVERSIONID", "SE_NONSTATIC_SERIALVERSIONID",
        "SE_NO_SERIALVERSIONID", "SE_NO_SUITABLE_CONSTRUCTOR", "SE_NO_SUITABLE_CONSTRUCTOR_FOR_EXTERNALIZATION",
        "SE_PREVENT_EXT_OBJ_OVERWRITE", "SE_READ_RESOLVE_MUST_RETURN_OBJECT", "SE_TRANSIENT_FIELD_NOT_RESTORED",
        "SE_PRIVATE_READ_RESOLVE_NOT_INHERITED", "SE_TRANSIENT_FIELD_OF_NONSERIALIZABLE_CLASS",
        "DMI_NONSERIALIZABLE_OBJECT_WRITTEN", "J2EE_STORE_OF_NON_SERIALIZABLE_OBJECT_INTO_SESSION",
    ),
    "T06-14": (
        "DCN_NULLPOINTER_EXCEPTION", "IMSE_DONT_CATCH_IMSE", "REC_CATCH_EXCEPTION",
        "THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION", "THROWS_METHOD_THROWS_CLAUSE_THROWABLE",
        "THROWS_METHOD_THROWS_RUNTIMEEXCEPTION", "RR_NOT_CHECKED", "SR_NOT_CHECKED", "NCR_NOT_PROPERLY_CHECKED_READ",
        "RV_RETURN_VALUE_IGNORED_BAD_PRACTICE", "RV_DONT_JUST_NULL_CHECK_READLINE", "RV_RETURN_VALUE_IGNORED_INFERRED",
        "AA_ASSERTION_OF_ARGUMENTS", "DM_EXIT",
    ),
    "T06-15": (
        "NM_CLASS_NAMING_CONVENTION", "NM_CLASS_NOT_EXCEPTION", "NM_CONFUSING", "NM_FIELD_NAMING_CONVENTION",
        "NM_FUTURE_KEYWORD_USED_AS_IDENTIFIER", "NM_FUTURE_KEYWORD_USED_AS_MEMBER_IDENTIFIER",
        "NM_METHOD_NAMING_CONVENTION", "NM_SAME_SIMPLE_NAME_AS_INTERFACE", "NM_SAME_SIMPLE_NAME_AS_SUPERCLASS",
        "NM_VERY_CONFUSING_INTENTIONAL", "NM_WRONG_PACKAGE_INTENTIONAL",
        "PI_DO_NOT_REUSE_PUBLIC_IDENTIFIERS_CLASS_NAMES",
        "PI_DO_NOT_REUSE_PUBLIC_IDENTIFIERS_FIELD_NAMES", "PI_DO_NOT_REUSE_PUBLIC_IDENTIFIERS_LOCAL_VARIABLE_NAMES",
        "PI_DO_NOT_REUSE_PUBLIC_IDENTIFIERS_METHOD_NAMES",
    ),
    "T06-16": (
        "BIT_SIGNED_CHECK", "CNT_ROUGH_CONSTANT_VALUE", "DMI_RANDOM_USED_ONLY_ONCE",
        "DMI_USING_REMOVEALL_TO_CLEAR_COLLECTION", "ENV_USE_PROPERTY_INSTEAD_OF_ENV",
        "ES_COMPARING_PARAMETER_STRING_WITH_EQ",
        "ES_COMPARING_STRINGS_WITH_EQ", "FS_BAD_DATE_FORMAT_FLAG_COMBO", "GC_UNCHECKED_TYPE_IN_GENERIC_CALL",
        "IC_SUPERCLASS_USES_SUBCLASS_DURING_INITIALIZATION", "JUA_DONT_ASSERT_INSTANCEOF_IN_TESTS",
        "NP_BOOLEAN_RETURN_NULL", "RC_REF_COMPARISON_BAD_PRACTICE", "RC_REF_COMPARISON_BAD_PRACTICE_BOOLEAN",
        "SI_INSTANCE_BEFORE_FINALS_ASSIGNED", "SW_SWING_METHODS_INVOKED_IN_SWING_THREAD",
        "VA_FORMAT_STRING_USES_NEWLINE",
        "AM_CREATES_EMPTY_JAR_FILE_ENTRY", "AM_CREATES_EMPTY_ZIP_FILE_ENTRY", "BC_BAD_CAST_TO_ABSTRACT_COLLECTION",
        "BC_BAD_CAST_TO_CONCRETE_COLLECTION", "BC_UNCONFIRMED_CAST", "BC_UNCONFIRMED_CAST_OF_RETURN_VALUE",
        "CI_CONFUSED_INHERITANCE", "DMI_HARDCODED_ABSOLUTE_FILENAME", "DMI_THREAD_PASSED_WHERE_RUNNABLE_EXPECTED",
        "FE_FLOATING_POINT_EQUALITY", "IA_AMBIGUOUS_INVOCATION_OF_INHERITED_OR_OUTER_METHOD",
        "ICAST_IDIV_CAST_TO_DOUBLE",
        "ICAST_INTEGER_MULTIPLY_CAST_TO_LONG", "ICAST_QUESTIONABLE_UNSIGNED_RIGHT_SHIFT", "IC_INIT_CIRCULARITY",
        "IM_AVERAGE_COMPUTATION_COULD_OVERFLOW", "IM_BAD_CHECK_FOR_ODD", "MTIA_SUSPECT_SERVLET_INSTANCE_FIELD",
        "MTIA_SUSPECT_STRUTS_INSTANCE_FIELD", "NP_METHOD_PARAMETER_TIGHTENS_ANNOTATION",
        "NP_METHOD_PARAMETER_RELAXING_ANNOTATION", "NP_METHOD_RETURN_RELAXING_ANNOTATION",
        "NP_PARAMETER_MUST_BE_NONNULL_BUT_MARKED_AS_NULLABLE", "NP_UNWRITTEN_PUBLIC_OR_PROTECTED_FIELD",
        "NS_DANGEROUS_NON_SHORT_CIRCUIT", "NS_NON_SHORT_CIRCUIT", "PZLA_PREFER_ZERO_LENGTH_ARRAYS",
        "QF_QUESTIONABLE_FOR_LOOP", "RV_CHECK_FOR_POSITIVE_INDEXOF", "RV_REM_OF_HASHCODE", "RV_REM_OF_RANDOM_INT",
        "SF_SWITCH_NO_DEFAULT", "TQ_EXPLICIT_UNKNOWN_SOURCE_VALUE_REACHES_ALWAYS_SINK",
        "TQ_EXPLICIT_UNKNOWN_SOURCE_VALUE_REACHES_NEVER_SINK", "UWF_FIELD_NOT_INITIALIZED_IN_CONSTRUCTOR",
        "UWF_UNWRITTEN_PUBLIC_OR_PROTECTED_FIELD", "XFB_XML_FACTORY_BYPASS", "CAA_COVARIANT_ARRAY_FIELD",
        "CAA_COVARIANT_ARRAY_LOCAL", "CAA_COVARIANT_ARRAY_RETURN", "CD_CIRCULAR_DEPENDENCY", "DMI_UNSUPPORTED_METHOD",
    ),
    "T08-14": (
        "BX_BOXING_IMMEDIATELY_UNBOXED", "BX_BOXING_IMMEDIATELY_UNBOXED_TO_PERFORM_COERCION",
        "BX_UNBOXED_AND_COERCED_FOR_TERNARY_OPERATOR", "BX_UNBOXING_IMMEDIATELY_REBOXED", "DMI_BLOCKING_METHODS_ON_URL",
        "DMI_COLLECTION_OF_URLS", "DM_BOXED_PRIMITIVE_FOR_COMPARE", "DM_BOXED_PRIMITIVE_FOR_PARSING",
        "DM_BOXED_PRIMITIVE_TOSTRING", "DM_GC", "DM_NEW_FOR_GETCLASS", "DM_NEXTINT_VIA_NEXTDOUBLE", "DM_STRING_CTOR",
        "DM_STRING_TOSTRING", "DM_STRING_VOID_CTOR", "HSC_HUGE_SHARED_STRING_CONSTANT",
        "SBSC_USE_STRINGBUFFER_CONCATENATION",
        "SIC_INNER_SHOULD_BE_STATIC", "SIC_INNER_SHOULD_BE_STATIC_ANON", "SIC_INNER_SHOULD_BE_STATIC_NEEDS_THIS",
        "SS_SHOULD_BE_STATIC", "UM_UNNECESSARY_MATH", "WMI_WRONG_MAP_ITERATOR", "IIL_ELEMENTS_GET_LENGTH_IN_LOOP",
        "IIL_PATTERN_COMPILE_IN_LOOP", "IIL_PATTERN_COMPILE_IN_LOOP_INDIRECT", "IIL_PREPARE_STATEMENT_IN_LOOP",
        "IIO_INEFFICIENT_INDEX_OF", "IIO_INEFFICIENT_LAST_INDEX_OF", "IMA_INEFFICIENT_MEMBER_ACCESS",
        "ITA_INEFFICIENT_TO_ARRAY",
    ),
}
for _row, _patterns in _SPOTBUGS_GROUPED_ROWS.items():
    for _pattern in _patterns:
        _SPOTBUGS_PATTERN_ROWS.setdefault(_pattern, _row)
_SPOTBUGS_PREFIX_ROWS = (("TEMPLATE_INJECTION_", "T01-27"), ("XSS_", "T01-02"), ("SQL_INJECTION", "T01-01"))
SPOTBUGS_CWE_ROWS = {
    **dict.fromkeys(("89", "564"), "T01-01"),
    **dict.fromkeys(("79", "81"), "T01-02"),
    "78": "T01-03",
    **dict.fromkeys(("22", "23", "36", "552"), "T01-04"),
    "918": "T01-05",
    "502": "T01-06",
    **dict.fromkeys(("259", "321"), "T01-07"),
    **dict.fromkeys(("310", "326", "327", "328", "329", "353", "780"), "T01-10"),
    "330": "T01-11",
    "611": "T01-12",
    "601": "T01-13",
    "352": "T01-14",
    **dict.fromkeys(("295", "297"), "T01-15"),
    "915": "T01-16",
    **dict.fromkeys(("94", "917"), "T01-17"),
    "400": "T01-18",
    **dict.fromkeys(("614", "1004"), "T01-19"),
    **dict.fromkeys(("90", "943"), "T01-28"),
    "117": "T01-29",
    "203": "T01-31",
    "212": "T05-08",
    "209": "T09-04",
    "942": "T02-10",
}
# The bug patterns that report no defect, so no row holds them: SpotBugs' bogus test warnings, its placeholders, and
# a class too big to analyze, which the runner reports in its note.
SPOTBUGS_NOT_DEFECTS = frozenset(
    {
        "NOISE_FIELD_REFERENCE", "NOISE_METHOD_CALL", "NOISE_NULL_DEREFERENCE", "NOISE_OPERATION", "TESTING",
        "TESTING1", "TESTING2", "TESTING3", "UNKNOWN", "SKIPPED_CLASS_TOO_BIG",
    }
)


def spotbugs_row(rule_id: str, cwe: str | None) -> str | None:
    """Returns the taxonomy row of a SpotBugs pattern, or None when no row holds it.

    Args:
        rule_id: The rule, `spotbugs.<category>.<pattern>`.
        cwe: The CWE number of the pattern, as SpotBugs' SARIF names it, or None.
    """
    spotbugs_category, _, pattern = rule_id.removeprefix(SPOTBUGS_RULE_PREFIX).partition(".")
    if pattern in _SPOTBUGS_PATTERN_ROWS:
        return _SPOTBUGS_PATTERN_ROWS[pattern]
    for prefix, row in _SPOTBUGS_PREFIX_ROWS:
        if pattern.startswith(prefix):
            return row
    if spotbugs_category == "security":
        return SPOTBUGS_CWE_ROWS.get(cwe or "")
    return _SPOTBUGS_CATEGORY_ROWS.get(spotbugs_category)


def _spotbugs_rule(pmd_category: str, pattern: str) -> str:
    return f"{SPOTBUGS_RULE_PREFIX}{pmd_category}.{pattern}"


# The SpotBugs patterns that report exactly the defect of a PMD rule, at the same line, as planted cases show. A
# suppression or an accepted risk of one covers the other.
_SPOTBUGS_PMD_TWINS = {
    "java-equals-null": ("errorprone.EqualsNull", "correctness.EC_NULL_ARG"),
    "java-nan-comparison": ("errorprone.ComparisonWithNaN", "correctness.FE_TEST_IF_EQUAL_TO_NOT_A_NUMBER"),
    "java-toarray-cast": ("errorprone.ClassCastExceptionWithToArray", "correctness.BC_IMPOSSIBLE_DOWNCAST_OF_TOARRAY"),
    "java-self-assignment": (
        "errorprone.IdempotentOperations", "correctness.SA_FIELD_SELF_ASSIGNMENT", "style.SA_LOCAL_SELF_ASSIGNMENT"
    ),
    "java-thread-run": ("multithreading.DontCallThreadRun", "mt_correctness.RU_INVOKE_RUN"),
    "java-notify": ("multithreading.UseNotifyAllInsteadOfNotify", "mt_correctness.NO_NOTIFY_NOT_NOTIFYALL"),
    "java-finalize-call": ("errorprone.AvoidCallingFinalize", "bad_practice.FI_EXPLICIT_INVOCATION"),
    "java-switch-fallthrough": ("errorprone.ImplicitSwitchFallThrough", "style.SF_SWITCH_FALLTHROUGH"),
    "java-case-conversion-locale": ("errorprone.UseLocaleWithCaseConversions", "i18n.DM_CONVERT_CASE"),
    "java-uncalled-private-method": ("bestpractices.UnusedPrivateMethod", "performance.UPM_UNCALLED_PRIVATE_METHOD"),
    "java-float-loop-counter": ("errorprone.DontUseFloatTypeForLoopIndices", "correctness.FL_FLOATS_AS_LOOP_COUNTERS"),
    "java-hashcode-name": ("errorprone.SuspiciousHashcodeMethodName", "correctness.NM_LCASE_HASHCODE"),
}
# The SpotBugs patterns that report a defect that a PMD rule also reports at the same line, where one of them also
# reports other defects. The merged view counts the issue once, but a suppression of one does not cover the other.
_SPOTBUGS_PMD_OVERLAPS = {
    "java-null-dereference": ("errorprone.BrokenNullCheck", "correctness.NP_ALWAYS_NULL"),
    "java-null-check-after-use": (
        "errorprone.MisplacedNullCheck", "correctness.RCN_REDUNDANT_NULLCHECK_WOULD_HAVE_BEEN_A_NPE"
    ),
    "java-infinite-loop": ("errorprone.JumbledIncrementer", "correctness.IL_INFINITE_LOOP"),
    "java-collection-type-mismatch": ("errorprone.CollectionTypeMismatch", "correctness.GC_UNRELATED_TYPES"),
    "java-resource-not-closed": (
        "errorprone.CloseResource", "bad_practice.OS_OPEN_STREAM", "bad_practice.ODR_OPEN_DATABASE_RESOURCE",
        "experimental.OBL_UNSATISFIED_OBLIGATION",
    ),
    "java-static-formatter": (
        "multithreading.UnsynchronizedStaticFormatter", "mt_correctness.STCAL_INVOKE_ON_STATIC_DATE_FORMAT_INSTANCE"
    ),
    "java-wrapper-constructor": ("bestpractices.PrimitiveWrapperInstantiation", "performance.DM_NUMBER_CTOR"),
    "java-bigdecimal-from-double": (
        "errorprone.AvoidDecimalLiteralsInBigDecimalConstructor", "correctness.DMI_BIGDECIMAL_CONSTRUCTED_FROM_DOUBLE"
    ),
    "java-hard-coded-key": ("security.HardCodedCryptoKey", "security.HARD_CODE_KEY"),
    "java-static-iv": ("security.InsecureCryptoIv", "security.STATIC_IV"),
    "java-equals-without-hashcode": ("errorprone.OverrideBothEqualsAndHashcode", "bad_practice.HE_EQUALS_USE_HASHCODE"),
    "java-lazy-static-init": ("multithreading.NonThreadSafeSingleton", "mt_correctness.LI_LAZY_INIT_STATIC"),
    "java-equals-signature": ("errorprone.SuspiciousEqualsMethodName", "correctness.EQ_SELF_USE_OBJECT"),
    "java-dead-store": ("bestpractices.UnusedAssignment", "style.DLS_DEAD_LOCAL_STORE"),
    "java-static-write": ("errorprone.AssignmentToNonFinalStatic", "style.ST_WRITE_TO_STATIC_FROM_INSTANCE_METHOD"),
    "java-compareto-without-equals": (
        "errorprone.OverrideBothEqualsAndHashCodeOnComparable", "bad_practice.EQ_COMPARETO_USE_OBJECT_EQUALS"
    ),
}


# The SpotBugs patterns that Error Prone alone also reports, at the same line, as planted cases show.
_SPOTBUGS_ERRORPRONE_TWINS = {
    "java-infinite-recursion": ("InfiniteRecursion", "correctness.IL_INFINITE_RECURSIVE_LOOP"),
    "java-double-checked-locking": ("DoubleCheckedLocking", "mt_correctness.DC_DOUBLECHECK"),
}
_SPOTBUGS_ERRORPRONE_OVERLAPS = {
    "java-equals-unrelated-types": ("EqualsIncompatibleType", "correctness.EC_UNRELATED_TYPES"),
}
# The Error Prone check of each PMD and SpotBugs group above that reports the group's defect at the same line, as
# the planted cases of both image tests show. Error Prone's check takes the group's category.
_ERRORPRONE_SAME_ISSUES = {
    "EqualsNull": "java-equals-null",
    "EqualsNaN": "java-nan-comparison",
    "SelfAssignment": "java-self-assignment",
    "FallThrough": "java-switch-fallthrough",
    "StringCaseLocaleUsage": "java-case-conversion-locale",
    "LoopConditionChecker": "java-infinite-loop",
    "CollectionIncompatibleType": "java-collection-type-mismatch",
    "BoxedPrimitiveConstructor": "java-wrapper-constructor",
    "BigDecimalLiteralDouble": "java-bigdecimal-from-double",
    "EqualsHashCode": "java-equals-without-hashcode",
    "UnusedVariable": "java-dead-store",
    "StaticAssignmentInConstructor": "java-static-write",
    "NonOverridingEquals": "java-equals-signature",
}

# The Infer issue types that report a group's defect at the same line as SpotBugs, as the planted run of the Infer
# image test shows. Infer reports a leak at the line that allocates the resource, as SpotBugs and PMD do. Each group
# only overlaps, because each tool also reports other defects under its rule.
_INFER_SAME_ISSUES = {
    "THREAD_SAFETY_VIOLATION": "java-unsynchronized-access",
    "NULLPTR_DEREFERENCE": "java-null-on-some-path",
    "PULSE_RESOURCE_LEAK": "java-resource-not-closed",
}
# The other rules that report a group's defect at the same line as Infer, as planted runs show. SpotBugs' race and null
# patterns share Infer's line in the Infer image test. The Error Prone image test plants GuardedBy, on a field that
# Error Prone's own @GuardedBy marks, and NullAway, in @NullMarked code, at the lines of SpotBugs' patterns, the null
# from a return value included. A planted Maven project showed both at the line of Infer too. The null group stays
# apart from java-null-dereference, whose PMD and SpotBugs pair the planted cases show.
_INFER_PARTNERS = {
    "java-unsynchronized-access": (
        "spotbugs.mt_correctness.IS2_INCONSISTENT_SYNC", "spotbugs.mt_correctness.UG_SYNC_SET_UNSYNC_GET",
        f"{ERRORPRONE_RULE_PREFIX}GuardedBy",
    ),
    "java-null-on-some-path": (
        "spotbugs.correctness.NP_NULL_ON_SOME_PATH", "spotbugs.style.NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE",
        f"{ERRORPRONE_RULE_PREFIX}NullAway",
    ),
}


def _java_same_issue_rules() -> dict[str, str]:
    """Returns the rule of each PMD, SpotBugs, and Error Prone pair or group, by its issue key."""
    rules: dict[str, str] = {}
    for key, (pmd_rule, *patterns) in {**_SPOTBUGS_PMD_TWINS, **_SPOTBUGS_PMD_OVERLAPS}.items():
        rules[f"{PMD_RULE_PREFIX}{pmd_rule}"] = key
        for pattern in patterns:
            rules[_spotbugs_rule(*pattern.split("."))] = key
    for key, (check, *patterns) in {**_SPOTBUGS_ERRORPRONE_TWINS, **_SPOTBUGS_ERRORPRONE_OVERLAPS}.items():
        rules[f"{ERRORPRONE_RULE_PREFIX}{check}"] = key
        for pattern in patterns:
            rules[_spotbugs_rule(*pattern.split("."))] = key
    for check, key in _ERRORPRONE_SAME_ISSUES.items():
        rules[f"{ERRORPRONE_RULE_PREFIX}{check}"] = key
    for issue_type, key in _INFER_SAME_ISSUES.items():
        rules[f"infer.{issue_type}"] = key
    for key, partners in _INFER_PARTNERS.items():
        for rule in partners:
            rules[rule] = key
    return rules


# ForePass's Opengrep rules that can report a line that another tool reports. Each pair overlaps, and neither covers
# the other: javac's deprecation lint reports every deprecated call, and Find Security Bugs' UNVALIDATED_REDIRECT
# follows a request parameter, where the Opengrep rule reads a joined address.
_OPENGREP_OVERLAPS = {
    "opengrep-keycloak-clear-user": ("forepass.keycloak.authenticator-clears-user", "javac.deprecation"),
    "opengrep-java-redirect": (
        "forepass.java.redirect-built-by-concatenation",
        "spotbugs.security.UNVALIDATED_REDIRECT",
    ),
    # Opengrep reports each eval call, and the security plugin of ESLint only one whose argument is no literal (#536).
    "opengrep-javascript-eval": ("forepass.javascript.dangerous-eval", "security/detect-eval-with-expression"),
}


# The .NET rules of different analyzers that report one line with a wider or narrower scope (#298). The merged view
# counts the line once, but a suppression of one never covers another, since no pair's scopes match exactly. The SDK
# and Security Code Scan each follow untrusted data with their own sources, sinks, and sanitizers. Each group keeps
# one category. A rule beside a rule of another category stays apart, such as RCS1246, a maintainability rule,
# beside CA1826, or RCS1077 beside ForePass's Opengrep rule forepass.logic.csharp.orderby-discards-sort. Two rules
# of one category that share a line but report different issues stay apart too, such as CA1851, which reports a
# second enumeration, beside RCS1077, or CS1712, a type parameter with no tag, beside RCS1164, an unused one.
_DOTNET_OVERLAPS = {
    # CA2100 reports each SQL command whose text is not constant, with or without a taint.
    "csharp-sql-injection": ("CA2100", "CA3001", "SCS0002"),
    "csharp-xss": ("CA3002", "SCS0029"),
    # SCS0018 follows a path to each file sink, which CA3003, CA3011 for a DLL, and CA5389 for an archive split.
    "csharp-path-injection": ("CA3003", "CA3011", "CA5389", "SCS0018"),
    "csharp-command-injection": ("CA3006", "SCS0001"),
    "csharp-open-redirect": ("CA3007", "SCS0027"),
    "csharp-xpath-injection": ("CA3008", "SCS0003"),
    # SCS0005 reports only Next, NextBytes, and NextDouble of System.Random, and CA5394 each of its methods.
    "csharp-insecure-random": ("CA5394", "SCS0005"),
    # CA5350 and CA5351 split the algorithms by weak and broken, and SCS0006 and SCS0010 by hash and cipher.
    "csharp-weak-crypto": ("CA5350", "CA5351", "SCS0006", "SCS0010"),
    # SCS0026 follows a distinguished name and SCS0031 a filter, and CA3005 both.
    "csharp-ldap-injection": ("CA3005", "SCS0026", "SCS0031"),
    "csharp-cipher-mode": ("CA5358", "SCS0013"),
    # CA5359 reports a callback that always returns true, and SCS0004 each callback that disables the check.
    "csharp-certificate-validation": ("CA5359", "SCS0004"),
    # CA5391 reads ASP.NET Core MVC controllers, and SCS0016 each controller method without the token attribute.
    "csharp-csrf": ("CA5391", "SCS0016"),
    # CA3076 needs insecure settings and an insecure resolver, and SCS0011 reports the settings alone.
    "csharp-xslt-script": ("CA3076", "SCS0011"),
    # CA2326 reports the setting TypeNameHandling, and SCS0028 untrusted data that reaches a deserializer.
    "csharp-deserialization": ("CA2326", "SCS0028"),
    # CA2351 reports each DataSet.ReadXml call outside generated GUI code, and CA5366 asks for an XmlReader there.
    "csharp-dataset-read-xml": ("CA2351", "CA5366"),
    # RCS1215 reports each expression that is always true or false, and CA2242 a test against NaN alone.
    "csharp-constant-comparison": ("CA2242", "RCS1215"),
    # RCS1166 and CS0472 report a value type compared to null, and CA2265 a span compared to null or default.
    "csharp-value-compared-to-null": ("CA2265", "CS0472", "RCS1166"),
    # RCS1077 reports each LINQ call that a faster call replaces, CA1827 a Count() that Any() replaces, and CA1829 a
    # Count() that a property replaces (#544).
    "csharp-linq-call": ("CA1827", "CA1829", "RCS1077"),
    # RCS1197 reports each Append call that another overload makes faster, and CA1846 a Substring that AsSpan replaces.
    "csharp-string-builder-append": ("CA1846", "RCS1197"),
    # CA1507 reads a string passed as paramName, or as propertyName for any property of the type. RCS1015 also reads
    # parameterName and an enum value's ToString call, but a property name only in that property's setter (#546).
    "csharp-nameof": ("CA1507", "RCS1015"),
    # CA2200 skips a catch variable that the catch assigns again, and RCS1044 reports only its last throw in the catch.
    "csharp-rethrow": ("CA2200", "RCS1044"),
    # CA1510 reads only a parameter and also a throw with no argument, and RCS1255 a local too, with one argument.
    "csharp-throw-if-null": ("CA1510", "RCS1255"),
    # CA1860 also reports an Any() that an IsEmpty property replaces, and RCS1080 only a Count or Length property.
    "csharp-count-property": ("CA1860", "RCS1080"),
    # RCS1263 reads only a /// comment, and the compiler a /** */ comment too.
    "csharp-doc-invalid-reference": ("CS1572", "CS1711", "RCS1263"),
    # RCS1213 reports each private member that nothing uses, and the compiler a field, an assigned field, or an event.
    "csharp-unused-member": ("CS0067", "CS0169", "CS0414", "RCS1213"),
    # CS8602 reads any value that may be null where the nullable context is on, and RCS1202 reads only the result of
    # an as cast or an OrDefault call, in any context.
    "csharp-null-dereference": ("CS8602", "RCS1202"),
}


# "plpgsql_check.column-does-not-exist". The rest of the identifier is the
# tool's message with each quoted name taken out.
# Rules of different tools that report the same issue. Each tool runs its own
# check, so if one tool stops reporting an issue, another still does. The merged
# view of a run counts a finding once when these rules report it at one file and
# one line, and names each tool that agreed. Only a fork of a tool is left out.
SAME_ISSUE_RULES = {
    # Both report one advisory of one dependency version. The issue property of each finding, the package and the
    # CVE, keeps two different advisories at one line apart.
    "osv-scanner.vulnerable-dependency": "vulnerable-dependency",
    "dependency-check.vulnerable-dependency": "vulnerable-dependency",
    "compose.duplicate-published-port": "compose-duplicate-published-port",
    "dclint.no-duplicate-exported-ports": "compose-duplicate-published-port",
    "compose.duplicate-container-name": "compose-duplicate-container-name",
    "dclint.no-duplicate-container-names": "compose-duplicate-container-name",
    "kics.container-traffic-not-bound-to-host-interface": "compose-port-on-every-address",
    "dclint.no-unbound-port-interfaces": "compose-port-on-every-address",
    "compose.no-resource-limit": "compose-no-resource-limit",
    "kics.memory-not-limited": "compose-no-resource-limit",
    "kics.cpus-not-limited": "compose-no-resource-limit",
    "kics.pids-limit-not-set": "compose-no-resource-limit",
    # ForePass's Opengrep rules for Python report the call that a Bandit test reports: an eval call, and a subprocess
    # call with shell=True (#535).
    "bandit.B307": "python-eval",
    "forepass.python.dangerous-eval": "python-eval",
    "bandit.B602": "python-subprocess-shell",
    "forepass.python.subprocess-shell-true": "python-subprocess-shell",
    # A template that does not compile, which a parser reports as a syntax error and djLint as a structure defect,
    # such as a block with no end tag. At one line, they are one issue.
    **{
        rule: "template-does-not-compile"
        for rule in (
            "jinja.syntax-error",
            "nunjucks.syntax-error",
            "handlebars.syntax-error",
            "djlint.T027",
            "djlint.T034",
            "djlint.T038",
            "djlint.T039",
            "djlint.T043",
            "djlint.T044",
        )
    },
    **_java_same_issue_rules(),
    # ArchUnit and jdeps read the class uses, and ForePass checks both with the same rules of [architecture]. The
    # issue property of each finding, the class pair or the cycle's components, keeps two issues at one line apart.
    **{
        f"{tool}.{rule}": f"architecture-{rule}"
        for tool in ("archunit", "jdeps")
        for rule in ("layer-violation", "forbidden-dependency", "component-cycle")
    },
    **{rule: key for key, rules in _OPENGREP_OVERLAPS.items() for rule in rules},
    **{rule: key for key, rules in _DOTNET_OVERLAPS.items() for rule in rules},
}

# The djLint template rules that find a defect, for row T19-01. Its other rules are style.
DJLINT_DEFECT_RULES = frozenset({"T027", "T034", "T038", "T039", "T040", "T041", "T042", "T043", "T044", "T045"})


# The groups that only merge findings at one line in the merged view. Each rule
# of such a group reports many defects, so a suppression or an accepted risk of
# one rule never covers another rule of the group.
MERGE_ONLY_ISSUES = frozenset(
    {
        "template-does-not-compile", *_SPOTBUGS_PMD_OVERLAPS, *_SPOTBUGS_ERRORPRONE_OVERLAPS, *_OPENGREP_OVERLAPS,
        *_INFER_PARTNERS, *_DOTNET_OVERLAPS,
    }
)


def same_issue_key(rule_id: str) -> str:
    """Returns the key that groups the rules of different tools that report one issue."""
    return SAME_ISSUE_RULES.get(rule_id, rule_id)


def twin_key(rule_id: str) -> str:
    """Returns the key of the rules that are twins: each reports exactly the issue of the other.

    A suppression or an accepted risk of one twin covers the other. A rule of a
    merge-only group is a twin of itself alone.
    """
    key = same_issue_key(rule_id)
    return rule_id if key in MERGE_ONLY_ISSUES else key


# The category of each KICS Docker Compose rule. The KICS runner maps each query
# ID to its rule. Isolation and exposure go to row T02-17, resource limits to
# row T08-13, and the health check and restart policy to row T16-11.
KICS_RULE_CATEGORIES = {
    "kics.cgroup-not-default": _SUPPLY_CHAIN,
    "kics.container-capabilities-unrestricted": _SUPPLY_CHAIN,
    "kics.container-traffic-not-bound-to-host-interface": _SUPPLY_CHAIN,
    "kics.cpus-not-limited": _PERFORMANCE,
    "kics.default-seccomp-profile-disabled": _SUPPLY_CHAIN,
    "kics.docker-socket-mounted-in-container": _SUPPLY_CHAIN,
    "kics.healthcheck-not-set": _RESILIENCE,
    "kics.host-namespace-is-shared": _SUPPLY_CHAIN,
    "kics.memory-not-limited": _PERFORMANCE,
    "kics.no-new-privileges-not-set": _SUPPLY_CHAIN,
    "kics.pids-limit-not-set": _PERFORMANCE,
    "kics.privileged-containers-enabled": _SUPPLY_CHAIN,
    "kics.privileged-ports-mapped-in-container": _SUPPLY_CHAIN,
    "kics.restart-policy-on-failure-not-set-to-5": _RESILIENCE,
    "kics.security-opt-not-set": _SUPPLY_CHAIN,
    "kics.shared-host-ipc-namespace": _SUPPLY_CHAIN,
    "kics.shared-host-network-namespace": _SUPPLY_CHAIN,
    "kics.shared-host-user-namespace": _SUPPLY_CHAIN,
    "kics.shared-volumes-between-containers": _SUPPLY_CHAIN,
    "kics.volume-has-sensitive-host-directory": _SUPPLY_CHAIN,
    "kics.volume-mounted-in-multiple-containers": _SUPPLY_CHAIN,
}

PLPGSQL_CHECK_RULE_PREFIX = "plpgsql_check."

# The plpgsql_check rules of dead code, row T06-04: a variable or a parameter
# that the function never uses or never reads, and code that can never run.
# They are in category 6, so they are notes.
PLPGSQL_CHECK_MAINTAINABILITY_RULES = frozenset(
    {
        "unused-variable",
        "unused-parameter",
        "never-read-variable",
        "parameter-is-never-read",
        "unreachable-code",
    }
)

# The prefix of each plpgsql_check security rule, such as a text variable in
# EXECUTE that is not quoted, which allows SQL injection. Category 1.
PLPGSQL_CHECK_SECURITY_PREFIX = "security-"

# The prefix of each hadolint rule identifier, such as "hadolint.DL4003".
HADOLINT_RULE_PREFIX = "hadolint."

# The prefix of each ShellCheck rule identifier, such as "shellcheck.SC2050".
SHELLCHECK_RULE_PREFIX = "shellcheck."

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

# A ForePass Opengrep rule names its taxonomy row in its metadata, such as `forepass-row: T08-03`.
_ROW_METADATA_KEY = "forepass-row"
_TAXONOMY_ROW = re.compile(r"^T(\d{2})-\d{2}$")

_RULE_ID_LINE = re.compile(r"^\s*-\s*id:\s*['\"]?([^'\"\s#]+)", re.MULTILINE)


@dataclass(frozen=True)
class CategoryMap:
    """Maps a tool and a rule to a taxonomy category.

    Attributes:
        opengrep_packs: The rule pack of each Opengrep rule, by rule identifier.
        opengrep_rows: The taxonomy row of each ForePass Opengrep rule that names one, by rule identifier.
    """

    opengrep_packs: Mapping[str, str] = field(default_factory=dict)
    opengrep_rows: Mapping[str, str] = field(default_factory=dict)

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
        if tool_name == "pmd":
            return _pmd_category(rule_id)
        if tool_name == "spotbugs":
            return _spotbugs_category(rule_id)
        if tool_name == "errorprone":
            return _errorprone_category(rule_id)
        if tool_name == "infer":
            return row_category(infer_row(rule_id))
        if tool_name == "ruff":
            # The Ruff runner selects only the logic rules of row T19-01.
            return _LOGIC
        if tool_name == "actionlint" and not rule_id.startswith(SHELLCHECK_RULE_PREFIX):
            return _ACTIONLINT_OTHER_ROWS.get(rule_id, _LOGIC)
        if tool_name == "sqlfluff":
            code = rule_id.removeprefix(SQLFLUFF_RULE_PREFIX)
            if code in SQLFLUFF_MAINTAINABILITY_RULES:
                return _MAINTAINABILITY
            return _LOGIC
        if tool_name in ("osv-scanner", "dependency-check"):
            # Row T02-01: a dependency with a known vulnerability.
            return _SUPPLY_CHAIN
        if tool_name == "kics":
            # A query that a later KICS adds is about container posture, so it goes to row T02-17.
            return KICS_RULE_CATEGORIES.get(rule_id, _SUPPLY_CHAIN)
        if tool_name == "dclint":
            # Row T02-04 for a moving image tag, row T06-09 for the obsolete version key.
            if rule_id == "dclint.service-image-require-explicit-tag":
                return _SUPPLY_CHAIN
            if rule_id == "dclint.no-version-field":
                return _MAINTAINABILITY
            if rule_id in ("dclint.no-duplicate-exported-ports", "dclint.no-duplicate-container-names"):
                return _LOGIC
            if rule_id == "dclint.no-unbound-port-interfaces":
                return _SUPPLY_CHAIN
            # A style rule that the target turned on in its dclint settings.
            return _GUIDE_CONFORMANCE if rule_id.startswith("dclint.") else None
        if tool_name in ("jinja", "nunjucks", "handlebars", "ejs-lint", "freemarker"):
            # Row T19-01: a template that does not compile, or a name that fails when it renders.
            return _LOGIC
        if tool_name == "java-properties":
            # Row T19-01: a properties file that Java rejects, a dead key, a message that MessageFormat
            # garbles, a missing translation, or a Keycloak theme reference that names no theme.
            return _LOGIC
        if tool_name == "cloud-run":
            return CLOUD_RUN_RULE_CATEGORIES.get(rule_id)
        if tool_name in ("jacoco", "pit"):
            # Row T10-04 for coverage below the limit, and row T10-05 for code whose change no test catches.
            return _TEST_QUALITY
        if tool_name == "jazzer":
            # A finding of Jazzer's bug detectors, such as OS command injection, is code security. A crash, a
            # timeout, or an out-of-memory input is row T11-01, a parser that fails on unusual input.
            return _CODE_SECURITY if rule_id == "jazzer.security-issue" else _INPUT_HANDLING
        if tool_name == "java-services":
            # Row T02-18 for a Keycloak dependency that a provider jar can carry. Row T19-03 for a services
            # line that Java cannot load or whose class is missing, an unregistered factory, and two factories
            # with one id.
            return _SUPPLY_CHAIN if rule_id == "java-services.keycloak-not-provided" else _LOGIC
        accessibility = rule_id.endswith((".image-alt", ".form-label"))
        if tool_name in ("freemarker-template", "velocity-template") and accessibility:
            # Rows T18-04 and T18-06: an image without alternative text and a form field without a label.
            return _ACCESSIBILITY
        if tool_name == "freemarker-template":
            # Rows T01-02 and T01-27 for escaping turned off and built-ins that run text. Row T19-01 for a msg
            # default that never shows and a message key that no bundle defines.
            if rule_id in ("freemarker-template.msg-default-never-used", "freemarker-template.unknown-message-key"):
                return _LOGIC
            return _CODE_SECURITY
        if tool_name == "maven-build":
            # Row T02-02 for a moving version and a plugin without a version, T02-21 for plain HTTP and TLS checks
            # turned off, T02-13 for ignored checksums and an unchecked wrapper download, and T02-22 for an extension.
            return _SUPPLY_CHAIN
        if tool_name == "velocity":
            # Row T19-01: a template that Velocity cannot parse.
            return _LOGIC if rule_id == "velocity.syntax-error" else None
        if tool_name == "velocity-template":
            # Rows T01-27 and T01-02 for #evaluate, reflection, and an unescaped reference. Row T19-01 for a macro
            # call that no template defines.
            return _LOGIC if rule_id == "velocity-template.undefined-macro" else _CODE_SECURITY
        if tool_name == "keycloak-version":
            # Row T02-19 for a Keycloak version behind its supported release. Row T19-04 for a provider built
            # against another Keycloak version than the base image runs.
            return _LOGIC if rule_id == "keycloak-version.provider-mismatch" else _SUPPLY_CHAIN
        if tool_name in ("archunit", "jdeps"):
            # Rows T07-01 to T07-03: a layer, a forbidden dependency, or a cycle of the target's [architecture].
            return _ARCHITECTURE
        if tool_name == "dependabot-coverage":
            # Row T02-20: a manifest folder or an ecosystem that the Dependabot file does not watch.
            return _SUPPLY_CHAIN
        if tool_name == "djlint":
            # Row T19-01 for djLint's template defect rules. A custom rule of the target is its own guide.
            code = rule_id.removeprefix("djlint.")
            return _LOGIC if code in DJLINT_DEFECT_RULES else _GUIDE_CONFORMANCE
        if tool_name == "compose":
            # Each Compose rule finds a project that Compose rejects or that fails at start,
            # except a service without a resource limit, row T08-13.
            return _PERFORMANCE if rule_id == "compose.no-resource-limit" else _LOGIC
        if tool_name == "plpgsql_check":
            code = rule_id.removeprefix(PLPGSQL_CHECK_RULE_PREFIX)
            if code in PLPGSQL_CHECK_MAINTAINABILITY_RULES:
                return _MAINTAINABILITY
            return _CODE_SECURITY if code.startswith(PLPGSQL_CHECK_SECURITY_PREFIX) else _LOGIC
        if tool_name == "hadolint" and not rule_id.startswith(SHELLCHECK_RULE_PREFIX):
            code = rule_id.removeprefix(HADOLINT_RULE_PREFIX)
            if code in HADOLINT_LOGIC_RULES:
                return _LOGIC
            return _HADOLINT_OTHER_ROWS.get(rule_id, _SUPPLY_CHAIN)
        if tool_name in ("shellcheck", "actionlint", "hadolint"):
            # actionlint and hadolint run ShellCheck on scripts, and keep its codes.
            code = rule_id.removeprefix(SHELLCHECK_RULE_PREFIX)
            if code in SHELLCHECK_LOGIC_RULES:
                return _LOGIC
            return _SHELLCHECK_OTHER_ROWS.get(code, _SUPPLY_CHAIN)
        if tool_name == "opengrep":
            return self._opengrep_category(rule_id)
        return None

    def _opengrep_category(self, rule_id: str) -> str | None:
        """Returns the category of an Opengrep rule from its taxonomy row, its rule pack, or the rule in the Go pack."""
        row = self.opengrep_rows.get(rule_id)
        if row is not None:
            return row_category(row)
        if rule_id.startswith(_FOREPASS_LOGIC_PREFIX):
            return _LOGIC
        pack = self.opengrep_packs.get(rule_id)
        if pack is None and rule_id.startswith("forepass."):
            pack = "forepass"
        if pack == _GO_PACK:
            return _GO_RULE_CATEGORIES.get(rule_id)
        return _CODE_SECURITY if pack in _OPENGREP_SECURITY_PACKS else None


def _pmd_category(rule_id: str) -> str | None:
    """Returns the category of a PMD rule: from its taxonomy row, or from its PMD category for an extra rule.

    The PMD runner names each rule `pmd.<category>.<rule>`, such as `pmd.errorprone.EmptyCatchBlock`, so the
    category of an extra rule is known without the setting.
    """
    pmd_category, _, name = rule_id.removeprefix(PMD_RULE_PREFIX).partition(".")
    known = PMD_RULES.get(name)
    if known is not None and known[0] == pmd_category:
        return known[1][1:3].lstrip("0")
    return PMD_EXTRA_CATEGORIES.get(pmd_category)


# The Error Prone runner names each check `errorprone.<check>`, such as `errorprone.ReturnValueIgnored`, and javac's
# deprecation lint `javac.deprecation` and `javac.removal`. Each check has a taxonomy row, and its row gives its
# category.
_ERRORPRONE_CHECKS_FILE = Path(__file__).resolve().parents[1] / "data" / "errorprone-checks.txt"
_ERRORPRONE_LINT_ROWS = {"javac.deprecation": "T06-09", "javac.removal": "T06-09"}
# A check that Error Prone rates ERROR is a likely logic defect, row T19-01, and any other check a maintainability
# defect, row T06-16, unless the table below names its row. The user chose on 21 December 2026 that each check takes
# the level of its row's category, and that the Javadoc checks are maintainability notes, row T06-17.
_ERRORPRONE_SEVERITY_ROWS = {"ERROR": "T19-01", "WARNING": "T06-16", "SUGGESTION": "T06-16"}
_ERRORPRONE_GROUPED_ROWS: dict[str, tuple[str, ...]] = {
    "T01-06": ("BanJNDI", "BanSerializableRead"),
    "T01-10": ("InsecureCryptoUsage",),
    "T01-17": ("BanClassLoader",),
    "T01-41": (
        "BinderIdentityRestoredDangerously", "FragmentInjection", "PrivateSecurityContractProtoAccess",
        "UnicodeDirectionalityCharacters",
    ),
    "T04-01": (
        "CollectorShouldNotUseState", "DateFormatConstant", "DoubleCheckedLocking", "GuardedBy", "Immutable",
        "NonAtomicVolatileUpdate", "PrimitiveAtomicReference", "StaticGuardedByInstance", "ThreadLocalUsage",
        "UnsynchronizedOverridesSynchronized",
    ),
    "T04-05": ("FutureReturnValueIgnored", "RxReturnValueIgnored"),
    "T04-11": (
        "ClassInitializationDeadlock", "DeadThread", "ErroneousThreadPoolConstructorChecker", "InterruptedInCatchBlock",
        "InterruptedExceptionSwallowed", "Interruption", "LockNotBeforeTry", "ReachabilityFenceUsage",
        "ThreadJoinLoop", "ThreadPriorityCheck", "UnsafeFinalization", "WaitNotInLoop",
    ),
    "T04-13": ("LockOnBoxedPrimitive", "LockOnNonEnclosingClassLiteral", "SynchronizeOnNonFinalField"),
    "T05-10": ("DeadException", "EmptyCatch", "Finally", "UnusedException"),
    "T06-01": ("DuplicateBranches",),
    "T06-03": ("DeeplyNested", "TooManyParameters"),
    "T06-04": (
        "ModifiedButNotUsed", "RemoveUnusedImports", "UnusedLabel", "UnusedMethod", "UnusedNestedClass",
        "UnusedTypeParameter", "UnusedVariable",
    ),
    "T06-05": (
        "AssertThrowsBlockToExpression", "AssertThrowsMinimizer", "AssertThrowsMultipleStatements", "BooleanLiteral",
        "CanonicalDuration", "DeduplicateConstants", "DeprecatedVariable", "EmptyTopLevelDeclaration",
        "ExpectedExceptionChecker", "ExplicitArrayForVarargs", "ExtendsObject", "FieldCanBeLocal", "ForEachIterable",
        "FutureTransformAsync", "GuiceNestedCombine", "HashCodeInObjectsHash", "IfChainToSwitch", "IgnoredPureGetter",
        "InjectOnConstructorOfAbstractClass", "InlineFormatString", "InlineTrivialConstant", "IntLiteralCast",
        "JavaDurationGetSecondsToToSeconds", "JodaToSelf", "JUnit4EmptyMethods", "LambdaFunctionalInterface",
        "MethodCanBeStatic", "OptionalMapUnusedValue", "PatternMatchingInstanceof",
        "PreconditionsCheckNotNullRepeated", "PreferInstanceofOverGetKind", "RecordComponentOverride",
        "RedundantControlFlow", "RedundantOverride", "RedundantThrows", "RefactorSwitch", "RequireNonNullRefactoring",
        "ReturnAtTheEndOfVoidFunction", "ScopeOnModule", "StatementSwitchToExpressionSwitch", "StringConcatToTextBlock",
        "StringFormatWithLiteral", "ThrowIfUncheckedKnownUnchecked", "ThrowsUncheckedException",
        "TraditionalSwitchExpression", "TruthContainsExactlyElementsInUsage", "TryFailRefactoring",
        "TryWithResourcesVariable", "UnnamedVariable", "UnnecessarilyFullyQualified", "UnnecessarilyUsedValue",
        "UnnecessaryAnonymousClass", "UnnecessaryAssignment", "UnnecessaryAsync", "UnnecessaryBoxedAssignment",
        "UnnecessaryBreakInSwitch", "UnnecessaryFinal", "UnnecessaryLambda", "UnnecessaryMethodInvocationMatcher",
        "UnnecessaryMethodReference", "UnnecessaryOptionalGet", "UnnecessaryParentheses", "UnnecessaryQualifier",
        "UnnecessarySemicolon", "UnnecessarySetDefault", "UnnecessaryStaticImport", "UnnecessaryStringBuilder",
        "UnnecessaryTestMethodPrefix", "UnnecessaryTypeArgument", "UseEnumSwitch", "Varifier",
    ),
    "T06-09": (
        "BoxedPrimitiveConstructor", "ClassNewInstance", "Finalize", "InlineMeInliner", "JavaUtilDate", "JdkObsolete",
        "RobolectricShadowDirectlyOn",
        "SunApi",
    ),
    "T06-10": (
        "AutoValueImmutableFields", "FieldCanBeFinal", "ImmutableAnnotationChecker", "ImmutableEnumChecker",
        "ImmutableMemberCollection", "MutableGuiceModule", "MutablePublicArray", "NonFinalStaticField",
    ),
    "T06-12": (
        "AlreadyChecked", "BadInstanceof", "ImpossibleNullComparison", "OptionalOfRedundantMethod",
        "RedundantNullCheck", "UnnecessaryCheckNotNull",
    ),
    "T06-13": (
        "ArrayRecordComponent", "BadAnnotationImplementation", "CacheLoaderNull", "ComparableAndComparator",
        "ComparableType", "ComparisonContractViolated", "DoNotClaimAnnotations", "EqualsBrokenForNull",
        "EqualsGetClass", "EqualsMissingNullable", "EqualsUnsafeCast",
        "EqualsUsingHashCode", "InconsistentHashCode", "IterableAndIterator", "MissingImplementsComparable",
        "MissingSuperCall", "OverrideThrowableToString", "Overrides", "SelfAlwaysReturnsThis",
        "SuperCallToObjectMethod", "ThrowableEqualsHashCode", "ToStringReturnsNull", "ValueClassEquals",
    ),
    "T06-14": (
        "CatchAndPrintStackTrace", "CatchingUnchecked", "CheckedExceptionNotThrown",
        "RethrowReflectiveOperationExceptionAsLinkageError", "ThrowSpecificExceptions",
    ),
    "T06-15": (
        "AvoidCommonTypeNames", "BadImport", "BooleanParameter", "BugPatternNaming", "ClassName",
        "ClassNamedLikeTypeParameter", "DifferentNameButSame", "HidingField", "IdentifierName",
        "InconsistentCapitalization", "NamedLikeContextualKeyword", "NegativeBoolean", "NonCanonicalStaticImport",
        "NonCanonicalStaticMemberImport", "NonCanonicalType", "OverridingMethodInconsistentArgumentNamesChecker",
        "PackageLocation", "ParameterComment", "ParameterName", "PublicApiNamedStreamShouldReturnStream",
        "SameNameButDifferent", "TypeNameShadowing", "TypeParameterNaming", "TypeParameterShadowing",
        "VariableNameSameAsType", "VarTypeName",
    ),
    "T06-17": (
        "AlmostJavadoc", "DepAnn", "EmptyBlockTag", "EscapedEntity", "InheritDoc", "InvalidBlockTag",
        "InvalidInlineTag", "InvalidLink", "InvalidParam", "InvalidSnippet", "InvalidThrows", "InvalidThrowsLink",
        "MalformedInlineTag", "MissingSummary", "NotJavadoc", "PreferThrowsTag", "ReturnFromVoid",
        "TraditionalJavadocToMarkdown", "UnescapedEntity", "UnrecognisedJavadocTag", "UrlInSee",
    ),
    "T08-12": ("CloseableProvides", "MustBeClosedChecker", "StreamResourceLeak", "SwigMemoryLeak",
               "WakelockReleasedDangerously"),
    "T08-14": (
        "BoxingComparator", "ClassCanBeStatic", "ConstantPatternCompile",
        "EmptySetMultibindingContributions", "ExpensiveLenientFormatString", "FieldCanBeStatic",
        "FloggerArgumentToString", "FloggerStringConcatenation", "FormatStringShouldUsePlaceholders",
        "ICCProfileGetInstance", "ImmutableSetForContains", "InputStreamSlowMultibyteRead", "LoopOverCharArray",
        "MemoizeConstantVisitorStateLookups", "NoAllocation", "ObjectEqualsForPrimitives", "ScannerUseDelimiter",
        "SymbolToString", "TypeToString", "UnnecessaryBoxedVariable", "UnnecessaryCopy", "UseBinds",
    ),
    "T10-02": (
        "AssertSameIncompatible", "DuplicateAssertion", "FloatingPointAssertionWithinEpsilon",
        "JUnit3FloatingPointComparisonWithoutDelta", "JUnitAssertSameCheck", "JUnitIncompatibleType", "SelfAssertion",
        "TruthConstantAsserts", "TruthIncompatibleType",
    ),
    "T10-06": ("MissingJavadoc",),
    "T10-09": (
        "AssertionFailureIgnored", "CatchFail", "DirectInvocationOnMock", "JUnit3TestNotRun",
        "JUnit4ClassAnnotationNonStatic", "JUnit4ClassUsedInJUnit3", "JUnit4SetUpNotRun", "JUnit4TearDownNotRun",
        "JUnit4TestNotRun", "JUnit4TestsNotRunWithinEnclosed", "JUnitAmbiguousTestClass",
        "JUnitParameterMethodNotFound",
        "MisleadingEmptyVarargs", "MissingFail", "MissingTestCall", "MockitoUsage", "MockNotUsedInProduction",
        "ParametersButNotParameterized", "RuleNotRun", "TestExceptionChecker", "TestParametersNotInitialized",
        "TheoryButNoTheories", "TryFailThrowable",
    ),
    "T11-04": (
        "BadComparable", "ConditionalExpressionNumericPromotion", "ConstantOverflow",
        "FloatingPointLiteralPrecision", "IntFloatConversion", "IntLongMath", "LongDoubleConversion",
        "LongFloatConversion", "LossyPrimitiveCompare", "MathAbsoluteNegative", "MathRoundIntLong", "NarrowCalculation",
        "NarrowingCompoundAssignment", "NegativeCharLiteral", "TimeUnitConversionChecker",
        "UnnecessaryLongToIntConversion",
    ),
    "T11-08": ("DefaultCharset", "DefaultLocale", "UnsafeLocaleUsage"),
    "T11-09": ("InvalidTimeZoneID", "JavaTimeDefaultTimeZone", "ThreeLetterTimeZoneID"),
    "T18-05": ("OutlineNone",),
    "T19-01": (
        # Twins of PMD and SpotBugs rules of row T19-01, so the merged view keeps one category.
        "BigDecimalLiteralDouble", "EqualsHashCode", "EqualsNull", "NonOverridingEquals",
        "StaticAssignmentInConstructor",
        "StringCaseLocaleUsage",
        "ArgumentSelectionDefectChecker", "AssistedInjectAndInjectOnConstructors",
        "AssistedInjectAndInjectOnSameConstructor", "AttemptedNegativeZero", "BareDotMetacharacter", "BigDecimalEquals",
        "ByteBufferBackingArray", "CannotMockFinalClass", "CannotMockMethod", "CharacterGetNumericValue",
        "ClosingStandardOutputStreams", "DateChecker", "DistinctVarargsChecker", "DuplicateDateFormatField",
        "EqualsIncompatibleType", "ErroneousBitwiseExpression", "FallThrough", "FloggerMessageFormat",
        "FloggerPerWithoutRateLimit", "FragmentNotInstantiable", "IncorrectMainMethod", "IncrementInForLoopAndHeader",
        "InjectedConstructorAnnotations", "InjectInvalidTargetingOnScopingAnnotation",
        "InjectScopeAnnotationOnInterfaceOrAbstractClass", "InstanceOfAndCastMatchWrongType",
        "JavaDurationGetSecondsGetNano", "JavaInstantGetSecondsGetNano", "JavaLocalDateTimeGetNano",
        "JavaLocalTimeGetNano", "JavaPeriodGetDays", "JavaxInjectOnFinalField", "ListRemoveAmbiguous",
        "LogicalAssignment", "MissingCasesInEnumSwitch", "MissingRefasterAnnotation", "MockIllegalThrows",
        "ModifyCollectionInEnhancedForLoop", "ModifySourceCollectionInStream", "MultimapKeys",
        "NestedInstanceOfConditions", "NewFileSystem", "NullOptional", "ObjectsHashCodePrimitive",
        "OptionalMapToOptional", "OptionalNotPresent", "OrphanedFormatString", "OverridesGuiceInjectableMethod",
        "ProtoDurationGetSecondsGetNano", "ProtoTimestampGetSecondsGetNano", "QualifierOrScopeOnInjectMethod",
        "QualifierWithTypeUse", "SelfSet", "StringSplitter", "SystemConsoleNull", "TimeInStaticInitializer",
        "TimeUnitMismatch",
    ),
    "T19-02": ("Java8ApiChecker", "StaticOrDefaultInterfaceMethod"),
}
# The checks that an ERROR rating puts in row T19-01, but whose finding marks no logic defect: a style or design rule,
# such as `DoubleBraceInitialization`, or a rule of a library's own usage. They are maintainability defects.
_ERRORPRONE_ERROR_MAINTAINABILITY = (
    "DoNotMock", "DoubleBraceInitialization", "ExtendsAutoValue", "ForOverride", "IterablePathParameter",
    "LabelledBreakTarget", "LongLiteralLowerCaseSuffix", "NoCanIgnoreReturnValueOnClasses", "PackageInfo",
    "RefersToDaggerCodegen", "RestrictedApi", "StaticQualifiedUsingExpression", "SystemExitOutsideMain",
    "UnicodeInCode", "UseCorrectAssertInTests", "ZoneIdOfZ",
)


def _errorprone_rows() -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in _ERRORPRONE_CHECKS_FILE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, severity, *_ = line.split()
            rows[name] = _ERRORPRONE_SEVERITY_ROWS.get(severity, "T06-16")
    for name in _ERRORPRONE_ERROR_MAINTAINABILITY:
        rows[name] = "T06-16"
    for row, names in _ERRORPRONE_GROUPED_ROWS.items():
        for name in names:
            rows[name] = row
    # NullAway is a plugin, not a built-in check. A null dereference that it finds is a logic defect.
    rows["NullAway"] = "T19-01"
    return rows


ERRORPRONE_ROWS: dict[str, str] = _errorprone_rows()


def errorprone_row(rule_id: str) -> str | None:
    """Returns the taxonomy row of an Error Prone check or a javac lint, or None when it has none."""
    if rule_id in _ERRORPRONE_LINT_ROWS:
        return _ERRORPRONE_LINT_ROWS[rule_id]
    return ERRORPRONE_ROWS.get(rule_id.removeprefix(ERRORPRONE_RULE_PREFIX))


# The Infer runner names each issue type `infer.<type>`, such as `infer.THREAD_SAFETY_VIOLATION`. The data file gives
# the row of each type of Infer 1.3.0's checkers that read Java. A type outside it is a logic defect, row T19-01.
INFER_RULE_PREFIX = "infer."
_INFER_TYPES_FILE = Path(__file__).resolve().parents[1] / "data" / "infer-issue-types.txt"
_INFER_DEFAULT_ROW = "T19-01"


def _infer_types() -> dict[str, tuple[str, str]]:
    types: dict[str, tuple[str, str]] = {}
    for line in _INFER_TYPES_FILE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, _checker, _enabled, row, readable = line.split(maxsplit=4)
            types[name] = (row, readable)
    return types


_INFER_TYPES = _infer_types()
INFER_ROWS: dict[str, str] = {name: row for name, (row, _) in _INFER_TYPES.items()}
# Infer's readable name of each issue type, such as "Thread Safety Violation".
INFER_READABLE_NAMES: dict[str, str] = {name: readable for name, (_, readable) in _INFER_TYPES.items()}


def infer_row(rule_id: str) -> str:
    """Returns the taxonomy row of an Infer issue type."""
    return INFER_ROWS.get(rule_id.removeprefix(INFER_RULE_PREFIX), _INFER_DEFAULT_ROW)


def _errorprone_category(rule_id: str) -> str | None:
    row = errorprone_row(rule_id)
    return row[1:3].lstrip("0") if row else None


def _spotbugs_category(rule_id: str) -> str | None:
    """Returns the category of a SpotBugs pattern: its own override, or the category of its SpotBugs category."""
    spotbugs_category, _, pattern = rule_id.removeprefix(SPOTBUGS_RULE_PREFIX).partition(".")
    return SPOTBUGS_PATTERN_CATEGORIES.get(pattern) or SPOTBUGS_CATEGORIES.get(spotbugs_category)


def _dotnet_category(rule_id: str) -> str | None:
    """Returns the category of a .NET analyzer rule or compiler warning (#546)."""
    if rule_id in DOTNET_LOGIC_RULES:
        return _LOGIC
    if rule_id in DOTNET_DISPOSE_RULES or rule_id in DOTNET_ROSLYNATOR_PERFORMANCE_RULES:
        return _PERFORMANCE
    if rule_id in ("dotnet.analyzer-disabled", "dotnet.analyzer-failed", "dotnet.generated-code"):
        # A disabled-rule finding reports a rule that the target turned off, a failed-analyzer finding reports an
        # analyzer that threw (#549), and a generated-code finding reports code that an analyzer skipped.
        return _CODE_SECURITY
    if _COMPILER_WARNING.fullmatch(rule_id):
        return _MAINTAINABILITY if rule_id in DOTNET_COMPILER_MAINTAINABILITY else _LOGIC
    if _OBSOLETE_API.fullmatch(rule_id):
        # An API of .NET that its Obsolete attribute names with its own ID, as CS0618 reports one, row T06-09.
        return _MAINTAINABILITY
    if rule_id.startswith("RCS"):
        return _MAINTAINABILITY
    if rule_id.startswith("SCS"):
        return _CODE_SECURITY
    rule = DOTNET_RULES.get(rule_id)
    if rule is not None:
        return DOTNET_ANALYZER_CATEGORIES.get(rule.category)
    # A rule of an analyzer version that the image does not hold, such as one that the target brings, is reported
    # as a likely defect, so it is never lost.
    return _LOGIC if rule_id.startswith(("CA", "SYSLIB")) else None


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


# The rows of the Opengrep rules that ForePass derives in code from collector rules, which have no YAML of their own.
_DERIVED_OPENGREP_ROWS = {"forepass.ai.java.vector-search-without-tenant-filter": "T03-07"}


def load_opengrep_rows(rules_dir: Path) -> dict[str, str]:
    """Reads the taxonomy row of each ForePass Opengrep rule from its `forepass-row` metadata.

    Only the rules under `forepass/` are read, because ForePass writes them. A vendor pack keeps its own metadata.

    Args:
        rules_dir: The Opengrep rules folder.

    Returns:
        The row of each rule identifier that names a valid row, such as "T08-03". Empty when the folder is absent.
    """
    folder = rules_dir / "forepass"
    if not folder.is_dir():
        return {}
    rows: dict[str, str] = {}
    for path in sorted(folder.rglob("*")):
        if path.suffix not in (".yaml", ".yml") or not path.is_file():
            continue
        try:
            document = safe_yaml.load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            continue
        rules = document.get("rules") if isinstance(document, dict) else None
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict):
                continue
            metadata = rule.get("metadata")
            row = metadata.get(_ROW_METADATA_KEY) if isinstance(metadata, dict) else None
            rule_id = rule.get("id")
            if isinstance(rule_id, str) and isinstance(row, str) and _TAXONOMY_ROW.match(row):
                rows.setdefault(rule_id, row)
    # The rules that ForePass derives from the results of collector rules, such as the T03-07 tenant check.
    rows.update(_DERIVED_OPENGREP_ROWS)
    return rows


def opengrep_category_map(rules_dir: Path) -> CategoryMap:
    """Returns the category map for the Opengrep rules in a folder: each rule's pack and each ForePass rule's row."""
    return CategoryMap(opengrep_packs=load_opengrep_packs(rules_dir), opengrep_rows=load_opengrep_rows(rules_dir))


def tool_categories(tool_name: str) -> frozenset[str]:
    """Returns each category that a finding of a tool can have in a default run, from the tables of category_of.

    not-tested.md names a category as examined only when a check that completed can report it (#517). A test
    checks this list against category_of in both directions, so neither can change alone. Opengrep's categories
    depend on its rules and their languages, so the not-tested report reads them from the rule files.

    Args:
        tool_name: The tool, as a finding names it, such as "pmd" or "nunjucks".

    Returns:
        The category numbers, or an empty set for a tool that category_of does not map.
    """
    shellcheck = {_LOGIC, _SUPPLY_CHAIN, *_SHELLCHECK_OTHER_ROWS.values()}
    if tool_name in _SECURITY_TOOLS:
        return frozenset({_CODE_SECURITY})
    fixed: dict[str, set[str]] = {
        "forepass": {_GUIDE_CONFORMANCE},
        "eslint": {_LOGIC, _CODE_SECURITY},
        "dotnet": {_LOGIC, _PERFORMANCE, _MAINTAINABILITY, _CODE_SECURITY},
        # Only the rules of a default run. The setting pmd_extra_rules adds the categories of PMD_EXTRA_CATEGORIES.
        "pmd": {category for _pmd, row in PMD_RULES.values() if (category := row_category(row))},
        "spotbugs": {*SPOTBUGS_CATEGORIES.values(), *SPOTBUGS_PATTERN_CATEGORIES.values()},
        "errorprone": {
            category
            for row in (*ERRORPRONE_ROWS.values(), *_ERRORPRONE_LINT_ROWS.values(), *_ERRORPRONE_SEVERITY_ROWS.values())
            if (category := row_category(row))
        },
        "infer": {category for row in (*INFER_ROWS.values(), _INFER_DEFAULT_ROW) if (category := row_category(row))},
        "ruff": {_LOGIC},
        "actionlint": {_LOGIC, *_ACTIONLINT_OTHER_ROWS.values(), *shellcheck},
        "sqlfluff": {_LOGIC, _MAINTAINABILITY},
        "osv-scanner": {_SUPPLY_CHAIN},
        "dependency-check": {_SUPPLY_CHAIN},
        "kics": {_SUPPLY_CHAIN, *KICS_RULE_CATEGORIES.values()},
        "dclint": {_SUPPLY_CHAIN, _MAINTAINABILITY, _LOGIC, _GUIDE_CONFORMANCE},
        "jinja": {_LOGIC},
        "nunjucks": {_LOGIC},
        "handlebars": {_LOGIC},
        "ejs-lint": {_LOGIC},
        "freemarker": {_LOGIC},
        "java-properties": {_LOGIC},
        "cloud-run": set(CLOUD_RUN_RULE_CATEGORIES.values()),
        "jacoco": {_TEST_QUALITY},
        "pit": {_TEST_QUALITY},
        "jazzer": {_CODE_SECURITY, _INPUT_HANDLING},
        "java-services": {_SUPPLY_CHAIN, _LOGIC},
        "freemarker-template": {_CODE_SECURITY, _LOGIC, _ACCESSIBILITY},
        "velocity-template": {_CODE_SECURITY, _LOGIC, _ACCESSIBILITY},
        "maven-build": {_SUPPLY_CHAIN},
        "velocity": {_LOGIC},
        "keycloak-version": {_SUPPLY_CHAIN, _LOGIC},
        "archunit": {_ARCHITECTURE},
        "jdeps": {_ARCHITECTURE},
        "dependabot-coverage": {_SUPPLY_CHAIN},
        "djlint": {_LOGIC, _GUIDE_CONFORMANCE},
        "compose": {_LOGIC, _PERFORMANCE},
        "plpgsql_check": {_CODE_SECURITY, _MAINTAINABILITY, _LOGIC},
        "hadolint": {_LOGIC, *_HADOLINT_OTHER_ROWS.values(), _SUPPLY_CHAIN, *shellcheck},
        "shellcheck": shellcheck,
    }
    return frozenset(fixed.get(tool_name, ()))


def row_category(row: str) -> str | None:
    """Returns the category of a taxonomy row, such as "8" for "T08-03", or None when the row is malformed."""
    match = _TAXONOMY_ROW.match(row)
    return str(int(match.group(1))) if match else None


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

