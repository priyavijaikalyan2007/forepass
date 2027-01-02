# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 957c36c2-4dcb-4ece-8932-2bf5ac5c2e9d
# Created: 2026

# COMPONENT: ForePassConfiguration
# PURPOSE: Merges the global, per-target, and per-folder configuration under the permission rule.
# RELATES: [[ForePassPackage]] [[ForePassToolLock]]
# FLOW: forepass <command> -> configuration.load -> Configuration -> tracks and runners
# SECURITY: Only the per-target file grants a permission. A global floor on the tool age holds for every target.

"""The ForePass configuration hierarchy.

ForePass reads up to three layers, per decision D26:

- A global file. By default it is `config/global.toml` beside `tools.lock`,
  and the run option `--global-config` names another file in its place.
- The per-target file, `forepass.toml` at the target root.
- The per-folder files, each a `forepass.toml` in a folder below the root. A
  per-folder file acts only on its own folder, so its paths are relative to it.

A later layer overrides an earlier one. The permission rule is the safety
control. Only the per-target file may grant a permission, such as a profile or
a network setting, so one global file can never widen access to every target.
The minimum tool age and the request rate take the strictest value of any
layer, so a target cannot weaken the seven-day rule of the machine.

Every known setting is classified once in a single table. The table is the
source of truth for the merge, so a new setting states its own rule.
"""

import os
import re
import tomllib
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path, PurePosixPath

from forepass.core import baseline_location, file_kinds
from forepass.core.errors import ForePassError

# The default AI exploration budget, in United States dollars, per decision D20.
DEFAULT_BUDGET = 2.50

# The default minimum tool age in days, per the seven-day rule in the brief.
DEFAULT_MIN_TOOL_AGE_DAYS = 7

# The default container runtime. Docker is the default, and Podman is supported.
DEFAULT_CONTAINER_RUNTIME = "docker"
_SUPPORTED_CONTAINER_RUNTIMES = ("docker", "podman")
# The variable that chooses the container runtime for the build scripts and for a scan (#516). It wins over a
# target's forepass.toml, which wins over the global file. The user chose that order on 30 December 2026 for each
# setting that has a variable. Only some settings have one, and ADDITIONAL.md records the rule.
CONTAINER_RUNTIME_VARIABLE = "FOREPASS_CONTAINER_RUNTIME"

# The inline suppression modes, from the loosest to the strictest, per decision
# D29. "always" honors each tool's own comments. "forepass" honors only ForePass
# comments. "never" honors no comment.
INLINE_SUPPRESSION_MODES = ("always", "forepass", "never")
DEFAULT_INLINE_SUPPRESSIONS = "always"

# The categories whose findings are notes by default, so they never fail a run,
# per decision D33: maintainability and performance. The setting
# `note_categories` may name fewer of them, so those findings keep the tool's
# level. It may never name another category, so no layer can quiet a security
# finding.
NOTE_CATEGORY_CHOICES = ("6", "8")


# The default PostgreSQL image for plpgsql_check. The user names the image of
# their own database, so that the check runs on the same version and extensions.
DEFAULT_POSTGRES_IMAGE = "postgres:17"
# How KICS reports a Compose setting that is absent, per decision D39: "advice"
# makes it a note, and "required" keeps the KICS severity.
COMPOSE_HARDENING_CHOICES = ("advice", "required")
# The template engines that the setting `template_files` can name.
TEMPLATE_ENGINES = ("jinja", "nunjucks", "handlebars", "ejs")
# A name of a template tag, filter, or test, such as "image" or "readableDate".
_TEMPLATE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
# A Keycloak theme name is a folder name, such as "keycloak.v2".
_THEME_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
# A FreeMarker function name: a letter or underscore, then letters, digits, or underscores.
_FREEMARKER_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# A Velocity macro or directive name: a letter or underscore, then letters, digits, or underscores.
_VELOCITY_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")
# PMD's Java rule categories, and an extra rule as a category alone or as `category/RuleName`.
PMD_JAVA_CATEGORIES = (
    "bestpractices", "codestyle", "design", "documentation", "errorprone", "multithreading", "performance", "security",
)
# The default resource types of PMD's CloseResource rule: PMD's own default, which checks any AutoCloseable. Objects
# that a framework owns are removed by method, with PMD's allowedResourceMethodPatterns, not by type.
# SpotBugs' categories, as its findbugs.xml names them. Find Security Bugs uses "SECURITY".
SPOTBUGS_CATEGORY_NAMES = (
    "BAD_PRACTICE", "CORRECTNESS", "EXPERIMENTAL", "I18N", "MALICIOUS_CODE", "MT_CORRECTNESS", "NOISE", "PERFORMANCE",
    "SECURITY", "STYLE",
)
# SpotBugs' confidence thresholds and analysis efforts, from its text interface. Each default is SpotBugs' own.
SPOTBUGS_THRESHOLDS = ("high", "medium", "low")
# Where the suppression finder counts a @SuppressWarnings value that only the Error Prone pass honors: in the main
# code that the pass compiles, or in every Java file. The user chose the setting and its default on 21 December 2026.
ERRORPRONE_SUPPRESSION_SCOPES = ("honored", "everywhere")
# How a Dependency-Check finding gets its level: "kev" makes only a CVE of the CISA catalog an error, "score" also
# a CVSS score of 7.0 or more.
DEPENDENCY_CHECK_LEVELS = ("kev", "score")
SPOTBUGS_EFFORTS = ("min", "default", "max")
# How a run exits when a check waits for a setting that the user has not written, such as a network grant: "exit-4",
# the default, or "exit-0". The user chose exit status 4 and a setting on 29 December 2026.
UNCONFIGURED_CHECKS = ("exit-4", "exit-0")
# Whether ForePass keeps an unverified TruffleHog finding whose secret holds a word of TruffleHog's word lists: "keep",
# the default, or "drop". The user chose a setting that keeps them on 31 December 2026 (#532).
TRUFFLEHOG_WORD_FILTER = ("keep", "drop")
# Whether the .NET analyzers check code that a marker calls generated, such as an <auto-generated> header (#541).
DOTNET_GENERATED_CODE = ("check", "skip")
# Whether ForePass reports the findings of a rule whose authors made it Hidden, an editor's hint that a build never
# shows: "report", the default, as notes, or "drop". The user chose on 1 January 2027 that such rules run (#546).
HIDDEN_RULES = ("report", "drop")
# Whether ForePass reports the findings of a style or naming rule, which is taste: "drop", the default, or "report".
# The user chose on 1 January 2027 that taste rules stay off by default (#546).
TASTE_RULES = ("drop", "report")
_SPOTBUGS_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,99}")
# An Error Prone check name, such as "ReturnValueIgnored", and a Java package name, such as "org.example".
_ERRORPRONE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,99}")
# An Infer issue type, such as THREAD_SAFETY_VIOLATION.
_INFER_ISSUE_TYPE = re.compile(r"[A-Z][A-Z0-9_]{0,99}")
_JAVA_PACKAGE = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,30}")
PMD_CLOSE_RESOURCE_TYPES = (
    "java.lang.AutoCloseable",
    "java.sql.Connection",
    "java.sql.Statement",
    "java.sql.ResultSet",
)
# A method pattern in PMD's InvocationMatcher syntax: a type or "_", "#", a method name or "_", and the parameters.
# PMD reads the property as a list separated by commas, so a pattern names one parameter, or "_*" for any.
_PMD_METHOD_PATTERN = re.compile(
    r"(?:_|[A-Za-z_$][A-Za-z0-9_$]{0,99}(?:\.[A-Za-z_$][A-Za-z0-9_$]{0,99}){0,30})"
    r"#(?:_|[A-Za-z_$][A-Za-z0-9_$]{0,99})"
    r"\((?:|_\*|_|[A-Za-z_$][A-Za-z0-9_$.]{0,300}(?:\[\])?)\)"
)
_JAVA_TYPE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,99}(?:\.[A-Za-z_$][A-Za-z0-9_$]{0,99}){0,30}")
_PMD_EXTRA_RULE = re.compile(r"(?P<category>[a-z]+)(?:/(?P<rule>[A-Z][A-Za-z0-9]{0,99}))?")
# A Velocity escaping method: a context name and a method name, such as "esc.html".
_VELOCITY_ESCAPER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}\.[A-Za-z_][A-Za-z0-9_]{0,99}")

# An image reference: a name with an optional tag and an optional digest.
# The file where a target's own Java build command writes each module's classpath, in the module folder.
DEFAULT_CLASSPATH_FILE = "forepass-classpath.txt"

_IMAGE_REFERENCE = re.compile(r"[a-z0-9][A-Za-z0-9._/:-]{0,254}(@sha256:[0-9a-f]{64})?")

# The longest pattern that the setting `exclude_patterns` accepts.
_MAX_PATTERN_LENGTH = 1024

# The name of the per-target file at the target root, and of each per-folder file.
CONFIG_FILE_NAME = "forepass.toml"


class Layer(Enum):
    """A configuration layer, from the widest default to the narrowest scope."""

    GLOBAL = "global"
    TARGET = "per-target"
    FOLDER = "per-folder"


class SettingKind(Enum):
    """How a setting is governed by the permission rule."""

    NEUTRAL = auto()
    PERMISSION = auto()
    LIMIT = auto()
    # A setting of a command with no target, such as `forepass tools check`, which only the global file may set.
    GLOBAL = auto()


class MergeStrategy(Enum):
    """How a setting's value from a later layer combines with an earlier one."""

    REPLACE = auto()
    APPEND = auto()
    CEILING = auto()
    FLOOR = auto()


@dataclass(frozen=True)
class SettingSpec:
    """The classification of one setting: its kind and its merge strategy."""

    kind: SettingKind
    strategy: MergeStrategy


# The single source of truth for every known setting. A new setting is added
# here with its kind and strategy, and the merge then governs it automatically.
_SETTINGS: dict[str, SettingSpec] = {
    # Neutral settings grant no access.
    "output_folder": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "baseline_store": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "container_runtime": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "paths": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "suppressions": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "exclude_paths": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "exclude_patterns": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "scan_ignored_files": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "sql_dialect": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "postgres_image": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The template settings describe the target's templates, so the lists join.
    "template_files": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "template_tags": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    # Corrections of the detected language or kind of files (#305). They describe the target, so the lists join.
    "file_kinds": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "template_filters": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "template_tests": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    # The Java properties settings describe the target's message bundles and Keycloak themes.
    "message_format_files": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "keycloak_themes": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    # The FreeMarker setting names the target's sanitizer functions, so the lists join.
    "freemarker_sanitizers": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    # The output format that the FreeMarker parse uses for a .ftl file outside a Keycloak theme.
    "freemarker_output_format": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The Velocity settings name the target's own macros and escapers, and its HTML templates, so the lists join.
    "velocity_macros": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "velocity_escapers": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "velocity_html_templates": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "velocity_block_directives": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "pmd_extra_rules": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "pmd_close_resource_types": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "pmd_close_resource_allowed_methods": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "spotbugs_skip": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "spotbugs_threshold": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "spotbugs_effort": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "errorprone_skip": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    "nullaway_annotated_packages": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "errorprone_suppressions": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "dependency_check_level": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # Infer runs by default, and `infer = false` skips it (#459).
    "infer": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # Whether plpgsql_check and the Java build run. false is the user's written choice to leave them off (#518).
    "plpgsql_check": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "java_build": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "template_accessibility": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "infer_skip": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    # The line coverage limit of the JaCoCo import, row T10-04, a taste check that is off until a limit is set (#460).
    "coverage_minimum": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # More JaCoCo XML reports, as paths relative to the target root (#460).
    "jacoco_reports": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    # The PIT settings of `forepass mutate` (#460): whether a line that no test runs is a finding, the test threads,
    # the time limit of each module, and the default slice of modules and classes.
    "pit_no_coverage": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # Whether PIT mutates the classes of Kotlin, Scala, and the other languages that it does not support (#483).
    "pit_other_languages": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "pit_threads": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "pit_timeout_minutes": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "mutate_modules": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "mutate_classes": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The Jazzer settings of `forepass fuzz` (#461): the time of each fuzz test, the limits of one input, and the
    # default slice of modules and classes.
    "fuzz_minutes": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "fuzz_input_seconds": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "fuzz_memory_mb": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "fuzz_modules": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "fuzz_classes": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    "velocity_substituted_templates": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.APPEND),
    # Whether PIT runs the target's tests in ForePass's test VM, where a test may start its own containers (#466).
    # It is off by default. It gives the target's tests a container engine, so only the per-target file may set it,
    # as the user chose on 26 December 2026. The grant `[network] testcontainers = "pull"` lets the VM download
    # their images.
    "test_vm": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    # The target's tenancy model, per the taxonomy's section "Tenancy model": model = "column" with the column that
    # holds the tenant, or "schema", "database", or "none". The tenant checks, such as T03-07, run only for the
    # model "column" (#473).
    "tenancy": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The target's architecture, for the rows of category 7 (#474): named components, each with the packages of each
    # language, then the layers and the forbidden dependencies between components. The user chose the components
    # and the strict layers on 27 December 2026.
    "architecture": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The Maven setting says whether the Maven build check reads the test fixtures of the standard layout.
    "maven_test_fixtures": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The Dependabot setting says whether the Dependabot coverage check reports manifests in test fixture folders.
    "dependabot_test_fixtures": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # How the Dependabot coverage check reports an ecosystem whose entries watch only a small share of its folders.
    "dependabot_thin_coverage": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The settings of `forepass tools check` (#488), which has no target, so only the global file may set them. The
    # user chose on 28 December 2026 that the command contacts no service unless tools_check_network = true, and
    # that github_login chooses how it calls GitHub: "token", "current", or "none".
    "tools_check_network": SettingSpec(SettingKind.GLOBAL, MergeStrategy.REPLACE),
    "github_login": SettingSpec(SettingKind.GLOBAL, MergeStrategy.REPLACE),
    # Whether tools check also searches NVD by each part's CPE, which the user chose on 28 December 2026 as a setting
    # that is off by default (#491).
    "tools_check_nvd_cpe": SettingSpec(SettingKind.GLOBAL, MergeStrategy.REPLACE),
    "tools_reviewed_lapse_on_release": SettingSpec(SettingKind.GLOBAL, MergeStrategy.REPLACE),
    "tools_check_inactive_days": SettingSpec(SettingKind.GLOBAL, MergeStrategy.REPLACE),
    # Whether an inactive repository with no notice of deprecation is listed or is an item, which the user chose on
    # 29 December 2026: no push can mean that a tool is complete (#502).
    "tools_check_inactive": SettingSpec(SettingKind.GLOBAL, MergeStrategy.REPLACE),
    # Permission settings grant access and belong to the per-target file only.
    "profiles": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    "network": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    "providers": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    "install_consent": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    "test_tenants": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    # The schema settings let plpgsql_check run the target's SQL, and a
    # command, in its container. How to build a schema is specific to one
    # repository, so only the per-target file may set them.
    "sql_schema_order": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    "sql_schema_command": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    # The Java build settings run the target's own build command, in an image that the user names, per decision
    # D42. The command runs the target's code, so only the per-target file may set them.
    "java_build_command": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    "java_build_image": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
    # The name of the file, in each module folder, where the target's build command writes the module's classpath.
    "java_build_classpath": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The Maven profiles that ForePass's own Java build turns on. Unset, it turns on each profile that adds modules.
    "java_build_profiles": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # Whether ForePass's own Java build keeps the target's `.mvn` configuration files in its copy.
    "java_build_maven_config": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # Whether ForePass's own Java build skips the plugins that change no class file, such as source formatters.
    "java_build_skip_plugins": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # The Gradle release that ForePass's own Gradle build runs with. Unset, it is the release of the target's wrapper.
    "java_build_gradle_version": SettingSpec(SettingKind.NEUTRAL, MergeStrategy.REPLACE),
    # Limits are caps or floors. The target decides its own budget, its inline
    # suppression mode, and its note categories, so the per-target file
    # replaces a global value. The seven-day rule protects the machine that
    # runs the tools, so a floor tightens by requiring more days and no target
    # can lower it. A ceiling tightens by going down.
    "budget": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    "request_rate": SettingSpec(SettingKind.LIMIT, MergeStrategy.CEILING),
    "min_tool_age_days": SettingSpec(SettingKind.LIMIT, MergeStrategy.FLOOR),
    "inline_suppressions": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    "note_categories": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    "compose_hardening": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    # Whether a check that waits for a setting gives exit status 4. The target decides, as for inline suppressions.
    "unconfigured_checks": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    # Whether TruffleHog's word lists hide an unverified finding. The target decides, as for inline suppressions.
    "trufflehog_word_filter": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    "hidden_rules": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    "taste_rules": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    # Whether the .NET analyzers check code that a marker calls generated. The target decides, as for inline
    # suppressions.
    "dotnet_generated_code": SettingSpec(SettingKind.LIMIT, MergeStrategy.REPLACE),
    # The C# files that the .NET runner builds as file-based programs, beside each file with a #! line or a #:
    # directive. The paths name files of one target, and a path that a target lacks stops the runner, so only the
    # per-target file may set it (#548).
    "dotnet_file_programs": SettingSpec(SettingKind.PERMISSION, MergeStrategy.REPLACE),
}

# No command reads these settings yet. A run names each one that a file sets,
# so a value with no effect is never silent. A setting leaves this list when
# the first command reads it.
_NOT_READ_YET: frozenset[str] = frozenset(
    {
        "profiles",
        "providers",
        "install_consent",
        "test_tenants",
        "budget",
        "request_rate",
    }
)

# A per-folder file may narrow only these neutral settings. Each names paths,
# which the loader makes relative to the target root.
_FOLDER_ALLOWED: frozenset[str] = frozenset({"suppressions", "exclude_paths"})


# The tenancy models of the taxonomy's section "Tenancy model" (#473).
_TENANCY_MODELS = ("column", "schema", "database", "none")
_TENANT_COLUMN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# A component name, and a Java package pattern: a package, such as "com.example.web", or a package and each package
# below it, with two dots at the end, such as "com.example.web..".
_COMPONENT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
_JAVA_PACKAGE_PATTERN = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\.\.)?$")
_ARCHITECTURE_KEYS = ("components", "layers", "layers_skip", "forbidden")


@dataclass(frozen=True)
class Tenancy:
    """The target's tenancy model.

    Attributes:
        model: "column", "schema", "database", or "none".
        column: The column or metadata key that holds the tenant, for the model "column", or None.
        outlier_share: The share of the searches in view that must filter on the column before the tenant check
            calls each other search an outlier. The default 0.5 needs more than half.
    """

    model: str
    column: str | None = None
    outlier_share: float = 0.5


@dataclass(frozen=True)
class Component:
    """One component of the target's architecture.

    Attributes:
        name: The component's name, such as "web".
        java: The Java package patterns of the component, such as "com.example.web..".
    """

    name: str
    java: tuple[str, ...]


@dataclass(frozen=True)
class ForbiddenDependency:
    """A dependency that the design forbids: no class of one component may use a class of the others.

    Attributes:
        origin: The name of the component that may not use the others.
        targets: The names of the components that it may not use.
    """

    origin: str
    targets: tuple[str, ...]


@dataclass(frozen=True)
class Architecture:
    """The target's architecture, from the section `[architecture]`.

    Attributes:
        components: The named components, in file order.
        layers: The names of the layered components, from the top layer down, or () for none.
        layers_skip: Whether a layer may use any layer below it. The default false lets a layer use only the layer
            right below it, as the user chose on 27 December 2026.
        forbidden: The forbidden dependencies.
    """

    components: tuple[Component, ...]
    layers: tuple[str, ...] = ()
    layers_skip: bool = False
    forbidden: tuple[ForbiddenDependency, ...] = ()


@dataclass(frozen=True)
class Configuration:
    """The merged, effective configuration for one run.

    The merged mapping holds only the values that a layer set. Each accessor
    applies the default when a value is absent, so a default never leaks into
    the merged mapping that a caller might read directly.
    """

    raw: Mapping[str, object]
    # The file of each suppression entry, in the order of the merged list: a global path, or a path relative to the
    # target root. Empty when the configuration did not come from files (#505).
    suppression_sources: tuple[str, ...] = ()
    # The environment that the run reads, or None for the process's own. A test passes its own.
    environ: Mapping[str, str] | None = None

    def output_folder(self) -> str | None:
        """Returns the configured output folder, relative to the target root, or None when unset.

        Raises:
            ForePassError: If the value is not a relative path inside the target.
        """
        value = self.raw.get("output_folder")
        return None if value is None else _relative_prefix("output_folder", _one_path("output_folder", value))

    def baseline_store(self) -> baseline_location.Location | None:
        """Returns where the baseline lives when --baseline names none, or None for the output folder's history (#527).

        Raises:
            ForePassError: If the value is not a location that baseline_location can parse.
        """
        value = self.raw.get("baseline_store")
        return None if value is None else baseline_location.parse(value, "The setting baseline_store")

    def unread_settings(self) -> tuple[str, ...]:
        """Returns each setting that a file sets and that no command reads yet."""
        return tuple(sorted(key for key in self.raw if key in _NOT_READ_YET))

    def budget(self) -> float:
        """Returns the AI exploration budget, or the default when unset."""
        value = self.raw.get("budget")
        return float(value) if isinstance(value, (int, float)) else DEFAULT_BUDGET

    def min_tool_age_days(self) -> int:
        """Returns the minimum tool age in days, or the default when unset."""
        value = self.raw.get("min_tool_age_days")
        return int(value) if isinstance(value, int) else DEFAULT_MIN_TOOL_AGE_DAYS

    def inline_suppressions(self) -> str:
        """Returns the inline suppression mode, or "always" when unset."""
        value = self.raw.get("inline_suppressions")
        return value if value in INLINE_SUPPRESSION_MODES else DEFAULT_INLINE_SUPPRESSIONS

    def note_categories(self) -> frozenset[str]:
        """Returns the categories whose findings are notes, per decision D33.

        Raises:
            ForePassError: If the value names a category other than 6 or 8.
        """
        value = self.raw.get("note_categories")
        if value is None:
            return frozenset(NOTE_CATEGORY_CHOICES)
        return frozenset(_as_note_categories("note_categories", value))

    def suppressions(self) -> list:
        """Returns the suppression list, or an empty list when unset.

        Raises:
            ForePassError: If an entry has a field that is not a suppression field, or a value of the wrong type
                (#507). An entry that ForePass read wrongly could hide more than the user meant.
        """
        value = self.raw.get("suppressions", [])
        if not isinstance(value, list):
            raise ForePassError("The setting 'suppressions' expects a list of tables, such as [[suppressions]].")
        for number, entry in enumerate(value, start=1):
            _check_suppression(number, entry)
        return list(value)

    def exclude_paths(self) -> tuple[str, ...]:
        """Returns the excluded path prefixes, relative to the target root.

        Each entry is a folder or a file, such as "generated/". A leading "./"
        and a trailing "/" are dropped.

        Raises:
            ForePassError: If an entry is not a path inside the target, or is a glob.
        """
        value = self.raw.get("exclude_paths")
        if value is None:
            return ()
        return tuple(_relative_prefix("exclude_paths", item) for item in _as_list("exclude_paths", value))

    def paths(self) -> tuple[str, ...]:
        """Returns the folders and files of the slice that `forepass code` checks, or none for the whole target.

        Each entry is relative to the target root, such as "services/billing/". A leading "./" and a trailing "/"
        are dropped. The option `--path` replaces the setting for one run (#469).

        Raises:
            ForePassError: If an entry is not a path inside the target, or is a glob.
        """
        value = self.raw.get("paths")
        if value is None:
            return ()
        return tuple(sorted({_relative_prefix("paths", item) for item in _as_list("paths", value)}))

    def exclude_patterns(self) -> tuple[str, ...]:
        """Returns the excluded path patterns, in the syntax of a `.gitignore` file.

        Each pattern is relative to the target root, as in the root
        `.forepassignore` file. A pattern that starts with "!" includes a path
        again that an earlier pattern excludes.

        Raises:
            ForePassError: If an entry is not a one-line string of at most 1024 characters.
        """
        value = self.raw.get("exclude_patterns")
        if value is None:
            return ()
        patterns = []
        for item in _as_list("exclude_patterns", value):
            if not isinstance(item, str) or not item.strip() or len(item) > _MAX_PATTERN_LENGTH:
                raise ForePassError(
                    "The setting 'exclude_patterns' expects a list of patterns in the syntax of .gitignore,"
                    ' such as "*.generated.ts", each at most 1024 characters.'
                )
            if any(mark in item for mark in ("\n", "\r", "\0")):
                raise ForePassError(
                    f"The exclude_patterns entry {item!r} holds a line break or a null character."
                    " Give one pattern per entry."
                )
            patterns.append(item.strip())
        return tuple(patterns)

    def scan_ignored_files(self) -> bool:
        """Returns whether the run scans the files that git ignores. The default is false.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("scan_ignored_files", False)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'scan_ignored_files' expects true or false.")
        return value

    def maven_test_fixtures(self) -> bool:
        """Returns whether the Maven build check reads the Maven files in `src/test` and `src/it`.

        Maven's standard layout keeps test fixtures there. The default is false.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("maven_test_fixtures", False)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'maven_test_fixtures' expects true or false.")
        return value

    def dependabot_test_fixtures(self) -> bool:
        """Returns whether the Dependabot coverage check reports the manifests in test fixture folders.

        The folders are those named `fixtures`, `__fixtures__`, `test-fixtures`, `testdata`, or `snippets`, and the
        test source sets of Maven and Gradle, such as `src/test`, `src/it`, and `src/integTest`. The default is false.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("dependabot_test_fixtures", False)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'dependabot_test_fixtures' expects true or false.")
        return value

    def dependabot_thin_coverage(self) -> str:
        """Returns how the Dependabot coverage check reports a thinly watched ecosystem: "note" or "each".

        "note", the default, reports one note for an ecosystem whose entries watch under a quarter of its folders,
        with at least 20 folders unwatched. "each" reports each unwatched folder.

        Raises:
            ForePassError: If the value is neither.
        """
        return _as_thin_coverage("dependabot_thin_coverage", self.raw.get("dependabot_thin_coverage", "note"))

    def sql_dialect(self) -> str:
        """Returns the SQL dialect for a folder whose SQLFluff settings name none. The default is "postgres".

        Raises:
            ForePassError: If the value is not a string.
        """
        value = self.raw.get("sql_dialect", "postgres")
        if not isinstance(value, str) or not value.strip():
            raise ForePassError(
                "The setting 'sql_dialect' expects the name of a SQLFluff dialect, such as \"postgres\"."
            )
        return value.strip().lower()

    def compose_hardening(self) -> str:
        """Returns how KICS reports a Compose setting that is absent: "advice", the default, or "required".

        Raises:
            ForePassError: If the value is neither.
        """
        return _as_compose_hardening("compose_hardening", self.raw.get("compose_hardening", "advice"))

    def template_files(self) -> tuple[tuple[str, str], ...]:
        """Returns the extra template files, as (glob, engine) pairs, relative to the target root.

        A file whose extension names no engine, such as a Flask template in
        `templates/*.html`, needs an entry. In a glob, `*` matches within one
        folder and `**` matches any number of folders.

        Raises:
            ForePassError: If an entry is not a table with a glob and a known engine.
        """
        value = self.raw.get("template_files")
        if value is None:
            return ()
        pairs = []
        for item in _as_list("template_files", value):
            glob = item.get("glob") if isinstance(item, dict) else None
            engine = item.get("engine") if isinstance(item, dict) else None
            if (
                not isinstance(item, dict)
                or set(item) != {"glob", "engine"}
                or not isinstance(glob, str)
                or not glob.strip()
                or len(glob) > _MAX_PATTERN_LENGTH
                or any(mark in glob for mark in ("\n", "\r", "\0"))
                or glob.strip().startswith("/")
                or ".." in glob.split("/")
                or engine not in TEMPLATE_ENGINES
            ):
                raise ForePassError(
                    "Each template_files entry is a table with a glob relative to the target root and an engine,"
                    ' such as { glob = "templates/**/*.html", engine = "jinja" }. The engines are '
                    + ", ".join(TEMPLATE_ENGINES)
                    + "."
                )
            pairs.append((glob.strip(), str(engine)))
        return tuple(pairs)

    def template_tags(self) -> frozenset[str]:
        """Returns the template tags that the target's application adds, such as an Eleventy shortcode."""
        return self._template_names("template_tags")

    def template_filters(self) -> frozenset[str]:
        """Returns the template filters that the target's application adds."""
        return self._template_names("template_filters")

    def template_tests(self) -> frozenset[str]:
        """Returns the Jinja tests, used after `is`, that the target's application adds."""
        return self._template_names("template_tests")

    def _template_names(self, key: str) -> frozenset[str]:
        """Returns a list of template names, or raises a literate error."""
        value = self.raw.get(key)
        if value is None:
            return frozenset()
        names = _as_list(key, value)
        for name in names:
            if not isinstance(name, str) or not _TEMPLATE_NAME.match(name):
                raise ForePassError(
                    f"The setting '{key}' expects a list of names, each a letter or an underscore and then"
                    f" letters, digits, or underscores, such as \"readableDate\". It got {name!r}."
                )
        return frozenset(names)

    def message_format_files(self) -> tuple[str, ...]:
        """Returns the globs of the properties files that `MessageFormat` reads, besides Keycloak theme bundles.

        In a glob, `*` matches within one folder and `**` matches any number of folders.

        Raises:
            ForePassError: If an entry is not a glob relative to the target root.
        """
        value = self.raw.get("message_format_files")
        if value is None:
            return ()
        globs = []
        for glob in _as_list("message_format_files", value):
            if (
                not isinstance(glob, str)
                or not glob.strip()
                or len(glob) > _MAX_PATTERN_LENGTH
                or any(mark in glob for mark in ("\n", "\r", "\0"))
                or glob.strip().startswith("/")
                or ".." in glob.split("/")
            ):
                raise ForePassError(
                    "The setting 'message_format_files' expects a list of globs relative to the target root,"
                    f' such as "src/main/resources/i18n/*.properties". It got {glob!r}.'
                )
            globs.append(glob.strip())
        return tuple(globs)

    def keycloak_themes(self) -> frozenset[str]:
        """Returns the Keycloak theme names that come from outside the target, such as from another jar."""
        value = self.raw.get("keycloak_themes")
        if value is None:
            return frozenset()
        names = _as_list("keycloak_themes", value)
        for name in names:
            if not isinstance(name, str) or not _THEME_NAME.match(name):
                raise ForePassError(
                    "The setting 'keycloak_themes' expects a list of theme names, each letters, digits, dots,"
                    f' hyphens, or underscores, such as "acme.v2". It got {name!r}.'
                )
        return frozenset(names)

    def freemarker_sanitizers(self) -> frozenset[str]:
        """Returns the FreeMarker functions, besides kcSanitize, whose result may pass to `?no_esc`."""
        value = self.raw.get("freemarker_sanitizers")
        if value is None:
            return frozenset()
        names = _as_list("freemarker_sanitizers", value)
        for name in names:
            if not isinstance(name, str) or not _FREEMARKER_NAME.fullmatch(name):
                raise ForePassError(
                    "The setting 'freemarker_sanitizers' expects a list of FreeMarker function names, such as"
                    f' "sanitizeHtml". It got {name!r}.'
                )
        return frozenset(names)

    def freemarker_output_format(self) -> str:
        """Returns the output format of the FreeMarker parse for a `.ftl` file outside a Keycloak theme.

        "auto", the default, parses with FreeMarker's own default format, "undefined", and then as HTML. A template
        that parses only as HTML uses a markup built-in, such as `?no_esc`, so its application sets a markup format.
        A FreeMarker format name, such as "HTML" or "XML", names the application's format.

        Raises:
            ForePassError: If the value is neither "auto" nor a format name that the parse knows.
        """
        return _as_freemarker_format("freemarker_output_format", self.raw.get("freemarker_output_format", "auto"))

    def velocity_macros(self) -> frozenset[str]:
        """Returns the Velocity macros and directives that come from outside the target, such as from a jar."""
        value = self.raw.get("velocity_macros")
        if value is None:
            return frozenset()
        names = _as_list("velocity_macros", value)
        for name in names:
            if not isinstance(name, str) or not _VELOCITY_NAME.fullmatch(name):
                raise ForePassError(
                    "The setting 'velocity_macros' expects a list of macro or directive names, such as"
                    ' "springMessage". Each starts with a letter or an underscore, then letters, digits, or'
                    f" underscores. It got {name!r}."
                )
        return frozenset(names)

    def velocity_escapers(self) -> frozenset[str]:
        """Returns the Velocity methods, besides `esc.html` and `esc.xml`, whose result is escaped for HTML."""
        value = self.raw.get("velocity_escapers")
        if value is None:
            return frozenset()
        names = _as_list("velocity_escapers", value)
        for name in names:
            if not isinstance(name, str) or not _VELOCITY_ESCAPER.fullmatch(name):
                raise ForePassError(
                    "The setting 'velocity_escapers' expects a list of methods, each a context name, a dot, and a"
                    f' method name, such as "html.escape". It got {name!r}.'
                )
        return frozenset(names)

    def pmd_extra_rules(self) -> tuple[str, ...]:
        """Returns the PMD rules and categories that the PMD runner adds to its default rules.

        Each entry is a PMD Java category, such as "performance", or one rule of it, such as
        "bestpractices/SystemPrintln". The list is empty by default.

        Raises:
            ForePassError: If an entry names no PMD Java category, or is not a category and a rule name.
        """
        value = self.raw.get("pmd_extra_rules")
        if value is None:
            return ()
        entries = []
        for entry in _as_list("pmd_extra_rules", value):
            match = _PMD_EXTRA_RULE.fullmatch(entry) if isinstance(entry, str) else None
            if match is None or match.group("category") not in PMD_JAVA_CATEGORIES:
                raise ForePassError(
                    "The setting 'pmd_extra_rules' expects a list of PMD Java categories and rules, such as"
                    ' "performance" or "bestpractices/SystemPrintln". A rule is a category, a slash, and a rule name.'
                    f" The"
                    f" categories are {', '.join(PMD_JAVA_CATEGORIES)}. It got {entry!r}."
                )
            entries.append(entry)
        return tuple(dict.fromkeys(entries))

    def pmd_close_resource_types(self) -> tuple[str, ...]:
        """Returns the types that PMD's CloseResource rule checks, as fully qualified Java names.

        The default is PMD's own: `java.lang.AutoCloseable` and the JDBC `Connection`, `Statement`, and
        `ResultSet`. A list in the setting replaces it.

        Raises:
            ForePassError: If the list is empty, or an entry is not a Java type name.
        """
        value = self.raw.get("pmd_close_resource_types")
        if value is None:
            return PMD_CLOSE_RESOURCE_TYPES
        entries = _as_list("pmd_close_resource_types", value)
        if not entries or any(not isinstance(item, str) or _JAVA_TYPE.fullmatch(item) is None for item in entries):
            raise ForePassError(
                "The setting 'pmd_close_resource_types' expects a list of fully qualified Java type names, such as"
                f' ["java.io.Closeable", "jakarta.ws.rs.client.Client"]. It got {value!r}.'
            )
        return tuple(dict.fromkeys(entries))

    def pmd_close_resource_allowed_methods(self) -> tuple[str, ...]:
        """Returns the methods whose result PMD's CloseResource rule does not report, beyond ForePass's own list.

        Each entry is a pattern in PMD's InvocationMatcher syntax, such as "org.example.Pool#borrow()". The method
        returns an object that something else owns and closes. The list is empty by default.

        Raises:
            ForePassError: If an entry is not a method pattern with at most one named parameter.
        """
        value = self.raw.get("pmd_close_resource_allowed_methods")
        if value is None:
            return ()
        entries = _as_list("pmd_close_resource_allowed_methods", value)
        if any(not isinstance(item, str) or _PMD_METHOD_PATTERN.fullmatch(item) is None for item in entries):
            raise ForePassError(
                "The setting 'pmd_close_resource_allowed_methods' expects a list of method patterns, such as"
                ' ["org.example.Pool#borrow()", "org.example.Context#resource(_*)"]. A pattern names one parameter'
                f" type, or _ for one parameter of any type, or _* for any parameters. It got {value!r}."
            )
        return tuple(dict.fromkeys(entries))

    def spotbugs_skip(self) -> tuple[str, ...]:
        """Returns the SpotBugs categories and bug patterns that the SpotBugs runner leaves out.

        Each entry is a SpotBugs category, such as "MALICIOUS_CODE", or a bug pattern, such as "EI_EXPOSE_REP". The
        list is empty by default, so SpotBugs reports each pattern that it turns on by default.

        Raises:
            ForePassError: If an entry is not a name in capitals, digits, and underscores.
        """
        value = self.raw.get("spotbugs_skip")
        if value is None:
            return ()
        entries = _as_list("spotbugs_skip", value)
        if any(not isinstance(item, str) or _SPOTBUGS_NAME.fullmatch(item) is None for item in entries):
            raise ForePassError(
                "The setting 'spotbugs_skip' expects a list of SpotBugs categories or bug patterns, such as"
                f' ["MALICIOUS_CODE", "CT_CONSTRUCTOR_THROW"]. The categories are'
                f" {', '.join(SPOTBUGS_CATEGORY_NAMES)}. It got {value!r}."
            )
        return tuple(dict.fromkeys(entries))

    def spotbugs_threshold(self) -> str:
        """Returns SpotBugs' confidence threshold: "medium", SpotBugs' default, or "high" or "low".

        Raises:
            ForePassError: If the value is not one of them.
        """
        return _as_choice("spotbugs_threshold", self.raw.get("spotbugs_threshold", "medium"), SPOTBUGS_THRESHOLDS)

    def spotbugs_effort(self) -> str:
        """Returns SpotBugs' analysis effort: "default", SpotBugs' own, or "min" or "max".

        Raises:
            ForePassError: If the value is not one of them.
        """
        return _as_choice("spotbugs_effort", self.raw.get("spotbugs_effort", "default"), SPOTBUGS_EFFORTS)

    def errorprone_suppressions(self) -> str:
        """Returns where the suppression finder counts the values that only the Error Prone pass honors.

        "honored", the default, counts them in the main code of the modules that the Java build compiled, which the
        pass reads. "everywhere" counts them in every Java file.

        Raises:
            ForePassError: If the value is not one of them.
        """
        return _as_choice(
            "errorprone_suppressions", self.raw.get("errorprone_suppressions", "honored"), ERRORPRONE_SUPPRESSION_SCOPES
        )

    def dependency_check_level(self) -> str:
        """Returns how a Dependency-Check finding gets its level.

        "kev", the default that the user chose on 24 December 2026, makes a finding a warning, unless the CISA catalog
        lists its CVE as exploited. Dependency-Check's CPE matching gives each jar of a product family the CVEs of
        the whole family, so most of its findings are noise. "score" also makes a CVSS score of 7.0 or more an error,
        as for osv-scanner.

        Raises:
            ForePassError: If the value is not one of them.
        """
        return _as_choice(
            "dependency_check_level", self.raw.get("dependency_check_level", "kev"), DEPENDENCY_CHECK_LEVELS
        )

    def errorprone_skip(self) -> tuple[str, ...]:
        """Returns the Error Prone checks that the Error Prone runner turns off, such as "MissingSummary".

        The list is empty by default, so Error Prone runs each check that it turns on by default. The name
        "NullAway" turns NullAway off, and "deprecation" turns off javac's deprecation warnings.

        Raises:
            ForePassError: If an entry is not a check name.
        """
        value = self.raw.get("errorprone_skip")
        if value is None:
            return ()
        entries = _as_list("errorprone_skip", value)
        if any(not isinstance(item, str) or _ERRORPRONE_NAME.fullmatch(item) is None for item in entries):
            raise ForePassError(
                "The setting 'errorprone_skip' expects a list of Error Prone check names, such as"
                f' ["MissingSummary", "NullAway"]. It got {value!r}.'
            )
        return tuple(dict.fromkeys(entries))

    def infer(self) -> bool:
        """Returns whether the Infer runner runs. The default is true. The user decided on 22 December 2026 that
        turning Infer off is the user's choice, through `infer = false`.

        Raises:
            ForePassError: If the value is not a boolean.
        """
        value = self.raw.get("infer", True)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'infer' expects true or false.")
        return value

    def plpgsql_check(self) -> bool:
        """Returns whether plpgsql_check runs. The default is true. `plpgsql_check = false` leaves it off by the
        user's choice, so its skip gives no exit status 4 (#518).

        Raises:
            ForePassError: If the value is not a boolean.
        """
        return self._flag("plpgsql_check")

    def java_build(self) -> bool:
        """Returns whether ForePass builds the Java code. The default is true. `java_build = false` leaves the build,
        and each tool that reads class files, off by the user's choice, so the skip gives no exit status 4 (#518).

        Raises:
            ForePassError: If the value is not a boolean.
        """
        return self._flag("java_build")

    def _flag(self, key: str) -> bool:
        """Returns a setting that is true or false, true by default."""
        value = self.raw.get(key, True)
        if not isinstance(value, bool):
            raise ForePassError(f"The setting '{key}' expects true or false.")
        return value

    def template_accessibility(self) -> bool:
        """Returns whether the FreeMarker and Velocity template checks run their accessibility checks.

        The default is true. The user decided on 23 December 2026 that the checks run by default, and that turning
        them off is the user's choice, through `template_accessibility = false`.

        Raises:
            ForePassError: If the value is not a boolean.
        """
        value = self.raw.get("template_accessibility", True)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'template_accessibility' expects true or false.")
        return value

    def infer_skip(self) -> tuple[str, ...]:
        """Returns the Infer issue types that the Infer runner turns off, such as "THREAD_SAFETY_VIOLATION".

        The list is empty by default, so Infer reports each issue type that it turns on by default.

        Raises:
            ForePassError: If an entry is not an issue type name.
        """
        value = self.raw.get("infer_skip")
        if value is None:
            return ()
        entries = _as_list("infer_skip", value)
        if any(not isinstance(item, str) or _INFER_ISSUE_TYPE.fullmatch(item) is None for item in entries):
            raise ForePassError(
                "The setting 'infer_skip' expects a list of Infer issue types, such as"
                f' ["THREAD_SAFETY_VIOLATION"]. It got {value!r}.'
            )
        return tuple(dict.fromkeys(entries))

    def coverage_minimum(self) -> float | None:
        """Returns the line coverage limit in percent, or None when unset.

        Row T10-04 is a taste check, so the JaCoCo import reports a finding only when this limit is set. The user
        decided this on 22 December 2026.

        Raises:
            ForePassError: If the value is not a number from 0 to 100.
        """
        value = self.raw.get("coverage_minimum")
        if value is None:
            return None
        number = _as_number("coverage_minimum", value)
        if not 0 <= number <= 100:
            raise ForePassError(f"The setting 'coverage_minimum' expects a percentage from 0 to 100. It got {value!r}.")
        return float(number)

    def jacoco_reports(self) -> tuple[str, ...]:
        """Returns the JaCoCo XML reports that the JaCoCo import reads besides the ones that it finds.

        Each entry is a path relative to the target root, such as "coverage/jacoco.xml".

        Raises:
            ForePassError: If an entry is not a relative path inside the target.
        """
        value = self.raw.get("jacoco_reports")
        if value is None:
            return ()
        entries = _as_list("jacoco_reports", value)
        for item in entries:
            if not isinstance(item, str) or not item.strip() or item.startswith("/") or ".." in item.split("/"):
                raise ForePassError(
                    "The setting 'jacoco_reports' expects paths relative to the target root, such as"
                    f' ["coverage/jacoco.xml"]. It got {value!r}.'
                )
        return tuple(dict.fromkeys(item.strip() for item in entries))

    def tools_check_network(self) -> bool:
        """Returns whether `forepass tools check` may contact the advisory and package services.

        It is false by default, as the user chose on 28 December 2026. The command then contacts no service.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("tools_check_network", False)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'tools_check_network' expects true or false.")
        return value

    def tools_check_nvd_cpe(self) -> bool:
        """Returns whether `forepass tools check` also searches NVD by the CPE of each part. It is false by default.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("tools_check_nvd_cpe", False)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'tools_check_nvd_cpe' expects true or false.")
        return value

    def tools_reviewed_lapse_on_release(self) -> bool:
        """Returns whether a review in tools.reviewed.toml stops applying when a release past the pin appears.

        A newer release may hold a fix that no source names yet, as PyYAML 6.0.5 did. It is true by default.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("tools_reviewed_lapse_on_release", True)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'tools_reviewed_lapse_on_release' expects true or false.")
        return value

    def tools_check_inactive_days(self) -> int:
        """Returns the days with no push after which `forepass tools check` reports a part's repository as inactive.

        It is 365 by default, as the user chose on 29 December 2026.

        Raises:
            ForePassError: If the value is not a whole number from 1 to 3650.
        """
        value = self.raw.get("tools_check_inactive_days", 365)
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 3650:
            raise ForePassError("The setting 'tools_check_inactive_days' expects a whole number of days from 1 to"
                                " 3650.")
        return value

    def tools_check_inactive(self) -> str:
        """Returns what `forepass tools check` does with an inactive repository that gives no notice: "list" or "item".

        "list", the default, lists it without setting the exit status, since no push can mean that a tool is
        complete, as the user said on 29 December 2026. A notice of deprecation is an item either way.

        Raises:
            ForePassError: If the value is neither.
        """
        value = self.raw.get("tools_check_inactive", "list")
        if value not in ("list", "item"):
            raise ForePassError("The setting 'tools_check_inactive' expects \"list\" or \"item\".")
        return str(value)

    def github_login(self) -> str:
        """Returns how `forepass tools check` calls GitHub: "token", "current", or "none".

        "token" reads the environment variable FOREPASS_GITHUB_TOKEN, and "current" uses the login of the GitHub
        CLI. "none" sends no token, and it is the default, since it uses no account of the user.

        Raises:
            ForePassError: If the value is none of the three.
        """
        value = self.raw.get("github_login", "none")
        if value not in ("token", "current", "none"):
            raise ForePassError("The setting 'github_login' expects \"token\", \"current\", or \"none\".")
        return str(value)

    def pit_other_languages(self) -> bool:
        """Returns whether PIT mutates the classes of a language other than Java, such as Kotlin or Scala.

        It is false by default (#483). PIT's FAQ says that its mutants of a language that it does not support are
        mostly junk. PIT's own filter FGROOVY skips Groovy classes in any case.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("pit_other_languages", False)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'pit_other_languages' expects true or false.")
        return value

    def pit_no_coverage(self) -> bool:
        """Returns whether a line with a mutant that no test runs is a PIT finding.

        It is true by default, as the user decided on 22 December 2026, so PIT reports each line that no test
        guards. `pit_no_coverage = false` keeps only the lines whose mutants survive a test that runs them.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("pit_no_coverage", True)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'pit_no_coverage' expects true or false.")
        return value

    def pit_threads(self) -> int:
        """Returns the number of test threads of PIT, by default half the host's processors.

        PIT counts a mutant whose tests run out of time as caught. On an overloaded host more tests run out of
        time, which hides weak tests, so the default leaves room. On jsoup, 18 threads on 18 processors gave six
        times the timeouts of 4 threads.

        Raises:
            ForePassError: If the value is not a whole number from 1 to 256.
        """
        value = self.raw.get("pit_threads")
        if value is None:
            return max(1, (os.cpu_count() or 1) // 2)
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 256:
            raise ForePassError(f"The setting 'pit_threads' expects a whole number from 1 to 256. It got {value!r}.")
        return value

    def pit_timeout_minutes(self) -> float:
        """Returns the time limit of PIT on one module, in minutes, 240 by default.

        A module that runs out of time keeps the classes that PIT finished, since PIT reports each class when it is
        done.

        Raises:
            ForePassError: If the value is not a number above 0.
        """
        value = self.raw.get("pit_timeout_minutes")
        if value is None:
            return 240.0
        number = _as_number("pit_timeout_minutes", value)
        if number <= 0:
            raise ForePassError(f"The setting 'pit_timeout_minutes' expects a number above 0. It got {value!r}.")
        return float(number)

    def mutate_modules(self) -> tuple[str, ...]:
        """Returns the module folders that `forepass mutate` runs PIT on by default, or () for every module.

        Each entry is a module folder relative to the target root, such as "core", or "." for the root module.

        Raises:
            ForePassError: If an entry is not a relative folder inside the target.
        """
        return _relative_folders("mutate_modules", self.raw.get("mutate_modules"))

    def mutate_classes(self) -> tuple[str, ...]:
        """Returns the PIT class patterns that `forepass mutate` mutates by default, or () for every class.

        Each entry is a PIT glob over class names, such as "org.example.parser.*".

        Raises:
            ForePassError: If an entry is not a class name glob.
        """
        return _class_globs("mutate_classes", self.raw.get("mutate_classes"))

    def test_vm(self) -> bool:
        """Returns whether PIT runs the target's tests in ForePass's test VM, false by default (#466).

        In the VM a test may start its own containers, such as with Testcontainers, on the VM's rootless Podman.
        `forepass init` creates the VM.

        Raises:
            ForePassError: If the value is not true or false.
        """
        value = self.raw.get("test_vm", False)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'test_vm' expects true or false.")
        return value

    def tenancy(self) -> "Tenancy | None":
        """Returns the target's tenancy model from the section `[tenancy]`, or None when the section is absent.

        The model "column" names the column, or the metadata key, that holds the tenant, such as "tenant_id".
        The key outlier_share sets how many searches must filter on it before the others are outliers.

        Raises:
            ForePassError: If the section, its model, or its column is not valid.
        """
        value = self.raw.get("tenancy")
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ForePassError('The setting \'tenancy\' expects a table, such as [tenancy] model = "column".')
        unknown = sorted(set(value) - {"model", "column", "outlier_share"})
        if unknown:
            raise ForePassError(
                f"The section [tenancy] has no key {unknown[0]!r}. Its keys are model, column, and outlier_share."
            )
        model = value.get("model")
        if model not in _TENANCY_MODELS:
            raise ForePassError(
                "The setting [tenancy] model expects one of " + ", ".join(f'"{name}"' for name in _TENANCY_MODELS) + "."
            )
        column = value.get("column")
        if model == "column":
            if not isinstance(column, str) or not _TENANT_COLUMN.match(column):
                raise ForePassError(
                    'The model "column" of [tenancy] needs a column, such as column = "tenant_id": a name of letters,'
                    " digits, and underscores."
                )
        elif column is not None:
            raise ForePassError(f'The model "{model}" of [tenancy] takes no column.')
        share = value.get("outlier_share", 0.5)
        if isinstance(share, bool) or not isinstance(share, (int, float)) or not 0 <= share < 1:
            raise ForePassError("The setting [tenancy] outlier_share expects a number from 0 up to, but not to, 1.")
        return Tenancy(model=model, column=column if model == "column" else None, outlier_share=float(share))

    def architecture(self) -> "Architecture | None":
        """Returns the target's architecture from the section `[architecture]`, or None when the section is absent.

        Raises:
            ForePassError: If the section, a component, a layer list, or a forbidden dependency is not valid.
        """
        value = self.raw.get("architecture")
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ForePassError(
                "The setting 'architecture' expects a table, with components such as [[architecture.components]]"
                ' name = "web", java = ["com.example.web.."].'
            )
        unknown = sorted(set(value) - set(_ARCHITECTURE_KEYS))
        if unknown:
            raise ForePassError(
                f"The section [architecture] has no key {unknown[0]!r}. Its keys are components, layers, layers_skip,"
                " and forbidden."
            )
        components = _components(value.get("components", []))
        names = {component.name for component in components}
        layers = _component_names("[architecture] layers", value.get("layers", []), names)
        if len(layers) == 1:
            raise ForePassError("The setting [architecture] layers expects two layers or more, from the top down.")
        skip = value.get("layers_skip", False)
        if not isinstance(skip, bool):
            raise ForePassError("The setting [architecture] layers_skip expects true or false.")
        forbidden = _forbidden(value.get("forbidden", []), names)
        return Architecture(components=components, layers=layers, layers_skip=skip, forbidden=forbidden)

    def fuzz_minutes(self) -> float:
        """Returns the fuzzing time of each fuzz test of `forepass fuzz`, in minutes, 5 by default.

        A fuzz test has no natural end, so Jazzer stops at this limit. The user chose 5 minutes on 22 December
        2026.

        Raises:
            ForePassError: If the value is not a number above 0.
        """
        value = self.raw.get("fuzz_minutes")
        if value is None:
            return 5.0
        number = _as_number("fuzz_minutes", value)
        if number <= 0:
            raise ForePassError(f"The setting 'fuzz_minutes' expects a number above 0. It got {value!r}.")
        return float(number)

    def fuzz_input_seconds(self) -> int:
        """Returns the time limit of one fuzz input, in seconds, 25 by default, as OSS-Fuzz uses.

        An input that runs longer is a timeout finding.

        Raises:
            ForePassError: If the value is not a whole number from 1 to 3600.
        """
        value = self.raw.get("fuzz_input_seconds")
        if value is None:
            return 25
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 3600:
            raise ForePassError(
                f"The setting 'fuzz_input_seconds' expects a whole number from 1 to 3600. It got {value!r}."
            )
        return value

    def fuzz_memory_mb(self) -> int:
        """Returns the memory limit of a fuzz test, in MB, 2560 by default, as OSS-Fuzz uses.

        A fuzz test that uses more is an out-of-memory finding.

        Raises:
            ForePassError: If the value is not a whole number from 1024 to 65536.
        """
        value = self.raw.get("fuzz_memory_mb")
        if value is None:
            return 2560
        if isinstance(value, bool) or not isinstance(value, int) or not 1024 <= value <= 65536:
            raise ForePassError(
                f"The setting 'fuzz_memory_mb' expects a whole number from 1024 to 65536. It got {value!r}."
            )
        return value

    def fuzz_modules(self) -> tuple[str, ...]:
        """Returns the module folders that `forepass fuzz` runs fuzz tests in by default, or () for every module.

        Raises:
            ForePassError: If an entry is not a relative folder inside the target.
        """
        return _relative_folders("fuzz_modules", self.raw.get("fuzz_modules"))

    def fuzz_classes(self) -> tuple[str, ...]:
        """Returns the class patterns of the fuzz tests that `forepass fuzz` runs by default, or () for every one.

        Each entry is a glob over the class names of fuzz tests, such as "org.example.parser.*".

        Raises:
            ForePassError: If an entry is not a class name glob.
        """
        return _class_globs("fuzz_classes", self.raw.get("fuzz_classes"))

    def nullaway_annotated_packages(self) -> tuple[str, ...] | None:
        """Returns the packages that NullAway checks as annotated, or None when unset.

        When unset, NullAway runs only on code with nullness annotations: on `@NullMarked` code, or else on the
        packages of the files that use a `@Nullable` annotation. A list turns NullAway on for the packages that it
        names and their subpackages, with or without annotations.

        Raises:
            ForePassError: If an entry is not a Java package name.
        """
        value = self.raw.get("nullaway_annotated_packages")
        if value is None:
            return None
        entries = _as_list("nullaway_annotated_packages", value)
        if not entries or any(not isinstance(item, str) or _JAVA_PACKAGE.fullmatch(item) is None for item in entries):
            raise ForePassError(
                "The setting 'nullaway_annotated_packages' expects a list of one or more Java package names, such"
                f' as ["org.example"]. It got {value!r}.'
            )
        return tuple(dict.fromkeys(entries))

    def velocity_block_directives(self) -> frozenset[str]:
        """Returns the Velocity directives with a body and an `#end` that the target's Java source does not define.

        A directive from a jar, or one in Kotlin or Groovy, is an example. The Velocity parse must know each block
        directive, or it reports the `#end` of the directive as a syntax error.
        """
        value = self.raw.get("velocity_block_directives")
        if value is None:
            return frozenset()
        names = _as_list("velocity_block_directives", value)
        for name in names:
            if not isinstance(name, str) or not _VELOCITY_NAME.fullmatch(name):
                raise ForePassError(
                    "The setting 'velocity_block_directives' expects a list of directive names, each a letter or an"
                    f' underscore and then letters, digits, or underscores, such as "traverse". It got {name!r}.'
                )
        return frozenset(names)

    def velocity_substituted_templates(self) -> tuple[str, ...]:
        """Returns the globs of the Velocity templates that a deployment tool fills in before Velocity reads them.

        The Velocity parse reports a syntax error in one of them as a note, not an error, because the template that
        Velocity reads differs from the file. The list is empty by default.

        Raises:
            ForePassError: If an entry is not a glob relative to the target root.
        """
        return self._velocity_globs("velocity_substituted_templates", "mapping-templates/**/*.vtl")

    def velocity_html_templates(self) -> tuple[str, ...]:
        """Returns the globs of the Velocity templates whose output is HTML, for the unescaped reference rule.

        The rule is off when the list is empty, which is the default. In a glob, `*` matches within one folder and
        `**` matches any number of folders.

        Raises:
            ForePassError: If an entry is not a glob relative to the target root.
        """
        return self._velocity_globs("velocity_html_templates", "src/main/resources/templates/**/*.vm")

    def file_kinds(self) -> tuple[file_kinds.Correction, ...]:
        """Returns the corrections of the detected language or kind of files, in order, so a later one wins (#305).

        Each entry is a table with `paths`, a list of globs relative to the target root, and a `language`, a `kind`,
        or both. For example: {paths = ["scripts/deploy"], language = "Shell"}.

        Raises:
            ForePassError: If an entry is not such a table, or names a language or a kind that ForePass does not know.
        """
        value = self.raw.get("file_kinds")
        if value is None:
            return ()
        example = '[[file_kinds]] with paths = ["gen/**"] and kind = "generated"'
        corrections = []
        for entry in _as_list("file_kinds", value):
            if not isinstance(entry, dict) or not set(entry) <= {"paths", "language", "kind"} or "paths" not in entry:
                raise ForePassError(f"The setting 'file_kinds' expects tables such as {example}. It got {entry!r}.")
            paths = Configuration(raw={"file_kinds.paths": entry["paths"]})._velocity_globs(
                "file_kinds.paths", "gen/**")
            language, kind = entry.get("language"), entry.get("kind")
            if language is None and kind is None:
                raise ForePassError("Each entry of the setting 'file_kinds' sets a language, a kind, or both.")
            if language is not None and language not in file_kinds.NAMES:
                raise ForePassError(f"The setting 'file_kinds' names the language {language!r}, which ForePass does"
                                    f" not know. It knows: {', '.join(file_kinds.NAMES)}.")
            if kind is not None and kind not in file_kinds.KINDS:
                raise ForePassError(f"The setting 'file_kinds' names the kind {kind!r}. The kinds are:"
                                    f" {', '.join(file_kinds.KINDS)}.")
            corrections.append(file_kinds.Correction(paths=paths, language=language, kind=kind))
        return tuple(corrections)

    def _velocity_globs(self, key: str, example: str) -> tuple[str, ...]:
        """Returns a setting's list of globs relative to the target root.

        Raises:
            ForePassError: If an entry is not a glob relative to the target root.
        """
        value = self.raw.get(key)
        if value is None:
            return ()
        globs = []
        for glob in _as_list(key, value):
            if (
                not isinstance(glob, str)
                or not glob.strip()
                or len(glob) > _MAX_PATTERN_LENGTH
                or any(mark in glob for mark in ("\n", "\r", "\0"))
                or glob.strip().startswith("/")
                or ".." in glob.split("/")
            ):
                raise ForePassError(
                    f"The setting '{key}' expects a list of globs relative to the target root,"
                    f' such as "{example}". It got {glob!r}.'
                )
            globs.append(glob.strip())
        return tuple(globs)

    def postgres_image(self) -> str:
        """Returns the PostgreSQL image that the plpgsql_check image builds on. The default is "postgres:17".

        Raises:
            ForePassError: If the value is not an image reference.
        """
        value = self.raw.get("postgres_image", DEFAULT_POSTGRES_IMAGE)
        if not isinstance(value, str) or not _IMAGE_REFERENCE.fullmatch(value.strip()):
            raise ForePassError(
                "The setting 'postgres_image' expects the name of a PostgreSQL image on this machine,"
                ' such as "postgres:17" or "pgvector/pgvector:pg17".'
            )
        return value.strip()

    def sql_schema_order(self) -> str | None:
        """Returns the file that lists the schema files in the order to apply them, or None when unset.

        Raises:
            ForePassError: If the value is not a relative path inside the target.
        """
        value = self.raw.get("sql_schema_order")
        return None if value is None else _relative_prefix("sql_schema_order", _one_path("sql_schema_order", value))

    def sql_schema_command(self) -> str | None:
        """Returns the shell command that builds the schema in the throwaway database, or None when unset.

        Raises:
            ForePassError: If the value is not a non-empty string.
        """
        value = self.raw.get("sql_schema_command")
        if value is None:
            return None
        if not isinstance(value, str) or not value.strip() or "\0" in value:
            raise ForePassError(
                "The setting 'sql_schema_command' expects a shell command, such as \"bash scripts/apply-schema.sh\"."
            )
        return value.strip()

    def java_build_command(self) -> str | None:
        """Returns the target's own Java build command, or None when unset.

        Raises:
            ForePassError: If the value is not a non-empty string.
        """
        return _as_java_build_command("java_build_command", self.raw.get("java_build_command"))

    def java_build_image(self) -> str | None:
        """Returns the image that the target's own Java build command runs in, or None when unset.

        Raises:
            ForePassError: If the value is not an image reference.
        """
        return _as_java_build_image("java_build_image", self.raw.get("java_build_image"))

    def java_build_classpath(self) -> str:
        """Returns the file name where the target's build command writes each module's classpath.

        The default is "forepass-classpath.txt", in each module folder.

        Raises:
            ForePassError: If the value is not a plain file name.
        """
        return _as_classpath_file("java_build_classpath", self.raw.get("java_build_classpath", DEFAULT_CLASSPATH_FILE))

    def java_build_profiles(self) -> tuple[str, ...] | None:
        """Returns the Maven profiles that ForePass's own Java build turns on, or None for each that adds modules.

        Raises:
            ForePassError: If the value is not a list of profile ids.
        """
        return _as_profiles("java_build_profiles", self.raw.get("java_build_profiles"))

    def java_build_maven_config(self) -> str:
        """Returns "keep", the default, or "drop", for the `.mvn` files in the copy of ForePass's own Java build.

        Raises:
            ForePassError: If the value is neither.
        """
        return _as_maven_config("java_build_maven_config", self.raw.get("java_build_maven_config", "keep"))

    def java_build_skip_plugins(self) -> bool:
        """Returns whether ForePass's own Java build skips the plugins that change no class file. The default is false.

        The user decided on 20 December 2026 that the build runs each plugin of the pom by default.

        Raises:
            ForePassError: If the value is not a boolean.
        """
        value = self.raw.get("java_build_skip_plugins", False)
        if not isinstance(value, bool):
            raise ForePassError("The setting 'java_build_skip_plugins' expects true or false.")
        return value

    def java_build_gradle_version(self) -> str | None:
        """Returns the Gradle release that ForePass's own Gradle build runs with, or None for the wrapper's release.

        The user decided on 24 December 2026 that the build runs the release that the target's wrapper names. This
        setting names another final release, such as "8.14.9", for a build with no wrapper, or one whose wrapper
        names a release that ForePass cannot use.

        Raises:
            ForePassError: If the value is not a final release number.
        """
        return _as_gradle_version("java_build_gradle_version", self.raw.get("java_build_gradle_version"))

    def network_granted(self, tool_id: str) -> bool:
        """Returns whether the per-target configuration grants a tool the network.

        The `network` permission is a table that maps a tool identifier to a
        mode, such as `{ dotnet = "restore" }`. Only the per-target file may set
        it, under the permission rule. A tool with one of its modes may open the
        network. A tool absent from the table, or set to "none", runs offline.

        Args:
            tool_id: The tool identifier to check, such as "dotnet".

        Returns:
            True when the configuration grants that tool the network.

        Raises:
            ForePassError: If the tool's value is not one of its modes or "none".
        """
        return bool(self.network_mode(tool_id))

    def network_declined(self, tool_id: str) -> bool:
        """Returns whether the per-target configuration names a tool in the network table and grants it nothing.

        A grant of "none" is the user's choice to leave the tool off, so its skip does not wait for a setting.

        Args:
            tool_id: The tool identifier to check, such as "osv".
        """
        table = self.raw.get("network")
        return isinstance(table, Mapping) and tool_id in table and not self.network_granted(tool_id)

    def unconfigured_checks(self) -> str:
        """Returns how a run exits when a check waits for a setting that the user has not written.

        "exit-4", the default, gives exit status 4, so a run that needs a grant or a build setting is not read as
        clean. "exit-0" lists such checks in the reports and exits 0.

        Raises:
            ForePassError: If the value is neither.
        """
        return _as_choice("unconfigured_checks", self.raw.get("unconfigured_checks", "exit-4"), UNCONFIGURED_CHECKS)

    def trufflehog_word_filter(self) -> str:
        """Returns whether TruffleHog's word lists hide an unverified finding: "keep", the default, or "drop".

        TruffleHog drops an unverified finding whose secret holds a word of its lists, such as `webhook`. With no
        network, each finding is unverified, so "keep" asks TruffleHog to report them too.

        Raises:
            ForePassError: If the value is neither.
        """
        return _as_choice("trufflehog_word_filter", self.raw.get("trufflehog_word_filter", "keep"),
                          TRUFFLEHOG_WORD_FILTER)

    def hidden_rules(self) -> str:
        """Returns whether ForePass reports a rule that its authors made Hidden: "report", the default, or "drop".

        A Hidden rule is an editor's hint that a build never shows. Each rule runs, per decision D49, so ForePass
        raises a Hidden rule and reports its findings as notes, unless this setting drops them.

        Raises:
            ForePassError: If the value is neither.
        """
        return _as_choice("hidden_rules", self.raw.get("hidden_rules", "report"), HIDDEN_RULES)

    def taste_rules(self) -> str:
        """Returns whether ForePass reports a style or naming rule: "drop", the default, or "report".

        Style and naming are taste, per decision D49, so their findings stay out of the report unless this setting
        reports them.

        Raises:
            ForePassError: If the value is neither.
        """
        return _as_choice("taste_rules", self.raw.get("taste_rules", "drop"), TASTE_RULES)

    def dotnet_generated_code(self) -> str:
        """Returns whether the .NET analyzers check code that a marker calls generated: "check", the default, or "skip".

        Security Code Scan and Roslynator skip generated code. A marker, such as `generated_code = true` in an
        .editorconfig, an `<auto-generated>` header, or a file name such as `Digest.g.cs`, can call hand-written
        code generated. "check" has the build check such code anyway (#541).

        Raises:
            ForePassError: If the value is neither.
        """
        return _as_choice("dotnet_generated_code", self.raw.get("dotnet_generated_code", "check"),
                          DOTNET_GENERATED_CODE)

    def dotnet_file_programs(self) -> tuple[str, ...]:
        """Returns the C# files, relative to the target, that the .NET runner also builds as file-based programs.

        The runner builds each C# file with a #! line or a #: directive on its own. A program with neither looks like
        any other C# file, so the user names it here (#548).

        Raises:
            ForePassError: If the value is not a list of relative paths of .cs files.
        """
        return _as_file_programs("dotnet_file_programs", self.raw.get("dotnet_file_programs", []))

    def network_mode(self, tool_id: str) -> str:
        """Returns the mode that the per-target configuration grants a tool, in lower case, or "" for none.

        A runner whose grant chooses among sources, such as `nvd = "nvd-feeds"`, reads the mode here. A tool absent
        from the table, or set to "none", has no mode.

        Args:
            tool_id: The tool identifier to check, such as "nvd".

        Raises:
            ForePassError: If the tool's value is not one of its modes or "none".
        """
        table = self.raw.get("network")
        if not isinstance(table, Mapping) or tool_id not in table:
            return ""
        mode = _network_value(tool_id, table[tool_id])
        return "" if mode == NETWORK_NONE else mode

    def container_runtime(self) -> str:
        """Returns the container runtime: the variable FOREPASS_CONTAINER_RUNTIME, else the setting, else docker.

        The setting's own layers apply first, so a target's forepass.toml wins over the global file (#516).

        Raises:
            ForePassError: If the variable or the setting names a runtime that is not supported.
        """
        supported = ", ".join(_SUPPORTED_CONTAINER_RUNTIMES)
        # A file's value is checked even when the variable wins, so that a wrong value never waits in a file.
        value = self.raw.get("container_runtime")
        if value is not None and value not in _SUPPORTED_CONTAINER_RUNTIMES:
            raise ForePassError(
                f"The container runtime '{value}' is not supported. Use one of: {supported}."
            )
        variable = (os.environ if self.environ is None else self.environ).get(CONTAINER_RUNTIME_VARIABLE)
        if variable:
            if variable not in _SUPPORTED_CONTAINER_RUNTIMES:
                raise ForePassError(
                    f"The variable {CONTAINER_RUNTIME_VARIABLE} names the container runtime '{variable}', which is"
                    f" not supported. Use one of: {supported}."
                )
            return variable
        return DEFAULT_CONTAINER_RUNTIME if value is None else str(value)


# The fields of a suppression entry, as the design brief names them: a rule, a tool, the version of the tool, a text
# of the finding's message, and the paths. Each one that an entry sets narrows it.
SUPPRESSION_FIELDS = ("rule", "tool", "version", "message", "paths")


def _check_suppression(number: int, entry: object) -> None:
    """Checks one suppression entry, so no field that ForePass misreads can widen it (#507)."""
    where = f"Suppression entry {number}"
    if not isinstance(entry, Mapping):
        raise ForePassError(f"{where} is not a table. Each entry is a [[suppressions]] table.")
    unknown = sorted(str(key) for key in entry if key not in SUPPRESSION_FIELDS)
    if unknown:
        raise ForePassError(
            f"{where} sets {', '.join(repr(key) for key in unknown)}, which is not a field of a suppression. The fields"
            f" are {', '.join(SUPPRESSION_FIELDS)}."
        )
    if "rule" not in entry:
        raise ForePassError(f'{where} names no rule. Set rule to a rule identifier, or to "*" for any rule.')
    for key in ("rule", "tool", "version", "message"):
        if key in entry and not (isinstance(entry[key], str) and entry[key].strip()):
            raise ForePassError(f"{where} sets '{key}' to a value that is not a text with a character.")
    if "paths" in entry:
        paths = entry["paths"]
        valid = isinstance(paths, list) and bool(paths)
        if not valid or not all(isinstance(item, str) and item.strip() for item in paths):
            raise ForePassError(
                f"{where} sets 'paths' to a value that is not a list of paths, such as paths = [\"vendor/\"]. Omit"
                " it to cover every path."
            )


def merge_layers(
    layers: Sequence[tuple[Layer, Mapping[str, object]]], sources: Sequence[object] = ()
) -> dict[str, object]:
    """Merges configuration layers under the permission rule.

    Args:
        layers: The layers in order, from the widest to the narrowest.
        sources: The file of each layer, in the same order, which an error names. Empty names no file.

    Returns:
        The merged mapping of the values that the layers set, with no defaults.

    Raises:
        ForePassError: On an unknown key, a permission set outside the per-target
            file, a per-folder key that is not on the narrow allow-list, or a
            value whose type does not match its merge strategy.
    """
    result: dict[str, object] = {}
    for index, (layer, mapping) in enumerate(layers):
        try:
            for key, value in mapping.items():
                spec = _spec_for(key)
                _check_layer_rules(layer, key, spec)
                _apply(result, key, value, spec.strategy)
        except ForePassError as error:
            if index >= len(sources):
                raise
            raise ForePassError(f"{error} The file is '{sources[index]}'.") from error
    return result


@dataclass(frozen=True)
class ConfigFile:
    """One configuration file that a run read.

    Attributes:
        layer: The layer of the file.
        path: The file. A per-target or per-folder path is relative to the
            target root. A global path is absolute.
    """

    layer: Layer
    path: Path


@dataclass(frozen=True)
class LoadedConfiguration:
    """The merged configuration and the files it came from."""

    config: Configuration
    files: tuple[ConfigFile, ...]


def load(
    target_root: Path,
    *,
    global_path: Path | None = None,
    skip_dirs: Collection[str] = (),
    skip_folder: Callable[[str], bool] | None = None,
) -> LoadedConfiguration:
    """Reads and merges the global, per-target, and per-folder files of a target.

    Args:
        target_root: The target folder.
        global_path: The global file, or None for no global file.
        skip_dirs: The folder names whose per-folder files are not read, such
            as `node_modules`.
        skip_folder: Returns whether a target-relative folder is out of the
            scan scope, so its per-folder file is not read. None reads them all.
            A folder that a wider per-folder file excludes is skipped too.

    Returns:
        The merged configuration and each file that it read, widest first.

    Raises:
        ForePassError: If a file is missing, malformed, or breaks a merge rule.
            The error names the file.
    """
    root = target_root.resolve()
    layers: list[tuple[Layer, Mapping[str, object]]] = []
    files: list[ConfigFile] = []
    sources: list[Path] = []
    if global_path is not None:
        if not global_path.is_file():
            raise ForePassError(f"The global configuration file '{global_path}' does not exist.")
        layers.append((Layer.GLOBAL, _read_layer(Layer.GLOBAL, global_path)))
        files.append(ConfigFile(Layer.GLOBAL, global_path.resolve()))
        sources.append(global_path)
    target_file = root / CONFIG_FILE_NAME
    if target_file.is_file():
        layers.append((Layer.TARGET, _read_layer(Layer.TARGET, target_file)))
        files.append(ConfigFile(Layer.TARGET, Path(CONFIG_FILE_NAME)))
        sources.append(target_file)
    excluded: list[str] = []
    for folder in _folders_with_a_file(root, skip_dirs):
        relative = folder.as_posix()
        if (skip_folder is not None and skip_folder(relative)) or any(
            relative == prefix or relative.startswith(prefix + "/") for prefix in excluded
        ):
            continue
        path = root / folder / CONFIG_FILE_NAME
        mapping = _read_layer(Layer.FOLDER, path)
        try:
            # The entries are checked before the folder scopes their paths, so a bad entry names its own fields.
            Configuration(raw={"suppressions": mapping.get("suppressions", [])}).suppressions()
            scoped = _scoped_to_folder(mapping, relative)
        except ForePassError as error:
            raise ForePassError(f"{error} The file is '{path}'.") from error
        layers.append((Layer.FOLDER, scoped))
        excluded += [str(item) for item in scoped.get("exclude_paths", [])]
        files.append(ConfigFile(Layer.FOLDER, folder / CONFIG_FILE_NAME))
        sources.append(path)
    entry_sources = tuple(
        item.path.as_posix()
        for item, (_layer, mapping) in zip(files, layers, strict=True)
        for _entry in (mapping.get("suppressions") if isinstance(mapping.get("suppressions"), list) else ())
    )
    merged = Configuration(raw=merge_layers(layers, sources), suppression_sources=entry_sources)
    return LoadedConfiguration(config=merged, files=tuple(files))


def load_global(global_path: Path | None) -> Configuration:
    """Reads the global file alone, for a command with no target, such as `forepass init`.

    Raises:
        ForePassError: If the file is missing, malformed, or breaks a rule of its layer.
    """
    if global_path is None:
        return Configuration(raw={})
    if not global_path.is_file():
        raise ForePassError(f"The global configuration file '{global_path}' does not exist.")
    return Configuration(raw=merge_layers([(Layer.GLOBAL, _read_layer(Layer.GLOBAL, global_path))], [global_path]))


def _folders_with_a_file(root: Path, skip_dirs: Collection[str]) -> list[Path]:
    """Returns each folder below the root that holds a per-folder file, widest first.

    The walk follows no link, and it skips each folder named in skip_dirs.
    """
    folders: list[Path] = []
    for directory, subdirectories, names in os.walk(root, followlinks=False):
        subdirectories[:] = sorted(name for name in subdirectories if name not in skip_dirs)
        relative = Path(directory).relative_to(root)
        path = Path(directory) / CONFIG_FILE_NAME
        if relative != Path(".") and CONFIG_FILE_NAME in names and path.is_file() and not path.is_symlink():
            folders.append(relative)
    return sorted(folders, key=lambda folder: (len(folder.parts), folder.as_posix()))


def _scoped_to_folder(mapping: Mapping[str, object], folder: str) -> dict[str, object]:
    """Returns a per-folder mapping with each path made relative to the target root.

    A per-folder file acts only on its own folder. Each excluded path and each
    suppression path is relative to that folder. A suppression with no paths
    applies to the whole folder.
    """
    scoped: dict[str, object] = dict(mapping)
    if "exclude_paths" in mapping:
        scoped["exclude_paths"] = [
            f"{folder}/{_relative_prefix('exclude_paths', item)}"
            for item in _as_list("exclude_paths", mapping["exclude_paths"])
        ]
    if "suppressions" in mapping:
        entries = []
        for entry in _as_list("suppressions", mapping["suppressions"]):
            if not isinstance(entry, dict):
                raise ForePassError("The setting 'suppressions' expects a list of tables.")
            paths = entry.get("paths")
            # An empty list would match every path, so it means the whole folder too.
            if not paths:
                entries.append({**entry, "paths": [folder]})
            else:
                prefixes = [
                    f"{folder}/{_relative_prefix('suppressions', item)}" for item in _as_list("suppressions", paths)
                ]
                entries.append({**entry, "paths": prefixes})
        scoped["suppressions"] = entries
    return scoped


# The names that the network table grants, each read by one runner. A name outside them is an error, so that a typo
# or a setting under the [network] header does not leave a tool offline with no word.
# Each grant takes only the modes that its documentation names, or "none" (#511). The user chose on 29 December 2026
# that any other value, such as true, false, or "false", stops the run, so a value cannot open the network by mistake.
# TruffleHog's mode is the container's network, and only "bridge" is documented.
NETWORK_MODES = {
    "baseline": ("https", "s3", "gcs"),
    # "offline" consents to the build of the target's code but keeps the restore offline (#537).
    "dotnet": ("restore", "offline"),
    "gradle": ("resolve",),
    "maven": ("resolve",),
    "nvd": ("download", "nvd-feeds", "nvd-api"),
    "osv": ("download",),
    "testcontainers": ("pull",),
    "trufflehog": ("bridge",),
}
NETWORK_NONE = "none"
NETWORK_GRANTS = frozenset(NETWORK_MODES)


def _components(value: object) -> tuple[Component, ...]:
    """Reads and checks the components of the section `[architecture]`."""
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ForePassError(
            "The setting [architecture] components expects a list of tables, such as [[architecture.components]]."
        )
    components: list[Component] = []
    owners: dict[str, str] = {}
    for item in value:
        unknown = sorted(set(item) - {"name", "java"})
        if unknown:
            raise ForePassError(
                f"A component of [architecture] has no key {unknown[0]!r}. Its keys are name and java."
            )
        name = item.get("name")
        if not isinstance(name, str) or not _COMPONENT_NAME.fullmatch(name):
            raise ForePassError(
                'Each component of [architecture] needs a name, such as name = "web": a letter, then letters, digits,'
                " dots, hyphens, or underscores."
            )
        if any(component.name == name for component in components):
            raise ForePassError(f"The section [architecture] names the component {name!r} twice.")
        patterns = item.get("java")
        if (
            not isinstance(patterns, list)
            or not patterns
            or not all(isinstance(pattern, str) and _JAVA_PACKAGE_PATTERN.fullmatch(pattern) for pattern in patterns)
        ):
            raise ForePassError(
                f"The component {name!r} of [architecture] needs java, a list of Java packages, such as"
                ' java = ["com.example.web.."]. Two dots at the end take in each package below it too.'
            )
        for pattern in patterns:
            if pattern in owners:
                raise ForePassError(
                    f"The components {owners[pattern]!r} and {name!r} of [architecture] both name {pattern!r}."
                )
            owners[pattern] = name
        components.append(Component(name=name, java=tuple(patterns)))
    return tuple(components)


def _component_names(setting: str, value: object, names: set[str]) -> tuple[str, ...]:
    """Reads a list of declared component names, each named once."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ForePassError(f"The setting {setting} expects a list of component names.")
    undeclared = [item for item in value if item not in names]
    if undeclared:
        raise ForePassError(
            f"The setting {setting} names {undeclared[0]!r}, which is not a component of [architecture]."
        )
    if len(set(value)) != len(value):
        raise ForePassError(f"The setting {setting} names a component twice.")
    return tuple(value)


def _forbidden(value: object, names: set[str]) -> tuple[ForbiddenDependency, ...]:
    """Reads and checks the forbidden dependencies of the section `[architecture]`."""
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ForePassError(
            "The setting [architecture] forbidden expects a list of tables, such as [[architecture.forbidden]]."
        )
    rules: list[ForbiddenDependency] = []
    for item in value:
        unknown = sorted(set(item) - {"from", "to"})
        if unknown:
            raise ForePassError(
                f"A forbidden dependency of [architecture] has no key {unknown[0]!r}. Its keys are from and to."
            )
        origin = item.get("from")
        if not isinstance(origin, str) or origin not in names:
            raise ForePassError(
                'Each forbidden dependency of [architecture] needs from, the name of a component, such as'
                ' from = "domain".'
            )
        targets = _component_names("[architecture] forbidden to", item.get("to"), names)
        if not targets:
            raise ForePassError(
                f"The forbidden dependency from {origin!r} of [architecture] needs to, a list of component names."
            )
        if origin in targets:
            raise ForePassError(f"The forbidden dependency from {origin!r} of [architecture] names it in to as well.")
        rules.append(ForbiddenDependency(origin=origin, targets=targets))
    return tuple(rules)


def _check_network(value: object) -> None:
    """Checks that the network table names only grants that a runner reads."""
    if not isinstance(value, Mapping):
        raise ForePassError("The setting 'network' expects a table, such as [network] maven = \"resolve\".")
    unknown = sorted(str(key) for key in value if key not in NETWORK_GRANTS)
    if unknown:
        raise ForePassError(
            f"The network table names {', '.join(repr(key) for key in unknown)}, which is not a grant. The grants are:"
            f" {', '.join(sorted(NETWORK_GRANTS))}. A setting such as fuzz_minutes belongs above the [network] header."
        )
    for key, mode in value.items():
        _network_value(str(key), mode)


def _network_value(tool_id: str, mode: object) -> str:
    """Returns a grant's mode, after it checks that the mode is one that the tool documents, or "none".

    Raises:
        ForePassError: If the mode is not a string of the tool's modes or "none".
    """
    modes = NETWORK_MODES.get(tool_id, ())
    if isinstance(mode, str) and (mode in modes or mode == NETWORK_NONE):
        return mode
    choices = ", ".join(f'"{item}"' for item in (*modes, NETWORK_NONE))
    shown = f'"{mode}"' if isinstance(mode, str) else repr(mode).lower() if isinstance(mode, bool) else repr(mode)
    raise ForePassError(
        f"The network grant {tool_id} = {shown} is not one of its modes. It takes {choices}. The value \"none\" keeps"
        " the tool offline, as you chose."
    )


def _read_layer(layer: Layer, path: Path) -> Mapping[str, object]:
    """Reads one file and checks its keys against the rules of its layer, naming the file on an error."""
    mapping = _read_toml(path)
    try:
        for key in mapping:
            _check_layer_rules(layer, key, _spec_for(key))
        if "network" in mapping:
            _check_network(mapping["network"])
    except ForePassError as error:
        raise ForePassError(f"{error} The file is '{path}'.") from error
    return mapping


def _spec_for(key: str) -> SettingSpec:
    """Returns the specification for a known key, or raises a literate error."""
    spec = _SETTINGS.get(key)
    if spec is None:
        known = ", ".join(sorted(_SETTINGS))
        raise ForePassError(f"Unknown configuration setting '{key}'. The known settings are: {known}.")
    return spec


def _check_layer_rules(layer: Layer, key: str, spec: SettingSpec) -> None:
    """Enforces the permission rule for one setting in one layer."""
    if spec.kind is SettingKind.PERMISSION and layer is not Layer.TARGET:
        raise ForePassError(
            f"A {layer.value} configuration file may not grant the permission '{key}'. "
            "Only the per-target file may set it."
        )
    if spec.kind is SettingKind.GLOBAL and layer is not Layer.GLOBAL:
        raise ForePassError(
            f"A {layer.value} configuration file may not set '{key}'. It belongs to a command with no target, such"
            " as forepass tools check, so only the global file may set it."
        )
    if layer is Layer.FOLDER and key not in _FOLDER_ALLOWED:
        allowed = ", ".join(sorted(_FOLDER_ALLOWED))
        raise ForePassError(
            f"A per-folder configuration file may not set '{key}'. "
            f"It may narrow only these settings: {allowed}."
        )


def _apply(result: dict[str, object], key: str, value: object, strategy: MergeStrategy) -> None:
    """Combines one value into the result according to its merge strategy."""
    if strategy is MergeStrategy.REPLACE:
        check = _REPLACE_CHECKS.get(key)
        result[key] = check(key, value) if check is not None else value
        # A setting that its accessor checks, such as `infer`, fails at load too, before any runner (#518).
        accessor = _SETTING_CHECKS.get(key)
        if accessor is not None:
            accessor(Configuration(raw={key: value}))
    elif strategy is MergeStrategy.APPEND:
        check = _SETTING_CHECKS.get(key)
        if check is not None:
            check(Configuration(raw={key: value}))
        result[key] = [*_as_list(key, result.get(key, [])), *_as_list(key, value)]
    elif strategy is MergeStrategy.CEILING:
        result[key] = _tighten(result.get(key), _as_number(key, value), take_min=True)
    elif strategy is MergeStrategy.FLOOR:
        result[key] = _tighten(result.get(key), _as_number(key, value), take_min=False)


# The limits that a later layer replaces still need a valid value.
_REPLACE_CHECKS: dict[str, Callable[[str, object], object]] = {
    "budget": lambda key, value: _as_number(key, value),
    "inline_suppressions": lambda key, value: _as_mode(key, value),
    "note_categories": lambda key, value: _as_note_categories(key, value),
    "compose_hardening": lambda key, value: _as_compose_hardening(key, value),
    "unconfigured_checks": lambda key, value: _as_choice(key, value, UNCONFIGURED_CHECKS),
    "trufflehog_word_filter": lambda key, value: _as_choice(key, value, TRUFFLEHOG_WORD_FILTER),
    "hidden_rules": lambda key, value: _as_choice(key, value, HIDDEN_RULES),
    "taste_rules": lambda key, value: _as_choice(key, value, TASTE_RULES),
    "dotnet_generated_code": lambda key, value: _as_choice(key, value, DOTNET_GENERATED_CODE),
    "dotnet_file_programs": lambda key, value: _as_file_programs(key, value),
    "dependabot_thin_coverage": lambda key, value: _as_thin_coverage(key, value),
    "freemarker_output_format": lambda key, value: _as_freemarker_format(key, value),
    "java_build_command": lambda key, value: _as_java_build_command(key, value),
    "java_build_image": lambda key, value: _as_java_build_image(key, value),
    "java_build_classpath": lambda key, value: _as_classpath_file(key, value),
    "java_build_profiles": lambda key, value: _as_profiles(key, value),
    "java_build_maven_config": lambda key, value: _as_maven_config(key, value),
    "java_build_gradle_version": lambda key, value: _as_gradle_version(key, value),
    "spotbugs_threshold": lambda key, value: _as_choice(key, value, SPOTBUGS_THRESHOLDS),
    "spotbugs_effort": lambda key, value: _as_choice(key, value, SPOTBUGS_EFFORTS),
    "errorprone_suppressions": lambda key, value: _as_choice(key, value, ERRORPRONE_SUPPRESSION_SCOPES),
    "dependency_check_level": lambda key, value: _as_choice(key, value, DEPENDENCY_CHECK_LEVELS),
    "nullaway_annotated_packages": lambda key, value: Configuration(raw={key: value}).nullaway_annotated_packages(),
}


# The settings whose accessor checks the value, so a bad value fails at load, before any runner: a list that a layer
# adds to, and a value that a layer replaces.
_SETTING_CHECKS: dict[str, Callable[["Configuration"], object]] = {
    "suppressions": lambda config: config.suppressions(),
    "file_kinds": lambda config: config.file_kinds(),
    "baseline_store": lambda config: config.baseline_store(),
    "template_files": lambda config: config.template_files(),
    "template_tags": lambda config: config.template_tags(),
    "template_filters": lambda config: config.template_filters(),
    "template_tests": lambda config: config.template_tests(),
    "message_format_files": lambda config: config.message_format_files(),
    "keycloak_themes": lambda config: config.keycloak_themes(),
    "freemarker_sanitizers": lambda config: config.freemarker_sanitizers(),
    "velocity_macros": lambda config: config.velocity_macros(),
    "velocity_escapers": lambda config: config.velocity_escapers(),
    "velocity_html_templates": lambda config: config.velocity_html_templates(),
    "velocity_block_directives": lambda config: config.velocity_block_directives(),
    "pmd_extra_rules": lambda config: config.pmd_extra_rules(),
    "pmd_close_resource_types": lambda config: config.pmd_close_resource_types(),
    "pmd_close_resource_allowed_methods": lambda config: config.pmd_close_resource_allowed_methods(),
    "spotbugs_skip": lambda config: config.spotbugs_skip(),
    "errorprone_skip": lambda config: config.errorprone_skip(),
    "infer": lambda config: config.infer(),
    "plpgsql_check": lambda config: config.plpgsql_check(),
    "java_build": lambda config: config.java_build(),
    "template_accessibility": lambda config: config.template_accessibility(),
    "infer_skip": lambda config: config.infer_skip(),
    "coverage_minimum": lambda config: config.coverage_minimum(),
    "jacoco_reports": lambda config: config.jacoco_reports(),
    "pit_no_coverage": lambda config: config.pit_no_coverage(),
    "pit_other_languages": lambda config: config.pit_other_languages(),
    "tools_check_network": lambda config: config.tools_check_network(),
    "github_login": lambda config: config.github_login(),
    "tools_check_nvd_cpe": lambda config: config.tools_check_nvd_cpe(),
    "tools_reviewed_lapse_on_release": lambda config: config.tools_reviewed_lapse_on_release(),
    "tools_check_inactive_days": lambda config: config.tools_check_inactive_days(),
    "tools_check_inactive": lambda config: config.tools_check_inactive(),
    "pit_threads": lambda config: config.pit_threads(),
    "pit_timeout_minutes": lambda config: config.pit_timeout_minutes(),
    "mutate_modules": lambda config: config.mutate_modules(),
    "mutate_classes": lambda config: config.mutate_classes(),
    "fuzz_minutes": lambda config: config.fuzz_minutes(),
    "fuzz_input_seconds": lambda config: config.fuzz_input_seconds(),
    "fuzz_memory_mb": lambda config: config.fuzz_memory_mb(),
    "fuzz_modules": lambda config: config.fuzz_modules(),
    "fuzz_classes": lambda config: config.fuzz_classes(),
    "velocity_substituted_templates": lambda config: config.velocity_substituted_templates(),
}


def stricter_inline_mode(configured: str | None, requested: str | None) -> str:
    """Returns the stricter of two inline suppression modes.

    A run option or a later layer may tighten the mode, and never loosen it.

    Args:
        configured: The mode so far, or None for the default.
        requested: The mode that a run option or a later layer asks for, or None.

    Returns:
        The stricter mode of the two.
    """
    order = INLINE_SUPPRESSION_MODES
    current = configured if configured in order else DEFAULT_INLINE_SUPPRESSIONS
    if requested is None:
        return current
    candidate = requested if requested in order else current
    return max(current, candidate, key=order.index)


def _as_compose_hardening(key: str, value: object) -> str:
    """Returns the value as a Compose hardening choice, or raises a literate error."""
    if value not in COMPOSE_HARDENING_CHOICES:
        raise ForePassError(
            f"The setting '{key}' accepts \"advice\" or \"required\", per decision D39. It got '{value}'."
        )
    return str(value)


def _as_java_build_command(key: str, value: object) -> str | None:
    """Returns the value as a shell command, or raises a literate error."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ForePassError(
            f"The setting '{key}' expects a shell command, such as"
            ' "mvn -o -B compile dependency:build-classpath -Dmdep.outputFile=forepass-classpath.txt".'
        )
    return value.strip()


def _as_java_build_image(key: str, value: object) -> str | None:
    """Returns the value as an image reference, or raises a literate error."""
    if value is None:
        return None
    if not isinstance(value, str) or not _IMAGE_REFERENCE.fullmatch(value.strip()):
        raise ForePassError(
            f"The setting '{key}' expects the name of an image on this machine, such as \"my-build:21\"."
        )
    return value.strip()


def _as_choice(key: str, value: object, choices: tuple[str, ...]) -> str:
    """Returns the value as one of the choices, or raises a literate error."""
    if value not in choices:
        listed = ", ".join(f'"{choice}"' for choice in choices)
        raise ForePassError(f"The setting '{key}' accepts {listed}. It got {value!r}.")
    return str(value)


def _as_maven_config(key: str, value: object) -> str:
    """Returns the value as a choice for the `.mvn` files, or raises a literate error."""
    if value not in ("keep", "drop"):
        raise ForePassError(f"The setting '{key}' accepts \"keep\" or \"drop\". It got '{value}'.")
    return str(value)


def _as_gradle_version(key: str, value: object) -> str | None:
    """Returns the value as a final Gradle release, such as "9.9.4", or raises a literate error."""
    if value is None:
        return None
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,3}\.\d{1,3}(?:\.\d{1,3})?", value):
        raise ForePassError(f"The setting '{key}' expects a final Gradle release, such as \"9.9.4\". It got '{value}'.")
    return value


def _as_profiles(key: str, value: object) -> tuple[str, ...] | None:
    """Returns the value as a tuple of Maven profile ids, or raises a literate error."""
    if value is None:
        return None
    if not isinstance(value, list) or not all(
        isinstance(item, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", item) for item in value
    ):
        raise ForePassError(f"The setting '{key}' expects a list of Maven profile ids, such as [\"extension\"].")
    return tuple(value)


def _as_file_programs(key: str, value: object) -> tuple[str, ...]:
    """Returns the value as a tuple of relative paths of C# files, or raises a literate error."""
    def valid(item: object) -> bool:
        if not isinstance(item, str) or not item.endswith(".cs") or len(item) > 1024 or "\\" in item:
            return False
        return not PurePosixPath(item).is_absolute() and ".." not in PurePosixPath(item).parts
    if not isinstance(value, list) or not all(valid(item) for item in value):
        raise ForePassError(f"The setting '{key}' expects a list of paths of C# files in the target, such as "
                            "[\"tools/report.cs\"].")
    # PurePosixPath drops each "." part, so "./a.cs" names a.cs.
    return tuple(PurePosixPath(item).as_posix() for item in value)


def _as_classpath_file(key: str, value: object) -> str:
    """Returns the value as a plain file name, or raises a literate error."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value) or value in (".", ".."):
        raise ForePassError(f"The setting '{key}' expects a file name with no folder, such as \"classpath.txt\".")
    return value


def _as_thin_coverage(key: str, value: object) -> str:
    """Returns the value as a thin coverage choice, or raises a literate error."""
    if value not in ("note", "each"):
        raise ForePassError(f"The setting '{key}' accepts \"note\" or \"each\". It got '{value}'.")
    return str(value)


FREEMARKER_OUTPUT_FORMATS = ("auto", "HTML", "XHTML", "XML", "RTF", "plainText", "undefined")


def _as_freemarker_format(key: str, value: object) -> str:
    """Returns the value as a FreeMarker output format choice, or raises a literate error."""
    if value not in FREEMARKER_OUTPUT_FORMATS:
        raise ForePassError(
            f"The setting '{key}' accepts {', '.join(repr(item) for item in FREEMARKER_OUTPUT_FORMATS)}."
            f" It got {value!r}."
        )
    return str(value)


def _as_note_categories(key: str, value: object) -> list[str]:
    """Returns the value as a list of note categories, or raises a literate error."""
    categories: list[str] = []
    for item in _as_list(key, value):
        name = str(item).strip() if isinstance(item, (int, str)) and not isinstance(item, bool) else None
        if name not in NOTE_CATEGORY_CHOICES:
            raise ForePassError(
                f"The setting '{key}' accepts only the categories 6 and 8, per decision D33. It got '{item}'."
            )
        if name not in categories:
            categories.append(name)
    return categories


def _as_mode(key: str, value: object) -> str:
    """Returns the value as an inline suppression mode, or raises a literate error."""
    if value not in INLINE_SUPPRESSION_MODES:
        modes = ", ".join(INLINE_SUPPRESSION_MODES)
        raise ForePassError(f"The setting '{key}' expects one of: {modes}. It got '{value}'.")
    return str(value)


def _tighten(existing: object, incoming: float, take_min: bool) -> float:
    """Returns the stricter of two limit values, or the incoming value if first."""
    if not isinstance(existing, (int, float)):
        return incoming
    return min(existing, incoming) if take_min else max(existing, incoming)


def _as_list(key: str, value: object) -> list:
    """Returns the value as a list, or raises a literate error."""
    if not isinstance(value, list):
        raise ForePassError(f"The setting '{key}' expects a list of values.")
    return value


def _one_path(key: str, value: object) -> str:
    """Returns the value of a setting that names one path, or raises a literate error."""
    if not isinstance(value, str):
        raise ForePassError(f'The setting \'{key}\' expects one path inside the target, such as "db/order.txt".')
    return value


def _relative_prefix(key: str, item: object) -> str:
    """Returns one path entry of a setting as a relative prefix, or raises a literate error."""
    if not isinstance(item, str):
        raise ForePassError(f'The setting \'{key}\' expects a list of paths, such as "generated/".')
    prefix = item.strip()
    while prefix.startswith("./"):
        prefix = prefix[2:]
    prefix = prefix.rstrip("/")
    parts = prefix.split("/")
    if prefix.startswith("/") or "\\" in prefix or any(part in ("", ".", "..") for part in parts):
        raise ForePassError(
            f'The {key} entry \'{item}\' is not a path inside the target. Use a relative path, such as "generated/".'
        )
    if any(mark in prefix for mark in "*?["):
        hint = " For a pattern, use exclude_patterns or a .forepassignore file." if key == "exclude_paths" else ""
        raise ForePassError(f'The {key} entry \'{item}\' is a glob. Use a path prefix, such as "generated/".{hint}')
    return prefix


_CLASS_GLOB = re.compile(r"[A-Za-z_$*][\w$.*]*")


def _class_globs(key: str, value: object) -> tuple[str, ...]:
    """Returns a list setting of class name globs, such as "org.example.parser.*".

    Raises:
        ForePassError: If an entry is not a class name glob.
    """
    if value is None:
        return ()
    entries = _as_list(key, value)
    if any(not isinstance(item, str) or _CLASS_GLOB.fullmatch(item) is None for item in entries):
        raise ForePassError(
            f'The setting \'{key}\' expects class name globs, such as ["org.example.parser.*"]. It got {value!r}.'
        )
    return tuple(dict.fromkeys(entries))


def _relative_folders(key: str, value: object) -> tuple[str, ...]:
    """Returns a list of module folders relative to the target root, or raises a literate error."""
    if value is None:
        return ()
    entries = _as_list(key, value)
    folders = []
    for item in entries:
        if not isinstance(item, str) or not item.strip() or item.startswith("/") or ".." in item.split("/"):
            raise ForePassError(
                f'The setting \'{key}\' expects module folders relative to the target root, such as ["core"], or'
                f' ["."] for the root module. It got {value!r}.'
            )
        folders.append(item.strip().strip("/") or ".")
    return tuple(dict.fromkeys(folders))


def _as_number(key: str, value: object) -> float:
    """Returns the value as a number, or raises a literate error."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ForePassError(f"The limit '{key}' expects a number.")
    return value


def _read_toml(path: Path) -> Mapping[str, object]:
    """Reads one configuration file as TOML, or raises a literate error."""
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise ForePassError(f"The configuration file '{path}' is not valid TOML: {error}.") from error
