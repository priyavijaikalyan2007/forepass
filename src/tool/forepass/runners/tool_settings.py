# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7160b5b9-6968-4f2c-98f3-b2e60e56bb52
# Created: 2026

# COMPONENT: ForePassToolSettings
# PURPOSE: Reads a target's own tool settings files and splits each into the settings that ForePass honors and the
#          ones that hide findings.
# RELATES: [[ForePassHadolintRunner]] [[ForePassActionlintRunner]] [[ForePassShellCheckRunner]] [[ForePassRuffRunner]]
#          [[ForePassGitleaksRunner]] [[ForePassSuppressionComments]]
# FLOW: target settings file -> reader -> (settings ForePass passes to the tool, Review)
# SECURITY: Parses untrusted files with ForePass's safe YAML loader and tomllib only, caps their size, and keeps
#   only values of the expected types.

"""The settings files that a target keeps for its own tools.

A tool's settings file can describe the target, such as the labels of its
self-hosted runners or its minimum Python version. It can add checks, such as
the registries an image may come from. And it can hide findings, such as a list
of ignored rules. Per decision D36, ForePass honors the first two kinds and
drops the third. Each reader returns the settings that ForePass passes to the
tool, and a Review that names the settings it kept and the ones it dropped. A
file that drops a setting that hides findings is a note of rule
`forepass.suppression-file`, in category 12.

Each reader keeps only values of the expected types, so a malformed file gives
no settings and never stops the tool. A file larger than MAX_SETTINGS_BYTES is
not read.
"""

import configparser
import dataclasses
import json
import re
import tomllib
from pathlib import Path

import yaml

from forepass.core import safe_yaml

MAX_SETTINGS_BYTES = 256 * 1024

# The settings files that ForePass reads, by tool. Each one is reviewed by the
# suppression comment finder, and the runner of its tool honors it.
HADOLINT_NAMES = (".hadolint.yaml", ".hadolint.yml")
ACTIONLINT_NAMES = ("actionlint.yaml", "actionlint.yml")
SHELLCHECK_NAMES = (".shellcheckrc", "shellcheckrc")
RUFF_NAMES = ("pyproject.toml", "ruff.toml", ".ruff.toml")
GITLEAKS_NAMES = (".gitleaks.toml",)
SQLFLUFF_NAMES = (".sqlfluff", "setup.cfg", "tox.ini", "pep8.ini", "pyproject.toml")
# KICS reads `kics.config` from the folder it scans, when it scans one folder.
KICS_NAMES = ("kics.config",)
# djLint reads the first of these in the folder of a template or a folder above
# it, or `[tool.djlint]` in a pyproject.toml.
# osv-scanner reads an osv-scanner.toml from the folder of each dependency file.
OSV_SCANNER_NAMES = ("osv-scanner.toml",)
_OSV_KEPT = ("GoVersionOverride", "ScanGoModVersion")
_OSV_HIDING = ("IgnoredVulns", "PackageOverrides")
DJLINT_NAMES = ("djlint.toml", ".djlint.toml", ".djlintrc")
# The djLint settings that ForePass keeps, because they name the target's own
# tags, and those that it drops, because they hide findings.
DJLINT_KEPT = ("custom_blocks", "custom_html")
DJLINT_HIDING = (
    "ignore",
    "per_file_ignores",
    "exclude",
    "extend_exclude",
    "require_pragma",
    "ignore_blocks",
    "use_gitignore",
)
# The KICS settings that hide results. Each other setting sets the output or the
# run, which ForePass sets for itself, so ForePass applies no KICS setting.
_KICS_HIDING = (
    "exclude-queries",
    "exclude-paths",
    "exclude-severities",
    "exclude-categories",
    "exclude-results",
    "include-queries",
    "type",
    "fail-on",
    "ignore-on-exit",
)

# The places where dclint looks for its settings, in the order that cosmiconfig 9
# searches them for cosmiconfigSync("dclint"). dclint reads only the first one
# that exists, in the folder it runs in. ForePass reads the JSON and YAML forms.
# It never runs a target's JavaScript or TypeScript, so it reads none of those.
DCLINT_PLACES = (
    "package.json",
    ".dclintrc",
    ".dclintrc.json",
    ".dclintrc.yaml",
    ".dclintrc.yml",
    ".dclintrc.js",
    ".dclintrc.ts",
    ".dclintrc.cjs",
    ".config/dclintrc",
    ".config/dclintrc.json",
    ".config/dclintrc.yaml",
    ".config/dclintrc.yml",
    ".config/dclintrc.js",
    ".config/dclintrc.ts",
    ".config/dclintrc.cjs",
    "dclint.config.js",
    "dclint.config.ts",
    "dclint.config.cjs",
)
DCLINT_SCRIPT_SUFFIXES = (".js", ".ts", ".cjs", ".mjs")
# The file names of the dclint settings places.
DCLINT_NAMES = tuple(dict.fromkeys(place.rpartition("/")[2] for place in DCLINT_PLACES if place != "package.json"))
# Each dclint 3.1.0 rule, and the level that ForePass runs it at: 0 off, 1 warning,
# 2 error. ForePass runs each rule that finds a defect, at dclint's own level. Three
# of them check what another runner also checks, and the merged view of a run
# counts such a finding once. The rest are style rules, which a target can turn on.
DCLINT_RULES = {
    "no-build-and-image": 0,
    "no-duplicate-container-names": 2,
    "no-duplicate-exported-ports": 2,
    "no-quotes-in-volumes": 0,
    "no-unbound-port-interfaces": 1,
    "no-version-field": 1,
    "require-project-name-field": 0,
    "require-quotes-in-ports": 0,
    "service-container-name-regex": 0,
    "service-dependencies-alphabetical-order": 0,
    "service-image-require-explicit-tag": 2,
    "service-keys-order": 0,
    "service-ports-alphabetical-order": 0,
    "services-alphabetical-order": 0,
    "top-level-properties-order": 0,
}
# The options of each dclint 3.1.0 rule that takes options, with a check of each value.
DCLINT_SERVICE_KEY_GROUPS = frozenset(
    {
        "Core Definitions", "Service Dependencies", "Data Management and Configuration",
        "Environment Configuration", "Networking", "Runtime Behavior", "Operational Metadata",
        "Security and Execution Context", "Other",
    }
)
DCLINT_TOP_LEVEL_KEYS = frozenset(
    {"x-properties", "version", "name", "include", "services", "networks", "volumes", "secrets", "configs"}
)
# The tags that dclint's explicit-tag rule prohibits by default, from
# src/rules/service-image-require-explicit-tag-rule.ts of v3.1.0.
DCLINT_DEFAULT_PROHIBITED_TAGS = ("latest", "stable", "edge", "test", "nightly", "dev", "beta", "canary", "lts")

# The dialects of the pinned SQLFluff, listed by `sqlfluff dialects` in 4.6.0.
SQLFLUFF_DIALECTS = frozenset(
    {
        "ansi", "athena", "bigquery", "clickhouse", "databricks", "db2", "doris", "duckdb", "exasol",
        "flink", "greenplum", "hive", "impala", "mariadb", "materialize", "mysql", "oracle", "postgres",
        "redshift", "snowflake", "soql", "sparksql", "sqlite", "starrocks", "teradata", "trino", "tsql",
        "vertica",
    }
)
# The placeholder styles of the pinned SQLFluff, from KNOWN_STYLES in
# sqlfluff.core.templaters.placeholder of 4.6.0. Any other style stops SQLFluff.
SQLFLUFF_PARAM_STYLES = frozenset(
    {
        "ampersand", "colon", "colon_nospaces", "colon_optional_quotes", "databricks", "dollar",
        "dollar_surround", "flyway_var", "numeric_colon", "numeric_dollar", "percent", "pyformat",
        "question_mark",
    }
)
# The SQLFluff settings that hide findings.
_SQLFLUFF_HIDING = ("rules", "exclude_rules", "ignore")

# The label types that the pinned hadolint accepts, from readEitherLabelType in
# src/Hadolint/Rule.hs of v2.16.1. Any other type makes hadolint reject the
# whole config.
HADOLINT_LABEL_TYPES = frozenset({"", "email", "hash", "text", "rfc3339", "semver", "spdx", "url"})
_HADOLINT_CODE = re.compile(r"^(?:DL|SC)\d{4}$")

# The tools that read a settings file only at the target root.
ROOT_ONLY_NAMES = frozenset(HADOLINT_NAMES + GITLEAKS_NAMES + KICS_NAMES)

# The Python versions that the pinned Ruff accepts as a target version.
RUFF_TARGET_VERSIONS = frozenset(f"py3{minor}" for minor in range(7, 16))

# The prefix of each rule that ForePass takes from a target's gitleaks config,
# so a target rule never replaces a default rule of the same name.
GITLEAKS_TARGET_PREFIX = "target-"


@dataclasses.dataclass(frozen=True)
class Review:
    """What ForePass did with one settings file.

    Attributes:
        tool: The tool that reads the file.
        kept: The settings that ForePass passes to the tool.
        hiding: The settings that ForePass dropped because they hide findings.
        unreadable: True when the file did not parse, so ForePass used none of it.
    """

    tool: str
    kept: tuple[str, ...] = ()
    hiding: tuple[str, ...] = ()
    unreadable: bool = False


def read_text(path: Path) -> str | None:
    """Reads a settings file, or returns None for a link, a large file, or an unreadable one."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SETTINGS_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def review(name: str, parent: str, text: str) -> list[Review]:
    """Reviews a settings file by its name, one review for each tool that reads it.

    Args:
        name: The file name.
        parent: The name of the folder that holds it. An actionlint config is
            read only in a `.github` folder.
        text: The file contents.

    Returns:
        A review for each tool that reads such a file, or an empty list. A
        `pyproject.toml` can hold settings for both Ruff and SQLFluff.
    """
    reviews: list[Review] = []
    if name in HADOLINT_NAMES:
        reviews.append(hadolint_config(text)[1])
    if name in ACTIONLINT_NAMES and parent == ".github":
        reviews.append(actionlint_config(text)[1])
    if name in SHELLCHECK_NAMES:
        reviews.append(shellcheck_rc(text)[1])
    if name in RUFF_NAMES:
        reviews.append(ruff_settings(name, text)[1])
    if name in GITLEAKS_NAMES:
        reviews.append(gitleaks_rules(text)[1])
    if name in SQLFLUFF_NAMES:
        sqlfluff = sqlfluff_config(name, text)[1]
        if sqlfluff is not None:
            reviews.append(sqlfluff)
    if name in KICS_NAMES:
        reviews.append(kics_config(text))
    if name in OSV_SCANNER_NAMES:
        reviews.append(osv_scanner_config(text)[1])
    if name in DJLINT_NAMES or name == "pyproject.toml":
        djlint = djlint_settings(name, text)
        if djlint is not None:
            reviews.append(djlint)
    if name == "package.json" or name in DCLINT_NAMES:
        place = f"{parent}/{name}" if parent == ".config" else name
        if is_dclint_settings(place, text):
            reviews.append(dclint_config(place, text)[1])
    return reviews


def hadolint_config(text: str) -> tuple[dict, Review]:
    """Returns the hadolint config that ForePass passes, from a target's `.hadolint.yaml`.

    Kept: `trustedRegistries`, `label-schema`, `strict-labels`, and
    `override.error`, which add checks or raise a level. Dropped as hiding:
    `ignored`, the other levels of `override`, which can lower a level,
    `failure-threshold`, and `no-fail`. Output settings, such as `format`, are
    ForePass's own.
    """
    data = _yaml_mapping(text)
    if data is None:
        return {}, Review("hadolint", unreadable=True)
    config: dict = {}
    registries = _strings(data.get("trustedRegistries"))
    if registries:
        config["trustedRegistries"] = registries
    schema = data.get("label-schema")
    if isinstance(schema, dict):
        labels = {
            key: value
            for key, value in schema.items()
            if isinstance(key, str) and isinstance(value, str) and value in HADOLINT_LABEL_TYPES
        }
        if labels:
            config["label-schema"] = labels
    if isinstance(data.get("strict-labels"), bool):
        config["strict-labels"] = data["strict-labels"]
    override = data.get("override")
    raised = _strings(override.get("error")) if isinstance(override, dict) else []
    raised = [code for code in raised if _HADOLINT_CODE.match(code)]
    if raised:
        config["override"] = {"error": raised}
    hiding = [key for key in ("ignored", "failure-threshold", "no-fail") if data.get(key)]
    if isinstance(override, dict):
        hiding += [f"override.{level}" for level in ("warning", "info", "style") if override.get(level)]
    kept = [key if key != "override" else "override.error" for key in config]
    return config, Review("hadolint", kept=tuple(kept), hiding=tuple(hiding))


def actionlint_config(text: str) -> tuple[dict, Review]:
    """Returns the actionlint config that ForePass passes, from a target's `.github/actionlint.yaml`.

    Kept: `self-hosted-runner.labels` and `config-variables`, facts about the
    target. Dropped as hiding: the `ignore` patterns under `paths`.
    """
    data = _yaml_mapping(text)
    if data is None:
        return {}, Review("actionlint", unreadable=True)
    config: dict = {}
    runner = data.get("self-hosted-runner")
    labels = _strings(runner.get("labels")) if isinstance(runner, dict) else []
    if labels:
        config["self-hosted-runner"] = {"labels": labels}
    variables = data.get("config-variables")
    if isinstance(variables, list):
        config["config-variables"] = _strings(variables)
    paths = data.get("paths")
    ignores = isinstance(paths, dict) and any(
        isinstance(entry, dict) and entry.get("ignore") for entry in paths.values())
    kept = [key if key != "self-hosted-runner" else "self-hosted-runner.labels" for key in config]
    return config, Review("actionlint", kept=tuple(kept), hiding=("paths.ignore",) if ignores else ())


# A key=value pair of a ShellCheck rc line. A value can be quoted since 0.9.0.
_RC_PAIR = re.compile(r"""([A-Za-z][\w-]*)=("[^"]*"|'[^']*'|[^\s#]+)""")
# The rc keys that describe the target or add checks.
_RC_KEPT = ("shell", "source-path", "external-sources", "enable")


def shellcheck_rc(text: str) -> tuple[str, Review]:
    """Returns the rc file that ForePass passes to ShellCheck, from a target's `.shellcheckrc`.

    Kept: `shell`, `source-path`, `external-sources`, and `enable`.
    Dropped as hiding: `disable`, and `extended-analysis` set to anything
    but `full`, which turns off part of the analysis.
    """
    kept_lines: list[str] = []
    kept: list[str] = []
    hiding: list[str] = []
    for line in text.splitlines():
        # A comment runs from a "#" at the start of the line or after a space.
        body = re.split(r"(?:^|\s)#", line, maxsplit=1)[0]
        for key, value in _RC_PAIR.findall(body):
            if key in _RC_KEPT or (key == "extended-analysis" and value.strip("'\"") == "full"):
                kept_lines.append(f"{key}={value}")
                kept.append(key)
            elif key in ("disable", "extended-analysis"):
                hiding.append(key)
    content = "".join(f"{line}\n" for line in kept_lines)
    return content, Review("shellcheck", kept=tuple(dict.fromkeys(kept)), hiding=tuple(dict.fromkeys(hiding)))


# The Ruff settings that hide findings, at the top level or under [lint].
_RUFF_HIDING = ("ignore", "extend-ignore", "per-file-ignores", "extend-per-file-ignores", "exclude", "extend-exclude")
# A lower bound in requires-python, such as ">=3.11" or "~=3.10".
_REQUIRES_PYTHON = re.compile(r"(?:>=|~=|==)\s*3\.(\d+)")


def ruff_settings(name: str, text: str, sibling_pyproject: str | None = None) -> tuple[str, Review]:
    """Returns the Ruff config file that ForePass mounts over a target's own.

    ForePass replaces each Ruff config file in the target with one that keeps
    only the target version, so Ruff checks each folder for the Python version
    it declares. The version comes from `target-version`, or from the lower
    bound of `requires-python` in the `pyproject.toml` of the same folder.
    Dropped as hiding: the ignore and exclude settings.

    Args:
        name: The file name: pyproject.toml, ruff.toml, or .ruff.toml.
        text: The file contents.
        sibling_pyproject: For a ruff.toml, the pyproject.toml of the same folder, if any.

    Returns:
        The replacement file, and a review. A file that does not parse is
        replaced by an empty one, so Ruff still runs.
    """
    data = _toml(text)
    if data is None:
        return "", Review("ruff", unreadable=True)
    if name == "pyproject.toml":
        tool = data.get("tool")
        ruff = tool.get("ruff") if isinstance(tool, dict) else None
        version = _ruff_version(ruff) or _requires_python(data)
        if not isinstance(ruff, dict) and version is None:
            # Not a Ruff config, and nothing for Ruff in it.
            return "", Review("ruff")
        content = "[tool.ruff]\n" + (f'target-version = "{version}"\n' if version else "")
        return content, Review("ruff", kept=("target-version",) if version else (), hiding=_ruff_hiding(ruff))
    version = _ruff_version(data)
    if version is None and sibling_pyproject is not None:
        version = _requires_python(_toml(sibling_pyproject) or {})
    content = f'target-version = "{version}"\n' if version else ""
    return content, Review("ruff", kept=("target-version",) if version else (), hiding=_ruff_hiding(data))


def sqlfluff_config(name: str, text: str) -> tuple[str, Review | None]:
    """Returns the SQLFluff config file that ForePass writes in place of a target's own.

    Kept: the `dialect`, and the `placeholder` templater with its settings,
    which say how the target writes its SQL. The `jinja` and `python`
    templaters are dropped, because they run template code from the target.
    Dropped as hiding: `rules`, `exclude_rules`, and `ignore`.

    Args:
        name: The file name: .sqlfluff, setup.cfg, tox.ini, pep8.ini, or pyproject.toml.
        text: The file contents.

    Returns:
        The file to write, in the same format, and a review. The review is None
        when the file holds no SQLFluff section, such as a setup.cfg for
        another tool, so SQLFluff reads nothing from it.
    """
    if name == "pyproject.toml":
        data = _toml(text)
        if data is None:
            return "", None
        tool = data.get("tool")
        section = tool.get("sqlfluff") if isinstance(tool, dict) else None
        if not isinstance(section, dict):
            return "", None
        core = section.get("core") if isinstance(section.get("core"), dict) else {}
        templater = section.get("templater")
        placeholder = templater.get("placeholder") if isinstance(templater, dict) else None
        kept_core, placeholder_values, hiding = _sqlfluff_split(core, placeholder)
        lines = ["[tool.sqlfluff.core]"] + [f"{key} = {json.dumps(value)}" for key, value in kept_core.items()]
        if placeholder_values:
            lines.append("[tool.sqlfluff.templater.placeholder]")
            lines += [f"{json.dumps(key)} = {json.dumps(value)}" for key, value in placeholder_values.items()]
        return "\n".join(lines) + "\n", Review("sqlfluff", kept=tuple(kept_core), hiding=hiding)
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        if name == ".sqlfluff":
            return "", Review("sqlfluff", unreadable=True)
        return "", None
    if not parser.has_section("sqlfluff"):
        if name == ".sqlfluff":
            return "", Review("sqlfluff")
        return "", None
    core = dict(parser.items("sqlfluff"))
    placeholder = (
        dict(parser.items("sqlfluff:templater:placeholder"))
        if parser.has_section("sqlfluff:templater:placeholder") else None
    )
    kept_core, placeholder_values, hiding = _sqlfluff_split(core, placeholder)
    lines = ["[sqlfluff]"] + [f"{key} = {value}" for key, value in kept_core.items()]
    if placeholder_values:
        lines.append("[sqlfluff:templater:placeholder]")
        lines += [f"{key} = {value}" for key, value in placeholder_values.items()]
    return "\n".join(lines) + "\n", Review("sqlfluff", kept=tuple(kept_core), hiding=hiding)


def sqlfluff_templater(content: str) -> str:
    """Returns the templater lines of a kept SQLFluff config, in the ini format, or an empty string.

    SQLFluff takes the templater only from the folder where it runs, so the
    runner moves the templater of the target root's settings to the top.
    """
    if not content.startswith("[tool.sqlfluff"):
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(content)
        core = dict(parser.items("sqlfluff")) if parser.has_section("sqlfluff") else {}
        section = "sqlfluff:templater:placeholder"
        values = dict(parser.items(section)) if parser.has_section(section) else {}
    else:
        data = tomllib.loads(content)
        sqlfluff = data.get("tool", {}).get("sqlfluff", {})
        core = sqlfluff.get("core", {})
        values = sqlfluff.get("templater", {}).get("placeholder", {})
    if core.get("templater") != "placeholder" or not values:
        return ""
    lines = ["templater = placeholder", "", "[sqlfluff:templater:placeholder]"]
    lines += [f"{key} = {value}" for key, value in values.items()]
    return "\n".join(lines) + "\n"


def _sqlfluff_split(core: dict, placeholder: object) -> tuple[dict, dict, tuple[str, ...]]:
    """Splits SQLFluff core settings into the kept ones, the placeholder settings, and the hiding keys."""
    kept: dict = {}
    dialect = core.get("dialect")
    if isinstance(dialect, str) and dialect.strip() in SQLFLUFF_DIALECTS:
        kept["dialect"] = dialect.strip()
    values: dict = {}
    templater = core.get("templater")
    style = placeholder.get("param_style") if isinstance(placeholder, dict) else None
    if isinstance(templater, str) and templater.strip() == "placeholder" and style in SQLFLUFF_PARAM_STYLES:
        # The style, and the value of each named parameter. A custom
        # param_regex is dropped, since one that does not compile stops SQLFluff.
        kept["templater"] = "placeholder"
        values = {
            key: value
            for key, value in placeholder.items()
            if isinstance(key, str)
            and isinstance(value, str)
            and key != "param_regex"
            and re.fullmatch(r"[A-Za-z_]\w*", key)
            and "\n" not in value
        }
    hiding = tuple(key for key in _SQLFLUFF_HIDING if core.get(key))
    return kept, values, hiding


def gitleaks_rules(text: str) -> tuple[list[dict], Review]:
    """Returns the rules of a target's `.gitleaks.toml` that ForePass adds to its own config.

    Kept: each `[[rules]]` entry, as an added rule. Its identifier gets the
    prefix "target-", so it never replaces a default rule of the same name.
    Dropped as hiding: each allowlist, `extend.disabledRules`, and
    `extend.useDefault = false`.
    """
    data = _toml(text)
    if data is None:
        return [], Review("gitleaks", unreadable=True)
    rules: list[dict] = []
    hiding: list[str] = []
    for entry in data.get("rules", []) if isinstance(data.get("rules"), list) else []:
        rule = _gitleaks_rule(entry)
        if rule is not None:
            rules.append(rule)
        if isinstance(entry, dict) and (entry.get("allowlist") or entry.get("allowlists")):
            hiding.append("rules.allowlists")
    hiding += [key for key in ("allowlist", "allowlists") if data.get(key)]
    extend = data.get("extend")
    if isinstance(extend, dict):
        if extend.get("disabledRules"):
            hiding.append("extend.disabledRules")
        if extend.get("useDefault") is False:
            hiding.append("extend.useDefault")
    kept = ("rules",) if rules else ()
    return rules, Review("gitleaks", kept=kept, hiding=tuple(dict.fromkeys(hiding)))


def gitleaks_rules_toml(rules: list[dict]) -> str:
    """Writes gitleaks rules as TOML `[[rules]]` tables."""
    blocks = []
    for rule in rules:
        lines = ["[[rules]]"]
        for key, value in rule.items():
            lines.append(f"{key} = {_toml_value(value)}")
        blocks.append("\n".join(lines) + "\n")
    return "\n".join(blocks)


def _gitleaks_rule(entry: object) -> dict | None:
    """Returns the fields of one target rule that ForePass keeps, or None when it has no id and no pattern."""
    if not isinstance(entry, dict) or not isinstance(entry.get("id"), str) or not entry["id"].strip():
        return None
    regex, path = entry.get("regex"), entry.get("path")
    if not isinstance(regex, str) and not isinstance(path, str):
        return None
    rule: dict = {"id": f"{GITLEAKS_TARGET_PREFIX}{entry['id'].strip()}"}
    for key in ("description", "regex", "path"):
        if isinstance(entry.get(key), str):
            rule[key] = entry[key]
    if isinstance(entry.get("secretGroup"), int) and not isinstance(entry["secretGroup"], bool):
        rule["secretGroup"] = entry["secretGroup"]
    if isinstance(entry.get("entropy"), (int, float)) and not isinstance(entry["entropy"], bool):
        rule["entropy"] = float(entry["entropy"])
    for key in ("keywords", "tags"):
        values = _strings(entry.get(key))
        if values:
            rule[key] = values
    return rule


def _toml_value(value: object) -> str:
    """Writes a string, a number, or a list of strings as a TOML value."""
    if isinstance(value, str):
        # A JSON string is a valid TOML basic string.
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(json.dumps(item) for item in value) + "]"
    return repr(value)


def _ruff_version(settings: object) -> str | None:
    """Returns a valid target-version from Ruff settings, or None."""
    if not isinstance(settings, dict):
        return None
    version = settings.get("target-version")
    return version if isinstance(version, str) and version in RUFF_TARGET_VERSIONS else None


def _requires_python(data: dict) -> str | None:
    """Returns the lowest Python version that requires-python allows, as a Ruff target version, or None."""
    project = data.get("project")
    spec = project.get("requires-python") if isinstance(project, dict) else None
    if not isinstance(spec, str):
        return None
    minors = [int(minor) for minor in _REQUIRES_PYTHON.findall(spec)]
    candidates = [f"py3{minor}" for minor in minors if f"py3{minor}" in RUFF_TARGET_VERSIONS]
    return min(candidates, key=lambda version: int(version[3:])) if candidates else None


def _ruff_hiding(settings: object) -> tuple[str, ...]:
    """Returns the Ruff settings that hide findings, at the top level or under [lint]."""
    if not isinstance(settings, dict):
        return ()
    found = [key for key in _RUFF_HIDING if settings.get(key)]
    lint = settings.get("lint")
    if isinstance(lint, dict):
        found += [f"lint.{key}" for key in _RUFF_HIDING if lint.get(key)]
    return tuple(found)


def osv_scanner_config(text: str) -> tuple[str, Review]:
    """Returns the osv-scanner.toml that ForePass passes, from a target's file of that name.

    It keeps `GoVersionOverride` and `ScanGoModVersion`, which describe the target. It drops `IgnoredVulns` and
    `PackageOverrides`, which hide a vulnerability or a package, per decision D36.
    """
    data = _toml(text)
    if data is None:
        return "", Review("osv-scanner", unreadable=True)
    lines: list[str] = []
    kept: list[str] = []
    for key in _OSV_KEPT:
        value = data.get(key)
        if isinstance(value, bool):
            lines.append(f"{key} = {'true' if value else 'false'}")
        elif isinstance(value, str) and re.fullmatch(r"[0-9][0-9A-Za-z.\-+]{0,40}", value):
            lines.append(f'{key} = "{value}"')
        else:
            continue
        kept.append(key)
    hiding = tuple(key for key in _OSV_HIDING if data.get(key))
    return "".join(line + "\n" for line in lines), Review("osv-scanner", kept=tuple(kept), hiding=hiding)


def kics_config(text: str) -> Review:
    """Reviews a target's `kics.config`, which can be JSON, YAML, TOML, or HCL.

    ForePass applies none of it: each setting hides results or sets the output.
    A file that is not JSON, YAML, or TOML, such as HCL, is unreadable to
    ForePass, which never needs it.
    """
    data = _yaml_mapping(text)
    if data is None:
        data = _toml(text)
    if not isinstance(data, dict):
        return Review("kics", unreadable=True)
    return Review("kics", hiding=tuple(key for key in _KICS_HIDING if data.get(key)))


def djlint_settings(name: str, text: str) -> Review | None:
    """Reviews a target's djLint settings, or returns None when the file holds none.

    ForePass keeps `custom_blocks` and `custom_html`, which name the target's
    own tags, and drops each setting that hides a finding, such as `ignore`.
    The other settings are about style, which ForePass does not check.
    """
    try:
        if name == "pyproject.toml":
            tool = tomllib.loads(text).get("tool")
            data = tool.get("djlint") if isinstance(tool, dict) else None
            if not data:
                return None
        elif name == ".djlintrc":
            data = json.loads(text)
        else:
            data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, json.JSONDecodeError):
        return None if name == "pyproject.toml" else Review("djlint", unreadable=True)
    if not isinstance(data, dict):
        return Review("djlint", unreadable=True)
    keys = {str(key).replace("-", "_") for key in data}
    return Review(
        "djlint",
        kept=tuple(key for key in DJLINT_KEPT if key in keys),
        hiding=tuple(key for key in DJLINT_HIDING if key in keys),
    )


def dclint_place(relative: str) -> str | None:
    """Returns the dclint settings place of a target-relative path, or None when dclint never reads it."""
    return relative if relative in DCLINT_PLACES else None


def is_dclint_settings(relative: str, text: str | None = None) -> bool:
    """Returns whether a path, at any depth, has the name of a dclint settings place.

    A `package.json` counts only when it has a `dclint` key.
    """
    name = relative.rpartition("/")[2]
    if name == "package.json":
        if text is None:
            return False
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return False
        return isinstance(data, dict) and "dclint" in data
    if name in DCLINT_NAMES and name.startswith("dclintrc"):
        return relative.rpartition("/")[0].rpartition("/")[2] == ".config"
    return name in DCLINT_NAMES


def dclint_config(place: str, text: str) -> tuple[dict, Review]:
    """Returns the dclint config that ForePass passes, from a target's dclint settings.

    Kept: a rule that ForePass runs off and the target turns on, with the
    options that dclint 3.1.0 accepts for it, a higher level for a rule that
    ForePass runs, and more tags for the explicit-tag rule, which ForePass adds
    to the default tags. Dropped as hiding: a rule turned off or lowered, a
    shorter tag list, `exclude`, and `quiet`.

    Args:
        place: The settings place, such as `.dclintrc` or `package.json`.
        text: The file contents.
    """
    forepass_rules = DCLINT_RULES
    if place.endswith(DCLINT_SCRIPT_SUFFIXES):
        return {}, Review("dclint", unreadable=True)
    if place == "package.json":
        try:
            package = json.loads(text)
        except json.JSONDecodeError:
            return {}, Review("dclint", unreadable=True)
        data = package.get("dclint") if isinstance(package, dict) else None
        if data is None:
            return {}, Review("dclint")
    else:
        data = _yaml_mapping(text)
    if not isinstance(data, dict):
        return {}, Review("dclint", unreadable=True)
    rules = dict(forepass_rules)
    options: dict[str, dict] = {}
    kept: list[str] = []
    hiding = [key for key in ("exclude", "quiet") if data.get(key)]
    target_rules = data.get("rules") if isinstance(data.get("rules"), dict) else {}
    for name, value in sorted(target_rules.items()):
        if not isinstance(name, str) or name not in forepass_rules:
            continue
        level, given = _dclint_level(value)
        if level is None:
            continue
        if level < forepass_rules[name]:
            hiding.append(f"rules.{name}")
        elif level > forepass_rules[name]:
            rules[name] = level
            kept.append(f"rules.{name}")
        checked, shortened = _dclint_options(name, given)
        if shortened:
            hiding.append(f"rules.{name}.prohibitedTags")
        if checked and rules[name]:
            options[name] = checked
            kept.append(f"rules.{name} options")
    config_rules: dict = {
        name: [level, options[name]] if name in options and level else level for name, level in rules.items()
    }
    return {"rules": config_rules}, Review("dclint", kept=tuple(kept), hiding=tuple(hiding))


def _dclint_level(value: object) -> tuple[int | None, object]:
    """Returns the level and the options of a dclint rule setting, such as 2 or [2, {...}]."""
    if isinstance(value, int) and not isinstance(value, bool) and value in (0, 1, 2):
        return value, None
    if isinstance(value, list) and len(value) == 2 and value[0] in (0, 1, 2) and not isinstance(value[0], bool):
        return value[0], value[1]
    return None, None


def _dclint_options(name: str, given: object) -> tuple[dict, bool]:
    """Returns the options of a dclint rule that dclint 3.1.0 accepts, and whether a tag list was shortened."""
    if not isinstance(given, dict):
        given = {}
    if name == "service-image-require-explicit-tag":
        tags = [tag for tag in _strings(given.get("prohibitedTags")) if tag and len(tag) <= 128]
        added = [tag for tag in tags if tag not in DCLINT_DEFAULT_PROHIBITED_TAGS]
        shortened = "prohibitedTags" in given and not set(DCLINT_DEFAULT_PROHIBITED_TAGS) <= set(tags)
        merged = [*DCLINT_DEFAULT_PROHIBITED_TAGS, *dict.fromkeys(added)]
        return ({"prohibitedTags": merged} if added else {}), shortened
    if name == "require-quotes-in-ports" and given.get("quoteType") in ("single", "double"):
        return {"quoteType": given["quoteType"]}, False
    if name == "no-build-and-image" and isinstance(given.get("checkPullPolicy"), bool):
        return {"checkPullPolicy": given["checkPullPolicy"]}, False
    if name == "top-level-properties-order":
        order = _strings(given.get("customOrder"))
        if order and all(key in DCLINT_TOP_LEVEL_KEYS for key in order):
            return {"customOrder": order}, False
    if name == "service-keys-order":
        checked: dict = {}
        order = _strings(given.get("groupOrder"))
        if order and all(group in DCLINT_SERVICE_KEY_GROUPS for group in order):
            checked["groupOrder"] = order
        groups = given.get("groups")
        if isinstance(groups, dict) and groups and all(
            key in DCLINT_SERVICE_KEY_GROUPS and isinstance(keys, list) and all(isinstance(k, str) for k in keys)
            for key, keys in groups.items()
        ):
            checked["groups"] = groups
        return checked, False
    return {}, False


def _yaml_mapping(text: str) -> dict | None:
    """Parses YAML with ForePass's safe loader, or returns None when it does not parse to a mapping.

    An empty file is an empty mapping.
    """
    try:
        data = safe_yaml.load(text)
    except yaml.YAMLError:
        return None
    if data is None:
        return {}
    return data if isinstance(data, dict) else None


def _toml(text: str) -> dict | None:
    """Parses TOML, or returns None when it does not parse."""
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None


def _strings(value: object) -> list[str]:
    """Returns the strings of a list, or an empty list."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]
