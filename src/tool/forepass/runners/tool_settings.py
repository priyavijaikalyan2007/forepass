# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7160b5b9-6968-4f2c-98f3-b2e60e56bb52
# Created: 2026

# COMPONENT: ForePassToolSettings
# PURPOSE: Reads a target's own tool settings files and splits each into the settings that ForePass honors and the ones that hide findings.
# RELATES: [[ForePassHadolintRunner]] [[ForePassActionlintRunner]] [[ForePassShellCheckRunner]] [[ForePassRuffRunner]] [[ForePassGitleaksRunner]] [[ForePassSuppressionComments]]
# FLOW: target settings file -> reader -> (settings ForePass passes to the tool, Review)
# SECURITY: Parses untrusted files with yaml.safe_load and tomllib only, caps their size, and keeps only values of the expected types.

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

MAX_SETTINGS_BYTES = 256 * 1024

# The settings files that ForePass reads, by tool. Each one is reviewed by the
# suppression comment finder, and the runner of its tool honors it.
HADOLINT_NAMES = (".hadolint.yaml", ".hadolint.yml")
ACTIONLINT_NAMES = ("actionlint.yaml", "actionlint.yml")
SHELLCHECK_NAMES = (".shellcheckrc", "shellcheckrc")
RUFF_NAMES = ("pyproject.toml", "ruff.toml", ".ruff.toml")
GITLEAKS_NAMES = (".gitleaks.toml",)
SQLFLUFF_NAMES = (".sqlfluff", "setup.cfg", "tox.ini", "pep8.ini", "pyproject.toml")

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
ROOT_ONLY_NAMES = frozenset(HADOLINT_NAMES + GITLEAKS_NAMES)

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
    ignores = isinstance(paths, dict) and any(isinstance(entry, dict) and entry.get("ignore") for entry in paths.values())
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
            if key in _RC_KEPT:
                kept_lines.append(f"{key}={value}")
                kept.append(key)
            elif key == "extended-analysis" and value.strip("'\"") == "full":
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
        dict(parser.items("sqlfluff:templater:placeholder")) if parser.has_section("sqlfluff:templater:placeholder") else None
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


def _yaml_mapping(text: str) -> dict | None:
    """Parses YAML with safe_load, or returns None when it does not parse to a mapping. An empty file is an empty mapping."""
    try:
        data = yaml.safe_load(text)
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
