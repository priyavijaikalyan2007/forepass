#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e619a62c-3a8a-475d-b242-0c497a5999ec
# Created: 2027

# COMPONENT: ForePassDotnetRuleRefresh
# PURPOSE: Rewrites the .NET rule list and the image's global config from the image and Roslynator's metadata (#546).
# RELATES: [[ForePassDotnetRuleDefaults]], [[ForePassDotnetRunner]], [[ForePassCategoryMap]]
# FLOW: image rule table + image baseline log + Roslynator Analyzers.xml -> dotnet-rules.tsv + forepass.globalconfig
# SECURITY: A maintainer runs it on files that the image build wrote and on Roslynator's published metadata.
#   ForePass itself never runs it, so a scan stays offline.

"""Refreshes the .NET rule list and the global config of the .NET image.

Each rule of each analyzer runs, per decision D49 (#545). A rule takes the
default severity that its authors gave it, and a Hidden rule runs as Info, so
the report shows it as a note. Style and naming rules are taste: they run in
the build, and the runner drops their findings unless the setting
`taste_rules` keeps them. A rule stays off only for a recorded reason:

- Roslynator's release marks it as disabled or obsolete.
- It is a FadeOut descriptor, which marks characters inside a finding that its
  parent rule reports, for an editor to fade.
- It is ROS0003, which reports that an enabled rule lacks its option, so it
  describes the analyzer configuration and not the target's code.

The taste rules are the SDK's Naming category and Roslynator's formatting,
style, and naming rules. Roslynator 5 gives each rule the category
"Roslynator", so the labels come from Roslynator 4.3.0, the last release with
categories. A rule added since then is formatting when its ID is in the RCS0
range, as each of the 59 labeled RCS0 rules is, and style when it only applies
a style option that the project must choose.

Build the .NET image first, then copy its table and log out of it:

    docker run --rm --entrypoint cat forepass/dotnet:<version> /forepass/rule-defaults.tsv > rule-defaults.tsv
    docker run --rm --entrypoint cat forepass/dotnet:<version> /forepass/baseline.sarif > baseline.sarif

Fetch `src/Analyzers/Analyzers.xml` and `src/Formatting.Analyzers/Formatting.Analyzers.xml` of Roslynator
v4.3.0, and `src/Analyzers.xml` of the pinned release. Then run, from the repository root:

    PYTHONPATH=src/tool python3 scripts/refresh_dotnet_rules.py rule-defaults.tsv baseline.sarif \\
        Analyzers-4.3.0.xml Formatting-4.3.0.xml Analyzers-5.0.1.xml

Rebuild the image, since it copies the global config, and review the diff.
"""

import json
import re
import sys
from pathlib import Path
from xml.etree import ElementTree

from forepass.normalizer import categories

_ROOT = Path(__file__).resolve().parents[1]
_RULES = _ROOT / "src" / "tool" / "forepass" / "data" / "dotnet-rules.tsv"
_CONFIG = _ROOT / "containers" / "dotnet" / "forepass.globalconfig"
_RULES_GUID = "1fb62855-81b6-4769-9b23-b254fe6b6be2"
_CONFIG_GUID = "581c0df6-7d33-476b-9bf4-4ec36006e531"
_SEVERITY_RANK = {"Hidden": 0, "Info": 1, "Warning": 2, "Error": 3}
# The severity in a global config that reports a rule at its default severity. A Hidden rule runs as Info.
_CONFIG_SEVERITY = {"Hidden": "suggestion", "Info": "suggestion", "Warning": "warning", "Error": "error"}
_TASTE_CATEGORIES = {"Naming", "Style", "Formatting"}
# A document type or an entity can expand without limit or read another file, so a metadata file with one is
# refused, as dependency_check.py refuses one.
_DOCTYPE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


def _header(guid: str, purpose: str) -> list[str]:
    return [
        "# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>",
        "# SPDX-FileCopyrightText: 2026 Outcrop Inc",
        "# SPDX-License-Identifier: GPL-3.0-or-later",
        "# Repository: forepass",
        f"# File GUID: {guid}",
        "# Created: 2026",
        "#",
        *[f"# {line}" if line else "#" for line in purpose.split("\n")],
    ]


def _analyzers(path: str) -> list[ElementTree.Element]:
    text = Path(path).read_text(encoding="utf-8")
    if _DOCTYPE.search(text):
        raise SystemExit(f"{path} declares a document type or an entity, so it is not read.")
    return ElementTree.fromstring(text).findall(".//Analyzer")


def _defaults(table: str) -> dict[str, str]:
    """Returns each rule's default severity, the highest one when two analyzers describe the rule."""
    found: dict[str, str] = {}
    for line in table.splitlines():
        rule, severity, _enabled = line.split("\t")
        if rule not in found or _SEVERITY_RANK[severity] > _SEVERITY_RANK[found[rule]]:
            found[rule] = severity
    return found


def _enabled(table: str) -> dict[str, bool]:
    found: dict[str, bool] = {}
    for line in table.splitlines():
        rule, _severity, enabled = line.split("\t")
        found[rule] = found.get(rule, False) or enabled == "True"
    return found


def _decision(rule: str, category: str, status: str | None, style_option: bool) -> tuple[str, str]:
    """Returns whether the rule runs, is taste, or stays off, with the reason."""
    if rule.endswith("FadeOut"):
        return "off", "fadeout"
    if rule == "ROS0003":
        return "off", "configuration"
    if status:
        return "off", f"release-{status.lower()}"
    if category in _TASTE_CATEGORIES:
        return "taste", category.lower()
    if rule.startswith("RCS") and style_option:
        return "taste", "style"
    return "run", "-"


def main(argv: list[str]) -> int:
    if len(argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    table = Path(argv[1]).read_text(encoding="utf-8")
    run = json.loads(Path(argv[2]).read_text(encoding="utf-8"))["runs"][0]
    log_categories = {rule["id"]: rule.get("properties", {}).get("category") or ""
                      for rule in run["tool"]["driver"]["rules"]}
    # Roslynator 4.3.0 labels its newest rules with the name "Roslynator", which is no category.
    labels = {item.findtext("Id"): item.findtext("Category") for path in argv[3:5] for item in _analyzers(path)
              if item.findtext("Category") not in (None, "", "Roslynator")}
    current = {item.findtext("Id"): item for item in _analyzers(argv[5])}
    defaults, enabled = _defaults(table), _enabled(table)

    rows, config = [], []
    for rule in sorted(defaults):
        base = rule.removesuffix("FadeOut")
        item = current.get(base)
        style_option = item is not None and any(
            option.get("IsRequired", "").lower() == "true" for option in item.findall("ConfigOptions/Option"))
        if rule.startswith("RCS"):
            category = labels.get(base) or ("Formatting" if rule.startswith("RCS0") else
                                            "Style" if style_option else "")
        else:
            category = log_categories.get(rule, "")
        status = item.findtext("Status") if item is not None else None
        decision, reason = _decision(rule, category, status, style_option and not labels.get(base))
        severity = defaults[rule]
        rows.append("\t".join((rule, category or "-", severity, "on" if enabled[rule] else "off", decision, reason)))
        if decision == "off":
            config.append(f"dotnet_diagnostic.{rule}.severity = none")
        elif rule in categories.DOTNET_LOGIC_RULES or rule in categories.DOTNET_DISPOSE_RULES:
            config.append(f"dotnet_diagnostic.{rule}.severity = "
                          f"{_CONFIG_SEVERITY[max(severity, 'Warning', key=_SEVERITY_RANK.get)]}")
        else:
            config.append(f"dotnet_diagnostic.{rule}.severity = {_CONFIG_SEVERITY[severity]}")

    _RULES.write_text("\n".join([*_header(_RULES_GUID, (
        "Each analyzer rule of the .NET image, from scripts/refresh_dotnet_rules.py (#546): its ID, the category that\n"
        "its analyzer gives it, its default severity, \"on\" when it is enabled by default, whether ForePass runs it,\n"
        "and the reason. \"run\" runs and reports. \"taste\" runs, and the runner drops its findings unless the\n"
        "setting taste_rules keeps them. \"off\" stays off. Roslynator's categories come from its release 4.3.0.\n"
        "An image test checks this file against the image.")), *rows, ""]), encoding="utf-8")
    _CONFIG.write_text("\n".join([*_header(_CONFIG_GUID, (
        "The severity of each analyzer rule of the .NET image, from scripts/refresh_dotnet_rules.py (#546).\n"
        "\n"
        "Each rule runs at the default severity that its authors gave it, per decision D49. A Hidden rule runs as a\n"
        "suggestion, so the report shows it as a note. The logic rules of row T19-01 and the dispose rules of row\n"
        "T08-12 run as warnings at least. A rule is none only for the reason in dotnet-rules.tsv. analyzers.props\n"
        "adds this file to every compilation in the scan. A target .editorconfig still outranks it, and the runner\n"
        "reports each rule that a target lowers as a note.")), "is_global = true", *config, ""]), encoding="utf-8")
    print(f"{len(rows)} rules: " + ", ".join(
        f"{sum(row.split(chr(9))[4] == kind for row in rows)} {kind}" for kind in ("run", "taste", "off")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
