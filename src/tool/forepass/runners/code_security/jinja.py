# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b8c66b2e-104a-4b1c-abb3-daa9d5fe0f1d
# Created: 2026

# COMPONENT: ForePassJinjaRunner
# PURPOSE: Compiles each Jinja template of the target, without rendering it, for row T19-01.
# RELATES: [[ForePassTemplateRunner]] [[ForePassJinjaCheck]]
# FLOW: code track -> JinjaRunner.run -> scratch copy -> forepass/jinja container -> JSON lines -> SARIF
# SECURITY: Jinja compiles each template to Python source and never runs it, offline, as a user that is not root.

"""The Jinja runner.

The ForePass Jinja check compiles each template with Jinja 3.1.6. It reports:

- `jinja.syntax-error`, an error: the template does not compile, such as an
  unclosed block, crossed blocks, or `=` in place of `==`.
- `jinja.unknown-tag`, `jinja.unknown-filter`, and `jinja.unknown-test`,
  warnings: a name that neither Jinja nor the settings `template_tags`,
  `template_filters`, and `template_tests` know, per decision Q11 of
  research 10. The check then accepts the name, so a defect after it shows.

The check knows the tags of the extensions that ship with Jinja, such as
`{% trans %}`.
"""

from forepass.core import sarif
from forepass.runners import base
from forepass.runners.code_security import templates

RULE_PREFIX = "jinja."
_KINDS = {"unknown-tag": "tag", "unknown-filter": "filter", "unknown-test": "test"}


def to_findings(output: templates.Output) -> list[tuple[str, sarif.Finding]]:
    """Converts the lines of the Jinja check to findings."""
    findings = []
    for record in output.findings:
        rule = str(record["rule"])
        kind = _KINDS.get(rule)
        if kind is not None:
            name = templates.name_of(record.get("name"))
            message = (
                f"Jinja does not know the {kind} '{name}'. If the application adds it, list it in the setting"
                f" template_{kind}s. Otherwise it fails when the template renders."
            )
            level = "warning"
        else:
            rule = "syntax-error"
            message = f"The template does not compile: {templates.clean(record.get('message'))}"
            level = "error"
        findings.append(
            (
                "jinja",
                sarif.Finding(
                    rule_id=f"{RULE_PREFIX}{rule}",
                    message=message,
                    uri=str(record["file"]),
                    start_line=templates.line_of(record),
                    level=level,
                ),
            )
        )
    return findings


class JinjaRunner(templates.TemplateRunner):
    """Runs the ForePass Jinja check on the target's Jinja templates."""

    _TOOL_ID = "jinja"
    _LABEL = "The Jinja check"
    _ENGINES = frozenset({"jinja"})
    _INFO_URI = "https://jinja.palletsprojects.com/"

    def _request(self, copied: list[templates.Template], context: base.RunnerContext) -> dict:
        """Returns the request, with the names that the application adds."""
        return {
            **super()._request(copied, context),
            "tags": sorted(self._config.template_tags()),
            "filters": sorted(self._config.template_filters()),
            "tests": sorted(self._config.template_tests()),
        }

    def _findings(self, output: templates.Output, engines: dict[str, str]) -> list[tuple[str, sarif.Finding]]:
        """Converts the lines of the check."""
        return to_findings(output)
