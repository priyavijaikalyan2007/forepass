# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: cdd4c905-ab5e-4c45-af0b-4f3c2d05fd1c
# Created: 2026

# COMPONENT: ForePassTemplateJsRunner
# PURPOSE: Compiles each Nunjucks, Handlebars, and EJS template of the target, without rendering it, for T19-01.
# RELATES: [[ForePassTemplateRunner]] [[ForePassTemplateJsCheck]]
# FLOW: code track -> TemplateJsRunner.run -> scratch copy -> forepass/template-js container -> JSON lines -> SARIF
# SECURITY: Each tool compiles or parses a template and never runs it, offline, as a user that is not root.

"""The runner of the Nunjucks, Handlebars, and EJS checks.

One image holds Nunjucks 3.2.4, Handlebars 4.7.10, and ejs-lint 2.0.1. Each
finding names its own tool:

- `nunjucks.syntax-error`, an error, when the template does not compile.
  `nunjucks.unknown-tag` and `nunjucks.unknown-filter`, warnings, for a
  name that neither Nunjucks nor the settings `template_tags` and
  `template_filters` know, per decision Q11 of research 10. Nunjucks checks a
  filter only when the template renders, so the check reads each filter name
  from the parsed template.
- `handlebars.syntax-error`, an error, when the template does not compile.
  The message leaves out the source line that Handlebars quotes.
- `ejs-lint.syntax-error`, an error, when a tag or its JavaScript does not parse.
"""

from forepass.core import sarif
from forepass.runners import base
from forepass.runners.code_security import templates

_TOOLS = {"nunjucks": "nunjucks", "handlebars": "handlebars", "ejs-lint": "ejs-lint"}
_LABELS = {"nunjucks": "Nunjucks", "handlebars": "Handlebars", "ejs-lint": "ejs-lint"}
_KINDS = {"unknown-tag": "tag", "unknown-filter": "filter"}


def to_findings(output: templates.Output) -> list[tuple[str, sarif.Finding]]:
    """Converts the lines of the check to findings, each under its own tool."""
    findings = []
    for record in output.findings:
        tool, _, rule = str(record["rule"]).partition(".")
        if tool not in _TOOLS:
            continue
        kind = _KINDS.get(rule)
        if kind is not None:
            name = templates.name_of(record.get("name"))
            message = (
                f"Nunjucks does not know the {kind} '{name}'. If the application adds it, list it in the setting"
                f" template_{kind}s. Otherwise it fails when the template renders."
            )
            level = "warning"
        else:
            rule = "syntax-error"
            message = f"{_LABELS[tool]} cannot compile the template: {templates.clean(record.get('message'))}"
            level = "error"
        findings.append(
            (
                _TOOLS[tool],
                sarif.Finding(
                    rule_id=f"{tool}.{rule}",
                    message=message,
                    uri=str(record["file"]),
                    start_line=templates.line_of(record),
                    level=level,
                ),
            )
        )
    return findings


class TemplateJsRunner(templates.TemplateRunner):
    """Runs the ForePass check of Nunjucks, Handlebars, and EJS templates."""

    _TOOL_ID = "template-js"
    _LABEL = "The Nunjucks, Handlebars, and EJS check"
    _ENGINES = frozenset({"nunjucks", "handlebars", "ejs"})
    _INFO_URI = "https://mozilla.github.io/nunjucks/"
    # The check reads only its request, so the container sees no file of the target.
    _INLINE = True

    def _request(self, copied: list[templates.Template], context: base.RunnerContext) -> dict:
        """Returns the request, with the names that the application adds."""
        return {
            **super()._request(copied, context),
            "tags": sorted(self._config.template_tags()),
            "filters": sorted(self._config.template_filters()),
        }

    def _findings(self, output: templates.Output, engines: dict[str, str]) -> list[tuple[str, sarif.Finding]]:
        """Converts the lines of the check."""
        return to_findings(output)
