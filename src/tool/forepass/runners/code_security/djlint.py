# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: fa199e03-6518-469e-bee3-9d5ecaea69ee
# Created: 2026

# COMPONENT: ForePassDjlintRunner
# PURPOSE: Runs djLint's template defect rules on the target's Jinja, Nunjucks, and Handlebars templates.
# RELATES: [[ForePassTemplateRunner]] [[ForePassDjlintCheck]]
# FLOW: code track -> DjlintRunner.run -> scratch copy with djLint settings -> container -> JSON lines -> SARIF
# SECURITY: The wrapper never loads a target's Python rule module, and drops each setting that hides a finding.
#           It runs offline, as a user that is not root.

"""The djLint runner, for row T19-01.

ForePass runs djLint 1.54.8 with only its template rules that find a defect:

- Errors: T027, an unclosed string. T034, `}%` in place of `%}`. T038, a block
  with no end tag. T039, an unclosed tag. T040, an empty template name. T043,
  a block name used twice. T044, a statement keyword in an output tag.
- Warnings: T041, `extends` after other content. T042, content outside a
  block in a child template, which never renders. T045, a template tag in an
  HTML comment, which still runs.

Its other rules are style, and do not run. The profile follows the engine of
each file. Per decision D36, the target's djLint settings keep `custom_blocks`,
`custom_html`, and the pattern rules of `.djlint_rules.yaml`. A custom rule is
a warning in category 12. ForePass drops each setting that hides a finding,
such as `ignore`, and never loads a rule's `python_module`.

djLint honors `djlint:off` comments. In the modes `forepass` and `never`, the
check reads each template without them.
"""

import shutil
from pathlib import Path

from forepass.core import prose, sarif
from forepass.normalizer import categories
from forepass.runners import base, tool_settings
from forepass.runners.code_security import templates

RULE_PREFIX = "djlint."
DEFECT_RULES = categories.DJLINT_DEFECT_RULES
WARNING_RULES = frozenset({"T041", "T042", "T045"})
ERROR_RULES = DEFECT_RULES - WARNING_RULES
# The files where djLint looks for its settings, in each folder from a template up to the root.
SETTINGS_NAMES = ("pyproject.toml", "djlint.toml", ".djlint.toml", ".djlintrc", ".djlint_rules.yaml")
_MAX_SETTINGS_BYTES = 1024 * 1024


def to_findings(output: templates.Output) -> list[tuple[str, sarif.Finding]]:
    """Converts the lines of the djLint wrapper to findings."""
    findings = []
    for record in output.findings:
        code = str(record["rule"])
        if code in DEFECT_RULES:
            level = "error" if code in ERROR_RULES else "warning"
        elif record.get("custom") is True:
            level = "warning"
        else:
            continue
        findings.append(
            (
                "djlint",
                sarif.Finding(
                    rule_id=f"{RULE_PREFIX}{templates.clean(code)[:80]}",
                    message=templates.clean(record.get("message")),
                    uri=str(record["file"]),
                    start_line=templates.line_of(record),
                    level=level,
                ),
            )
        )
    return findings


def settings_note(output: templates.Output) -> str:
    """Names the settings that ForePass dropped, the rules it did not load, and the settings it could not read."""
    dropped, skipped, errors = [], [], []
    for record in output.other:
        project = str(record.get("project") or ".")
        names = [str(name) for name in record.get("dropped") or []]
        if names:
            dropped.append(f"It dropped {', '.join(names)} in {project}")
        rules = [templates.clean(name) for name in record.get("skipped_rules") or []]
        if rules:
            skipped.append(f"It did not run {', '.join(rules)} in {project}")
        if record.get("error"):
            errors.append(f"djLint said: {templates.clean(record['error'])}")
    parts = []
    if dropped:
        parts.append(f"ForePass did not apply the djLint settings that hide a finding. {prose.sentences(dropped)}")
    if skipped:
        parts.append(
            f"ForePass never runs a custom rule's python_module. {prose.sentences(skipped)}"
        )
    if errors:
        parts.append(f"djLint could not read its settings. {prose.sentences(errors)}")
    return " ".join(parts)


class DjlintRunner(templates.TemplateRunner):
    """Runs djLint's template defect rules on the target's templates."""

    _TOOL_ID = "djlint"
    _LABEL = "djLint"
    _ENGINES = frozenset({"jinja", "nunjucks", "handlebars"})
    _INFO_URI = "https://djlint.com/"

    def _copy(self, target: Path, chosen: list[templates.Template], workdir: Path) -> list[templates.Template]:
        """Copies the templates and the djLint settings files of their folders, up to the target root."""
        copied = super()._copy(target, chosen, workdir)
        source = workdir / templates.SOURCE_DIR
        # djLint stops its search for settings at a folder with .git, so it never reads above the copy.
        (source / ".git").mkdir(parents=True, exist_ok=True)
        folders = {Path(template.path).parent for template in copied}
        for folder in sorted({parent for start in folders for parent in (start, *start.parents)}):
            for name in SETTINGS_NAMES:
                origin = target / folder / name
                if origin.is_file() and not origin.is_symlink() and origin.stat().st_size <= _MAX_SETTINGS_BYTES:
                    destination = source / folder / name
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(origin, destination)
        return copied

    def _request(self, copied: list[templates.Template], context: base.RunnerContext) -> dict:
        """Returns the request, which turns off djLint comments in a strict mode."""
        return {
            **super()._request(copied, context),
            "strip_comments": not base.honors_tool_comments(context),
            "rules": sorted(DEFECT_RULES),
            "kept": list(tool_settings.DJLINT_KEPT),
            "hiding": list(tool_settings.DJLINT_HIDING),
        }

    def _findings(self, output: templates.Output, engines: dict[str, str]) -> list[tuple[str, sarif.Finding]]:
        """Converts the lines of the wrapper."""
        return to_findings(output)

    def _note(self, output: templates.Output) -> str:
        """Names the settings that ForePass dropped or could not read."""
        return settings_note(output)
