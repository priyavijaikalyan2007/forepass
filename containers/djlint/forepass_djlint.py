# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ce83c3e6-581a-44a2-bfb4-a275cfd9fe17
# Created: 2026

# COMPONENT: ForePassDjlintCheck
# PURPOSE: Runs djLint's template defect rules on each template of a target, with the settings that describe it.
# RELATES: [[ForePassDjlintRunner]]
# FLOW: JSON request -> djLint settings of each file's project -> ForePass config -> lint_text -> JSON lines
# SECURITY: Never loads a target's Python rule module. Reads the target only under the read-only scan folder,
#           and writes only the ForePass config, in a private temporary folder.

"""The ForePass wrapper of djLint.

The request is a JSON file with the templates, each with its engine, and a
flag that turns off djLint's own `djlint:off` comments. For each template,
the wrapper reads the djLint settings of its project, where djLint itself
would find them, and keeps:

- `custom_blocks` and `custom_html`, which tell djLint the target's own tags.
- The pattern rules of `.djlint_rules.yaml`, which add checks. A rule with a
  `python_module` would run target code, so it never loads.

It drops each setting that hides a finding, such as `ignore`, and names it.
The djLint profile comes from the engine of the file. The wrapper prints one
JSON line for each finding, with the rule code and djLint's own message, and
never the matched text.
"""

import json
import re
import sys
import tempfile
from pathlib import Path

import yaml
from djlint import api, settings

# The request names the rules to keep and the settings to keep and to drop. ForePass keeps these lists in
# forepass.runners.code_security.djlint and forepass.runners.tool_settings.
_PROFILES = {"jinja": "jinja", "nunjucks": "nunjucks", "handlebars": "handlebars"}
_COMMENT = re.compile(r"djlint(\s*):(\s*)(off|on)\b")
_MAX_BYTES = 2_000_000


class _Project:
    """The ForePass config folder for one djLint project of the target, and what it kept and dropped."""

    def __init__(self, root: Path, scan_root: Path, request: dict) -> None:
        self.dropped: list[str] = []
        self.skipped_rules: list[str] = []
        self.custom_rules: list[str] = []
        self.error = ""
        warnings: list[str] = []
        try:
            found, _ = settings.load_project_settings(root, None, warn=warnings.append)
        except Exception as error:  # djLint raises its own usage errors for a file it cannot read
            found, self.error = {}, f"{_relative(root, scan_root)}: {str(error)[:200]}"
        normalized = {str(key).replace("-", "_"): value for key, value in (found or {}).items()}
        kept = {key: normalized[key] for key in request["kept"] if isinstance(normalized.get(key), str)}
        self.dropped = sorted(key for key in request["hiding"] if key in normalized)
        rules = self._pattern_rules(root)
        self.folder = Path(tempfile.mkdtemp(prefix="forepass-djlint-"))
        lines = [f"{key} = {json.dumps(value)}" for key, value in sorted(kept.items())]
        (self.folder / "djlint.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")
        if rules:
            (self.folder / ".djlint_rules.yaml").write_text(yaml.safe_dump(rules), encoding="utf-8")

    def _pattern_rules(self, root: Path) -> list[dict]:
        """Returns the target's custom rules that are patterns, and notes the rules that would run code."""
        path = settings.find_djlint_rules(root)
        if path is None:
            return []
        try:
            loaded = settings.load_custom_rules(path) or []
        except Exception as error:  # a rules file that does not parse
            self.error = f"{path.name}: {str(error)[:200]}"
            return []
        rules = []
        for item in loaded:
            rule = item.get("rule") if isinstance(item, dict) else None
            if not isinstance(rule, dict) or not isinstance(rule.get("name"), str):
                continue
            if "python_module" in rule:
                self.skipped_rules.append(rule["name"])
                continue
            if isinstance(rule.get("patterns"), list) and isinstance(rule.get("message"), str):
                rules.append({"rule": {k: rule[k] for k in ("name", "message", "patterns", "flags", "exclude")
                                       if k in rule}})
                self.custom_rules.append(rule["name"])
        return rules


def _relative(path: Path, root: Path) -> str:
    """Returns a path relative to the scan folder, or `.`."""
    try:
        return path.relative_to(root).as_posix() or "."
    except ValueError:
        return path.name


def main(argv: list[str]) -> int:
    """Checks each template that the request names and prints one JSON line per finding."""
    request = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    scan_root = Path(argv[2])
    strip = bool(request.get("strip_comments"))
    projects: dict[Path, _Project] = {}
    configs: dict[tuple[Path, str], object] = {}
    for item in request.get("files") or []:
        relative, engine = item["file"], item["engine"]
        path = scan_root / relative
        try:
            if path.stat().st_size > _MAX_BYTES:
                print(json.dumps({"file": relative, "skipped": "too large"}))
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            print(json.dumps({"file": relative, "skipped": "unreadable"}))
            continue
        root = settings.find_project_root(path.parent)
        if root not in projects:
            projects[root] = _Project(root, scan_root, request)
            project = projects[root]
            print(json.dumps({
                "project": _relative(root, scan_root),
                "dropped": project.dropped,
                "skipped_rules": project.skipped_rules,
                "custom_rules": project.custom_rules,
                "error": project.error,
            }))
        project = projects[root]
        key = (root, engine)
        if key not in configs:
            configs[key] = api.load_config(
                project.folder, python_rules=False, profile=_PROFILES[engine], on_warning=lambda message: None
            )
        if strip:
            text = _COMMENT.sub(r"djlint\1-\2\3", text)
        wanted = frozenset(request["rules"]) | frozenset(project.custom_rules)
        for finding in api.lint_text(configs[key], text, relative):
            if finding.code in wanted:
                print(json.dumps({"file": relative, "line": finding.line, "rule": finding.code,
                                  "message": finding.message, "custom": finding.code in project.custom_rules}))
        print(json.dumps({"file": relative, "checked": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
