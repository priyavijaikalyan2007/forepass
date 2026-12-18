# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 60bb5d12-0f58-4f4b-90a4-25b96bc897cb
# Created: 2026

# COMPONENT: ForePassJinjaCheck
# PURPOSE: Compiles each Jinja template of a target, without rendering it, and prints what does not compile.
# RELATES: [[ForePassJinjaRunner]]
# FLOW: JSON request -> Environment.compile(raw=True) per file -> one JSON line per finding
# SECURITY: Compiles to Python source and never runs it, so no template code runs. It reads only the
#           files that the request names, under the read-only scan folder.

"""The ForePass check of Jinja templates.

The request is a JSON file with the templates, each a path relative to the
scan folder with its engine, and the tags, filters, and tests that the application adds. The check
compiles each file with `raw=True`, which builds Python source and never runs
it. It prints one JSON line for each finding:

- `syntax-error`: the template does not compile, such as an unclosed block.
- `unknown-tag`, `unknown-filter`, `unknown-test`: a name that neither Jinja
  nor the request knows. The check then accepts the name and compiles again,
  so a defect after it still shows.

A tag that the request names, or that the check found, has an end tag when
the file holds `end<name>`, as `{% trans %}` has `{% endtrans %}`.
"""

import json
import re
import sys
from pathlib import Path

from jinja2 import Environment, nodes
from jinja2.exceptions import TemplateAssertionError, TemplateSyntaxError
from jinja2.ext import Extension

# The extensions that ship with Jinja. Applications such as Flask and Ansible
# turn some of them on, so the check accepts their tags.
_BUILT_IN_EXTENSIONS = ("jinja2.ext.i18n", "jinja2.ext.do", "jinja2.ext.loopcontrols", "jinja2.ext.debug")
_UNKNOWN_TAG = re.compile(r"^Encountered unknown tag '(?P<name>[^']+)'")
_UNKNOWN_NAME = re.compile(r"^No (?P<kind>filter|test) named '(?P<name>[^']+)'")
# A template with this many unknown names is not a Jinja template.
_MAX_ROUNDS = 50
_MAX_BYTES = 2_000_000


def _stub_extension(tags: frozenset[str], source: str) -> type[Extension]:
    """Builds an extension that accepts each named tag and checks the body of a paired one."""

    class _Stub(Extension):
        def parse(self, parser):
            token = next(parser.stream)
            while parser.stream.current.type != "block_end":
                next(parser.stream)
            name = token.value
            if re.search(r"{%[-+]?\s*end" + re.escape(name) + r"\b", source):
                return parser.parse_statements((f"name:end{name}",), drop_needle=True)
            return nodes.Output([], lineno=token.lineno)

    _Stub.tags = set(tags)
    return _Stub


def _environment(tags: set[str], filters: set[str], tests: set[str], source: str) -> Environment:
    """Builds an environment that knows the built-in extensions and the extra names."""
    # The check never renders, so escaping changes no result. It is on, as a web application has it.
    environment = Environment(
        autoescape=True, extensions=[*_BUILT_IN_EXTENSIONS, _stub_extension(frozenset(tags), source)]
    )
    for name in filters:
        environment.filters.setdefault(name, lambda value, *args, **kwargs: value)
    for name in tests:
        environment.tests.setdefault(name, lambda value, *args, **kwargs: True)
    return environment


def check(relative: str, source: str, request: dict) -> list[dict]:
    """Returns the findings of one template."""
    tags = set(request.get("tags") or [])
    known = {"filter": set(request.get("filters") or []), "test": set(request.get("tests") or [])}
    findings: list[dict] = []
    for _ in range(_MAX_ROUNDS):
        try:
            _environment(tags, known["filter"], known["test"], source).compile(source, filename=relative, raw=True)
            return findings
        except TemplateAssertionError as error:
            match = _UNKNOWN_NAME.match(error.message or "")
            if match is None or match.group("name") in known[match.group("kind")]:
                findings.append(_finding(relative, error, "syntax-error"))
                return findings
            known[match.group("kind")].add(match.group("name"))
            findings.append(_finding(relative, error, f"unknown-{match.group('kind')}", match.group("name")))
        except TemplateSyntaxError as error:
            match = _UNKNOWN_TAG.match(error.message or "")
            name = match.group("name") if match else None
            # An unknown `end...` tag closes nothing, so it is a defect, not an application tag.
            if name is None or name in tags or name.startswith("end"):
                findings.append(_finding(relative, error, "syntax-error"))
                return findings
            tags.add(name)
            findings.append(_finding(relative, error, "unknown-tag", name))
    return findings


def _finding(relative: str, error: TemplateSyntaxError, rule: str, name: str | None = None) -> dict:
    """Builds one finding at the line of the error."""
    return {"file": relative, "line": error.lineno or 1, "rule": rule, "name": name, "message": error.message or ""}


def main(argv: list[str]) -> int:
    """Checks each template that the request names and prints one JSON line per finding."""
    request = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    root = Path(argv[2])
    for item in request.get("files") or []:
        relative = item["file"]
        path = root / relative
        try:
            if path.stat().st_size > _MAX_BYTES:
                print(json.dumps({"file": relative, "skipped": "too large"}))
                continue
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            print(json.dumps({"file": relative, "skipped": "unreadable"}))
            continue
        for finding in check(relative, source, request):
            print(json.dumps(finding))
        print(json.dumps({"file": relative, "checked": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
