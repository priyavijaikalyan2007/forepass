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
  nor the request knows, once in each file. The check accepts the name, so a
  defect after it still shows. Jinja checks a filter or test in an `if` only
  when the template renders, so the check reads each name from the parsed tree.

A tag that the request names, or that the check found, has an end tag when
the file holds `end<name>`, as `{% trans %}` has `{% endtrans %}`.
"""

import json
import re
import sys
from pathlib import Path

from jinja2 import Environment, nodes
from jinja2.exceptions import TemplateSyntaxError
from jinja2.ext import Extension

# The extensions that ship with Jinja. Applications such as Flask and Ansible
# turn some of them on, so the check accepts their tags.
_BUILT_IN_EXTENSIONS = ("jinja2.ext.i18n", "jinja2.ext.do", "jinja2.ext.loopcontrols", "jinja2.ext.debug")
_UNKNOWN_TAG = re.compile(r"^Encountered unknown tag '(?P<name>[^']+)'")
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
    """Returns the findings of one template.

    First the check parses the template, and accepts each unknown tag in turn.
    Then it reads each filter and test name from the parsed tree. Jinja checks
    a name in an `if` only when the template renders, so the tree is the only
    place to find each one. Last, it compiles the template with every name
    known, for the defects that only compiling finds.
    """
    tags = set(request.get("tags") or [])
    known = {"filter": set(request.get("filters") or []), "test": set(request.get("tests") or [])}
    findings: list[dict] = []
    tree = None
    for _ in range(_MAX_ROUNDS):
        try:
            tree = _environment(tags, set(), set(), source).parse(source, filename=relative)
            break
        except TemplateSyntaxError as error:
            match = _UNKNOWN_TAG.match(error.message or "")
            name = match.group("name") if match else None
            # An unknown `end...` tag closes nothing, so it is a defect, not an application tag.
            if name is None or name in tags or name.startswith("end"):
                findings.append(_finding(relative, error.lineno, "syntax-error", error.message))
                return findings
            tags.add(name)
            findings.append(_finding(relative, error.lineno, "unknown-tag", error.message, name))
    if tree is None:
        return findings
    environment = _environment(tags, set(), set(), source)
    for node in tree.find_all((nodes.Filter, nodes.Test)):
        kind = "filter" if isinstance(node, nodes.Filter) else "test"
        built_in = environment.filters if kind == "filter" else environment.tests
        if node.name in built_in or node.name in known[kind]:
            continue
        known[kind].add(node.name)
        message = f"No {kind} named '{node.name}'."
        findings.append(_finding(relative, node.lineno, f"unknown-{kind}", message, node.name))
    try:
        _environment(tags, known["filter"], known["test"], source).compile(source, filename=relative, raw=True)
    except TemplateSyntaxError as error:
        findings.append(_finding(relative, error.lineno, "syntax-error", error.message))
    return sorted(findings, key=lambda finding: finding["line"])


def _finding(relative: str, line: int | None, rule: str, message: str | None, name: str | None = None) -> dict:
    """Builds one finding at a line."""
    return {"file": relative, "line": line or 1, "rule": rule, "name": name, "message": message or ""}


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
