# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 41df88d9-9358-4065-8131-b967107a3a3c
# Created: 2026

# COMPONENT: ForePassVelocityTemplateCheck
# PURPOSE: Reports Velocity macro calls that no file defines, #evaluate on a value, reflection from a template, and,
#   when the user turns it on, unescaped references in HTML templates.
# RELATES: [[ForePassFreeMarkerTemplateCheck]], [[ForePassTemplateChecks]]
# FLOW: .vm and .vtl files -> blank comments -> scan references and directives -> findings
# SECURITY: Reads the target's templates as text. It runs no template and no Java.

"""The Velocity template check.

It reads each `.vm` and `.vtl` file as text, without Velocity, and reports:

- `velocity-template.undefined-macro`, a warning: a call written `#name(...)`,
  `#{name}(...)`, or `#@name`, where no template of the target defines the
  macro `name`. Velocity 2.5 then writes the call to the page as plain text,
  or fails the page in strict mode. A name without parentheses, such as the
  color `#E0E0E0`, is not a call, so the rule leaves it out, as Velocity's
  strict mode does. The custom directives of the target's Java code count as
  defined.
- `velocity-template.evaluate-value`, a warning: `#evaluate`, or the Velocity
  Tools `$render.eval(...)` or `$render.recurse(...)`, on anything other than a
  fixed string. Each runs its argument as a template, so a value that holds
  user input runs as template code.
- `velocity-template.reflection`, a warning: a member of `$class`, the
  Velocity Tools ClassTool, unless the template binds `$class` itself, or a
  reference that reaches Java reflection, such as `.class`, `.getClass()`, or
  `.forName(...)`. Velocity's default introspector, `UberspectImpl`, allows
  these. Only `SecureUberspector` blocks them.
- `velocity-template.unescaped-reference`, a warning: a reference that writes a
  value into an HTML template without an escaping method, such as
  `$esc.html(...)`. Velocity does not escape by default, so this rule would
  report nearly every line. The user turns it on with the setting
  `velocity_html_templates`, which names the HTML templates.

The Velocity parse, in `velocity_parse`, parses each template with Velocity
itself, and reports each template that does not parse. These rules stay here.

`html_a11y` adds `velocity-template.image-alt` and `velocity-template.form-label`,
for rows T18-04 and T18-06.
"""

import bisect
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from forepass.core import sarif
from forepass.core.configuration import Configuration
from forepass.runners import base, scan_scope
from forepass.runners.code_security import html_a11y
from forepass.runners.code_security.templates import glob_pattern
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "velocity-template"
RULE_PREFIX = "velocity-template."
RULE_UNDEFINED_MACRO = RULE_PREFIX + "undefined-macro"
RULE_EVALUATE = RULE_PREFIX + "evaluate-value"
RULE_REFLECTION = RULE_PREFIX + "reflection"
RULE_UNESCAPED = RULE_PREFIX + "unescaped-reference"

_INFO_URI = "https://velocity.apache.org/engine/2.5/user-guide.html"
_SUFFIXES = (".vm", ".vtl")
SUFFIXES = _SUFFIXES
_MAX_FILE_BYTES = 2 * 1024 * 1024
# The directives of Velocity 2.5: five in its grammar, and eight in its `directive.properties` file.
DIRECTIVES = frozenset(
    {"set", "if", "elseif", "else", "end", "foreach", "include", "parse", "macro", "evaluate", "break", "define",
     "stop"}
)
# AWS AppSync adds `#return` to the Velocity templates of its resolvers. They are `.vtl` files, or files that use
# AppSync's `$util` and `$ctx`.
_APPSYNC_DIRECTIVES = frozenset({"return"})
_APPSYNC_MARK = re.compile(r"\$!?\{?(?:util|ctx|context)\.")
# The methods of the Velocity Tools EscapeTool, `$esc` by default, whose result is safe in HTML text and attributes.
DEFAULT_ESCAPERS = frozenset({"esc.html", "esc.xml"})
# The methods that reach Java reflection when a template calls them. `getClass()` gives a Class object, and the
# rest load classes or read their methods, fields, and constructors.
REFLECTION_METHODS = frozenset(
    {"getClass", "forName", "getClassLoader", "loadClass", "getMethod", "getMethods", "getDeclaredMethod",
     "getDeclaredMethods", "getField", "getFields", "getDeclaredField", "getDeclaredFields", "getConstructor",
     "getConstructors", "getDeclaredConstructor", "getDeclaredConstructors", "setAccessible"}
)
# The properties that reach Java reflection. Velocity reads `.class` and `.Class` alike with `getClass()`, so the
# first letter may be either case.
REFLECTION_PROPERTIES = frozenset(
    {"class", "classLoader", "declaredMethods", "declaredFields", "declaredConstructors"}
)
# The references that Velocity 2.5 itself sets: the loop scope, `$foreach.count` and its kin, and the body of
# a block macro.
_SAFE_ROOTS = frozenset({"foreach", "bodyContent"})
# The EscapeTool properties that write one fixed character, such as `$esc.d` for `$` and `$esc.h` for `#`.
_ESC_CONSTANTS = frozenset(
    {"dollar", "d", "hash", "h", "backslash", "b", "quote", "q", "singleQuote", "s", "newline", "n", "exclamation",
     "e"}
)
# The Velocity Tools RenderTool, `$render` by default, runs its last argument as a template, as `#evaluate` does.
_RENDER_METHODS = frozenset({"eval", "recurse"})
# The directives that take no arguments, so a `(` after them is text.
_NO_ARGS = frozenset({"else", "end"})

_DIRECTIVE = re.compile(r"#(?:\{([A-Za-z_@][A-Za-z0-9_]*)\}|([A-Za-z_@][A-Za-z0-9_]*))")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_REFERENCE_START = re.compile(r"\$!?\{?[A-Za-z_][A-Za-z0-9_]*")
_MACRO_NAME = re.compile(r"\s*([A-Za-z_@][A-Za-z0-9_]*)")
_FIXED_STRING = re.compile(r"'[^']*'|\"[^\"$#]*\"")
_SET_TARGET = re.compile(r"\s*\$!?\{?([A-Za-z_][A-Za-z0-9_]*)\}?\s*=(.*)", re.DOTALL)
_LITERAL_VALUE = re.compile(r"\s*(?:'[^']*'|\"[^\"$#]*\"|-?\d+(?:\.\d+)?|true|false)\s*")
# A custom directive class of the target's Java code, and the name that its getName() returns.
_DIRECTIVE_IMPORT = "org.apache.velocity.runtime.directive"
_GET_NAME = re.compile(r"\bString\s+getName\s*\(\s*\)\s*\{\s*return\s*\"([A-Za-z_@][A-Za-z0-9_]*)\"\s*;")
# A custom directive's `getType()` returns BLOCK, for a directive with a body and an `#end`, or LINE.
_GET_TYPE = re.compile(r"\bint\s+getType\s*\(\s*\)\s*\{\s*return\s+(?:\w+\.)?(BLOCK|LINE)\s*;")
# The files where an application sets up its Velocity engine, such as its event handlers.
_CONFIG_SUFFIXES = (".java", ".kt", ".groovy", ".properties", ".xml", ".yaml", ".yml")
_FOREACH_TARGET = re.compile(r"\s*\$!?\{?([A-Za-z_][A-Za-z0-9_]*)\}?\s+in\b")
_PARAMETER = re.compile(r"\$!?\{?([A-Za-z_][A-Za-z0-9_]*)")


@dataclass(frozen=True)
class Reference:
    """One Velocity reference, such as `$user.name` or `$!{esc.html($x)}`.

    Attributes:
        offset: Where the reference starts in the template.
        end: Where the reference ends.
        root: The first name, such as `user`.
        members: Each property or method after the root, with the text of its arguments, or None for a property.
        output: Whether the template writes the reference, as opposed to passing it to a directive or a method.
    """

    offset: int
    end: int
    root: str
    members: tuple[tuple[str, str | None], ...]
    output: bool


@dataclass(frozen=True)
class Directive:
    """One directive or macro call, such as `#if($x)` or `#footer()`.

    Attributes:
        offset: Where the `#` stands in the template.
        name: The directive or macro name, with a leading `@` for a block macro call.
        tight: Whether a `(` follows the name with no space, which marks a call.
        args: The text between the parentheses, or None when there are none.
    """

    offset: int
    name: str
    tight: bool
    args: str | None


class VelocityTemplateRunner:
    """Checks the target's Velocity templates in-process."""

    def __init__(self, config: Configuration | None = None) -> None:
        """Creates the runner.

        Args:
            config: The configuration, for the settings velocity_macros, velocity_escapers, and
                velocity_html_templates.
        """
        self._config = config

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads each Velocity template of the target and returns the findings."""
        root = context.target_path.resolve()
        files = _walk(root, context.scope)
        templates = [relative for relative in files if relative.lower().endswith(_SUFFIXES)]
        if not templates:
            return base.no_input(base.RunnerResult(
                tool_id=TOOL_ID,
                status=base.RunnerStatus.SKIPPED,
                sarif=None,
                message="The target has no Velocity template, so the Velocity check did not run.",
            ))
        extra = (
            self._config.velocity_macros() | self._config.velocity_block_directives() if self._config else frozenset()
        )
        escapers = DEFAULT_ESCAPERS | (self._config.velocity_escapers() if self._config else frozenset())
        html_globs = self._config.velocity_html_templates() if self._config else ()
        html_patterns = [glob_pattern(glob) for glob in html_globs]
        scanned: dict[str, tuple[str, list[Reference], list[Directive]]] = {}
        accessibility: list[sarif.Finding] = []
        checks_accessibility = self._config.template_accessibility() if self._config else True
        unreadable: list[str] = []
        for relative in templates:
            text = _read(root / relative)
            if text is None:
                unreadable.append(relative)
                continue
            code = blank(text)
            references, directives = scan(code)
            scanned[relative] = (code, references, directives)
            # Rows T18-04 and T18-06: an image without alternative text and a form field without a label.
            if checks_accessibility:
                accessibility.extend(html_a11y.check(relative, text, html_a11y.VELOCITY, RULE_PREFIX))
        macros = defined_macros(directive for _, _, directives in scanned.values() for directive in directives)
        custom = java_directives(root, [relative for relative in files if relative.endswith(".java")])
        macros |= custom
        findings: list[sarif.Finding] = []
        for relative, (code, references, directives) in scanned.items():
            html = any(pattern.fullmatch(relative) for pattern in html_patterns)
            findings.extend(
                check_scanned(relative, code, references, directives, macros | extra, escapers, html)
            )
        findings.extend(accessibility)
        message = (
            f"The Velocity check read {len(scanned)} template(s) and reported {len(findings)} finding(s)."
        )
        if unreadable:
            message += f" It could not read {len(unreadable)} template(s), which are over 2 MB or not text."
        if not checks_accessibility:
            message += " Its accessibility checks are off, through the setting template_accessibility."
        if custom:
            message += (
                f" It found {len(custom)} custom directive(s) in the target's Java code: {', '.join(sorted(custom))}."
            )
        handler = global_escaping(root, files) if html_globs else None
        if handler:
            message += (
                f" `{handler}` names Velocity's EscapeHtmlReference, which escapes the references of the whole engine."
                " Where it covers the HTML templates, take them out of velocity_html_templates."
            )
        if not html_globs:
            message += (
                " The unescaped reference rule is off, because the setting velocity_html_templates names no"
                " template."
            )
        log = sarif.build_log(TOOL_ID, findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(unreadable))


def check_template(
    relative: str,
    text: str,
    macros: frozenset[str] | None = None,
    escapers: frozenset[str] = DEFAULT_ESCAPERS,
    html: bool = False,
) -> list[sarif.Finding]:
    """Returns the findings of one template on its own.

    Args:
        relative: The template's path, relative to the target root.
        text: The template's text.
        macros: The macros defined elsewhere. The template's own macros always count.
        escapers: The methods whose result is escaped for HTML, such as `esc.html`.
        html: Whether the template writes HTML, which turns on the unescaped reference rule.
    """
    code = blank(text)
    references, directives = scan(code)
    known = defined_macros(directives) | (macros or frozenset())
    return check_scanned(relative, code, references, directives, known, escapers, html)


def check_scanned(
    relative: str,
    code: str,
    references: list[Reference],
    directives: list[Directive],
    macros: frozenset[str],
    escapers: frozenset[str],
    html: bool,
) -> list[sarif.Finding]:
    """Returns the findings of one scanned template."""
    finder = _Finder(relative, code)
    appsync = is_appsync(relative, code)
    known = macros | DIRECTIVES | (_APPSYNC_DIRECTIVES if appsync else frozenset())
    for directive in directives:
        finder.macro_call(directive, known)
        finder.evaluate(directive)
    bound = _bound_names(directives)
    for reference in references:
        finder.reflection(reference, bound)
        finder.render(reference)
    if html:
        safe = _safe_names(directives, escapers)
        for reference in references:
            finder.unescaped(reference, escapers, safe)
    return finder.findings


def is_appsync(relative: str, text: str) -> bool:
    """Returns whether a template looks like an AWS AppSync resolver template.

    That is a `.vtl` file, or one that uses `$util`, `$ctx`, or `$context`.
    """
    return relative.lower().endswith(".vtl") or _APPSYNC_MARK.search(text) is not None


def blank(text: str) -> str:
    """Replaces Velocity comments, unparsed blocks, and escaped `#` and `$` with spaces.

    Line breaks stay, so that lines stay the same. The comments are `## ...` to the end of the line,
    `#* ... *#`, and `#** ... *#`. An unparsed block is `#[[ ... ]]#`. An odd number of backslashes before a `#` or
    a `$` makes it text. Inside the arguments of a directive or a method, a string keeps a `##` or a `#*`, because
    Velocity reads them there as part of the string.
    """
    out = list(text)
    length = len(text)
    brackets = _Brackets(text)

    def wipe(start: int, end: int) -> None:
        for index in range(start, end):
            if out[index] != "\n":
                out[index] = " "

    def skip_args(open_index: int) -> int | None:
        found = brackets.end(open_index)
        if found is None:
            return None
        close, comments = found
        for start, end in comments:
            wipe(start, end)
        return close + 1

    index = 0
    while index < length:
        char = text[index]
        if char == "\\":
            run_end = index
            while run_end < length and text[run_end] == "\\":
                run_end += 1
            if run_end < length and text[run_end] in "#$" and (run_end - index) % 2 == 1:
                wipe(run_end, run_end + 1)
                index = run_end + 1
            else:
                index = run_end
            continue
        if char == "#":
            comment = _comment_end(text, index)
            if comment is not None:
                wipe(index, comment)
                index = comment
                continue
            match = _DIRECTIVE.match(text, index)
            if match is None:
                index += 1
                continue
            index = match.end()
            if (match.group(1) or match.group(2)) not in _NO_ARGS:
                after = _skip_blank(text, index)
                if text.startswith("(", after):
                    index = skip_args(after) or index
            continue
        if char == "$":
            match = _REFERENCE_START.match(text, index)
            if match is None:
                index += 1
                continue
            index = match.end()
            member = False
            while index < length:
                if text[index] == "[" or (text[index] == "(" and member):
                    after = skip_args(index)
                    if after is None:
                        break
                    index, member = after, False
                elif text[index] == "." and _IDENT.match(text, index + 1):
                    index, member = _IDENT.match(text, index + 1).end(), True
                else:
                    break
            continue
        index += 1
    return "".join(out)


def _comment_end(text: str, index: int) -> int | None:
    """Returns where the comment or unparsed block at `index` ends, or None when none starts there."""
    for opener, closer in (("#[[", "]]#"), ("#*", "*#"), ("##", "\n")):
        if text.startswith(opener, index):
            found = text.find(closer, index + len(opener))
            return len(text) if found < 0 else found + (0 if closer == "\n" else len(closer))
    return None


class _Brackets:
    """Finds the bracket that closes each bracket of a text, outside strings and comments, and remembers it.

    One pass from an open bracket records the close of each bracket inside it, and a later pass jumps over a
    bracket that it already knows. So a file full of unclosed brackets costs one pass, not one pass per bracket.
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self._close: dict[int, int | None] = {}
        self._comments: list[tuple[int, int]] = []
        self._comment_starts: set[int] = set()

    def end(self, start: int) -> tuple[int, list[tuple[int, int]]] | None:
        """Returns the index of the bracket that closes the one at `start`, and the comments between them.

        A string is skipped whole. It returns None when the bracket never closes, so that Velocity's text stays
        text.
        """
        if start not in self._close:
            self._scan(start)
        close = self._close[start]
        if close is None:
            return None
        first = bisect.bisect_right(self._comments, (start, len(self.text)))
        last = bisect.bisect_left(self._comments, (close, -1))
        return close, self._comments[first:last]

    def _scan(self, start: int) -> None:
        text = self.text
        stack = [start]
        index = start + 1
        while index < len(text):
            char = text[index]
            if char in "\"'":
                found = text.find(char, index + 1)
                if found < 0:
                    break
                index = found + 1
                continue
            if char == "#" and text.startswith(("##", "#*"), index):
                end = _comment_end(text, index) or len(text)
                if index not in self._comment_starts:
                    self._comment_starts.add(index)
                    bisect.insort(self._comments, (index, end))
                index = end
                continue
            if char in "([{":
                if index in self._close:
                    known = self._close[index]
                    if known is None:
                        break
                    index = known + 1
                    continue
                stack.append(index)
            elif char in ")]}":
                self._close[stack.pop()] = index
                if not stack:
                    return
            index += 1
        for opened in stack:
            self._close[opened] = None


def _bound_names(directives: list[Directive]) -> frozenset[str]:
    """Returns the names that the template binds itself, with `#set`, `#foreach`, `#define`, or a macro parameter."""
    names = set()
    for directive in directives:
        if directive.args is None:
            continue
        if directive.name in ("set", "define"):
            match = _SET_TARGET.match(directive.args) or _PARAMETER.match(directive.args.strip())
        elif directive.name == "foreach":
            match = _FOREACH_TARGET.match(directive.args)
        elif directive.name == "macro":
            names.update(_PARAMETER.findall(directive.args))
            continue
        else:
            continue
        if match:
            names.add(match.group(1))
    return frozenset(names)


def _skip_blank(text: str, index: int) -> int:
    """Returns the index of the first character at or after `index` that is not a space or a line break."""
    while index < len(text) and text[index] in " \t\r\n":
        index += 1
    return index


def scan(code: str) -> tuple[list[Reference], list[Directive]]:
    """Returns the references and the directives of a blanked template, in the order they appear."""
    references: list[Reference] = []
    directives: list[Directive] = []
    brackets = _Brackets(code)
    index = 0
    while index < len(code):
        char = code[index]
        if char == "$":
            index = _reference(brackets, index, True, references, len(code))
            continue
        if char != "#":
            index += 1
            continue
        match = _DIRECTIVE.match(code, index)
        if match is None:
            index += 1
            continue
        name = match.group(1) or match.group(2)
        end = match.end()
        tight = code.startswith("(", end)
        args = None
        if name not in _NO_ARGS:
            after = _skip_blank(code, end)
            found = brackets.end(after) if code.startswith("(", after) else None
            if found is not None:
                close = found[0]
                _inner(brackets, after + 1, close, references)
                args = code[after + 1:close]
                end = close + 1
        directives.append(Directive(index, name, tight, args))
        index = end
    references.sort(key=lambda reference: reference.offset)
    return references, directives


def java_directives(root: Path, java_files: list[str]) -> frozenset[str]:
    """Returns the names of the custom directives that the target's Java code defines.

    A custom directive is a Java class that extends a Velocity directive class, and its `getName()` returns the
    name. The check reads each Java file that imports `org.apache.velocity.runtime.directive`.
    """
    return frozenset(java_directive_types(root, java_files))


def java_directive_types(root: Path, java_files: list[str]) -> dict[str, str]:
    """Returns each custom directive of the target's Java code, with its type: "BLOCK" or "LINE".

    A file usually holds one directive class. When its `getType()` names no type that the check can read, the
    type is "", and the caller decides.
    """
    types: dict[str, str] = {}
    for relative in java_files:
        text = _read(root / relative)
        if text is None or _DIRECTIVE_IMPORT not in text:
            continue
        found = _GET_TYPE.findall(text)
        for name in _GET_NAME.findall(text):
            types.setdefault(name, found[0] if len(found) == 1 else "")
    return types


def global_escaping(root: Path, files: list[str]) -> str | None:
    """Returns the first configuration or Java file of the target that names Velocity's EscapeHtmlReference."""
    for relative in files:
        if relative.lower().endswith(_CONFIG_SUFFIXES):
            text = _read(root / relative)
            if text is not None and "EscapeHtmlReference" in text:
                return relative
    return None


def defined_macros(directives: Iterable[Directive]) -> frozenset[str]:
    """Returns the names of the macros that the `#macro` directives define."""
    names = set()
    for directive in directives:
        if directive.name == "macro" and directive.args is not None:
            match = _MACRO_NAME.match(directive.args)
            if match:
                names.add(match.group(1))
    return frozenset(names)


def _reference(brackets: _Brackets, start: int, output: bool, references: list[Reference], limit: int) -> int:
    """Reads the reference at a `$`, adds it and the references in its arguments, and returns where it ends."""
    code = brackets.text
    index = start + 1
    if code.startswith("!", index):
        index += 1
    braced = code.startswith("{", index)
    if braced:
        index += 1
    match = _IDENT.match(code, index, limit)
    if match is None:
        return start + 1
    root = match.group()
    index = match.end()
    members: list[tuple[str, str | None]] = []
    nested: list[Reference] = []
    while index < limit:
        if code[index] == ".":
            member = _IDENT.match(code, index + 1, limit)
            if member is None:
                break
            index = member.end()
            args = None
            found = brackets.end(index) if index < limit and code[index] == "(" else None
            if found is not None and found[0] < limit:
                close = found[0]
                _inner(brackets, index + 1, close, nested)
                args = code[index + 1:close]
                index = close + 1
            members.append((member.group(), args))
            if args is None and index < limit and code[index] == "(":
                break
        elif code[index] == "[":
            found = brackets.end(index)
            if found is None or found[0] >= limit:
                break
            _inner(brackets, index + 1, found[0], nested)
            index = found[0] + 1
        else:
            break
    if braced and index < limit:
        found = brackets.end(start + (2 if code[start + 1] == "!" else 1)) if code[index] == "|" else None
        if found is not None and found[0] < limit:
            _inner(brackets, index + 1, found[0], nested)
            index = found[0] + 1
        elif code[index] == "}":
            index += 1
    references.append(Reference(start, min(index, limit), root, tuple(members), output))
    references.extend(nested)
    return min(index, limit)


def _inner(brackets: _Brackets, start: int, end: int, references: list[Reference]) -> None:
    """Adds the references inside directive or method arguments, which the template does not write.

    A double-quoted string interpolates its references, and a single-quoted string does not.
    """
    code = brackets.text
    index = start
    while index < end:
        char = code[index]
        if char in "\"'":
            close = code.find(char, index + 1, end)
            stop = end if close < 0 else close
            if char == '"':
                inside = index + 1
                while inside < stop:
                    if code[inside] == "$":
                        inside = _reference(brackets, inside, False, references, stop)
                    else:
                        inside += 1
            index = stop + 1
        elif char == "$":
            index = _reference(brackets, index, False, references, end)
        else:
            index += 1


def _reflection_member(members: tuple[tuple[str, str | None], ...]) -> str | None:
    """Returns the first member that reaches Java reflection, or None."""
    for name, args in members:
        if args is None and name[:1].lower() + name[1:] in REFLECTION_PROPERTIES:
            return name
        if args is not None and name in REFLECTION_METHODS:
            return name
    return None


def _last_argument(args: str) -> str:
    """Returns the last top-level argument of a method call, stripped."""
    depth = 0
    start = 0
    index = 0
    while index < len(args):
        char = args[index]
        if char in "\"'":
            found = args.find(char, index + 1)
            index = len(args) if found < 0 else found
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            start = index + 1
        index += 1
    return args[start:].strip()


def _safe_names(directives: list[Directive], escapers: frozenset[str]) -> frozenset[str]:
    """Returns the names that each `#set` of the template gives only an escaped value or a fixed literal."""
    safe: dict[str, bool] = {}
    for directive in directives:
        if directive.name != "set" or directive.args is None:
            continue
        match = _SET_TARGET.match(directive.args)
        if match is None:
            continue
        name, value = match.group(1), match.group(2)
        safe[name] = safe.get(name, True) and _is_safe_value(value, escapers)
    return frozenset(name for name, ok in safe.items() if ok)


def _is_safe_value(value: str, escapers: frozenset[str]) -> bool:
    """Returns whether the value of a `#set` is a fixed literal or one call of an escaping method."""
    if _LITERAL_VALUE.fullmatch(value):
        return True
    references: list[Reference] = []
    stripped = value.strip()
    if not stripped.startswith("$"):
        return False
    end = _reference(_Brackets(stripped), 0, True, references, len(stripped))
    return bool(references) and end == len(stripped) and _is_escaped(references[0], escapers)


def _is_escaped(reference: Reference, escapers: frozenset[str]) -> bool:
    """Returns whether a reference is one call of an escaping method, such as `$esc.html($x)`."""
    if len(reference.members) != 1:
        return False
    name, args = reference.members[0]
    if reference.root == "esc" and args is None and name in _ESC_CONSTANTS:
        return True
    return args is not None and f"{reference.root}.{name}" in escapers


class _Finder:
    """Collects the findings of one template."""

    def __init__(self, relative: str, code: str) -> None:
        self.relative = relative
        self.code = code
        self.findings: list[sarif.Finding] = []
        self._seen: dict[str, int] = {}
        self._line_breaks = [index for index, char in enumerate(code) if char == "\n"]

    def add(self, rule: str, offset: int, message: str, key: str) -> None:
        """Adds a warning at an offset of the template, with a fingerprint that survives a move."""
        occurrence = self._seen.get(f"{rule}:{key}", 0)
        self._seen[f"{rule}:{key}"] = occurrence + 1
        self.findings.append(
            sarif.Finding(
                rule_id=rule,
                message=message,
                uri=self.relative,
                start_line=bisect.bisect_left(self._line_breaks, offset) + 1,
                level="warning",
                fingerprint_key=f"{rule}:{key}:{occurrence}",
            )
        )

    def macro_call(self, directive: Directive, known: frozenset[str]) -> None:
        """Reports a macro call whose macro no template defines."""
        block = directive.name.startswith("@")
        name = directive.name[1:] if block else directive.name
        if not (block or directive.tight) or not name or name in known:
            return
        call = f"#@{name}" if block else f"#{name}(...)"
        self.add(
            RULE_UNDEFINED_MACRO,
            directive.offset,
            f"`{call}` calls the macro `{name}`, and no Velocity template of the target defines it. Velocity then"
            " writes the call to the page as plain text, or fails the page in strict mode. Define the macro, fix"
            " the name, or add it to the setting velocity_macros when a library outside the target defines it.",
            name,
        )

    def evaluate(self, directive: Directive) -> None:
        """Reports `#evaluate` on anything other than a fixed string."""
        if directive.name != "evaluate" or directive.args is None:
            return
        argument = directive.args.strip()
        if _FIXED_STRING.fullmatch(argument):
            return
        shown = _shown(argument, 60)
        self.add(
            RULE_EVALUATE,
            directive.offset,
            f"`#evaluate({shown})` runs a value as a Velocity template. A value that holds user input then runs as"
            " template code, which can call Java methods. Write the template text in the file, and pass the value"
            " as data.",
            shown,
        )

    def render(self, reference: Reference) -> None:
        """Reports `$render.eval(...)` or `$render.recurse(...)` on anything other than a fixed string."""
        if reference.root != "render" or not reference.members:
            return
        name, args = reference.members[0]
        if name not in _RENDER_METHODS or args is None:
            return
        argument = _last_argument(args)
        if _FIXED_STRING.fullmatch(argument):
            return
        shown = _shown(argument, 60)
        self.add(
            RULE_EVALUATE,
            reference.offset,
            f"`$render.{name}({shown})` runs a value as a Velocity template, as `#evaluate` does. `$render` is the"
            " Velocity Tools RenderTool by default. A value that holds user input then runs as template code,"
            " which can call Java methods. Write the template text in the file, and pass the value as data.",
            f"render.{name}:{shown}",
        )

    def reflection(self, reference: Reference, bound: frozenset[str]) -> None:
        """Reports a member of `$class`, or a reference that reaches Java reflection.

        A `$class` that the template binds itself, such as a CSS class name, is not the ClassTool. A bare `$class`
        only writes text, so the rule wants a member, such as `$class.inspect(...)`.
        """
        text = _shown(self.code[reference.offset:reference.end], 80)
        member = _reflection_member(reference.members)
        if member is not None:
            message = (
                f"`{text}`: `.{member}` reaches Java reflection. Velocity's default introspector allows it, and a"
                " template that reaches a Class object can load any class and run commands. Use"
                " `SecureUberspector`, and pass the template only the values it needs."
            )
        elif reference.root == "class" and reference.members and "class" not in bound:
            message = (
                f"`{text}`: `$class` is the Velocity Tools ClassTool by default, or a value with that name that the"
                " application passes. The ClassTool loads any class by name, lists its methods and fields, and its"
                " `type` gives the Class object. Take it out of the toolbox unless a page needs it."
                " `SecureUberspector` blocks calls on the Class object, but not the ClassTool's own methods."
            )
        else:
            return
        self.add(RULE_REFLECTION, reference.offset, message, text)

    def unescaped(self, reference: Reference, escapers: frozenset[str], safe: frozenset[str]) -> None:
        """Reports a reference that writes a value into HTML without an escaping method."""
        if not reference.output or reference.root in _SAFE_ROOTS or reference.root in safe:
            return
        if _is_escaped(reference, escapers):
            return
        text = _shown(self.code[reference.offset:reference.end], 80)
        names = ", ".join(f"`${name}(...)`" for name in sorted(escapers))
        self.add(
            RULE_UNESCAPED,
            reference.offset,
            f"`{text}` writes a value into HTML without escaping, because Velocity does not escape by default. A"
            f" value that holds user input then becomes markup on the page, which is cross-site scripting. Write it"
            f" through an escaping method, such as {names}, or add your own to the setting velocity_escapers.",
            text,
        )


def _shown(text: str, limit: int) -> str:
    """Returns text on one line for a message, cut with "..." when it is longer than the limit."""
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[:limit - 3] + "..."


def _walk(root: Path, scope: ScanScope) -> list[str]:
    """Returns each regular file in the scan scope, as a sorted target-relative path."""
    return scan_scope.scoped_files(root, scope)


def _read(path: Path) -> str | None:
    """Reads a template as UTF-8, or returns None when it is too large or binary."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def walk(root: Path, scope: ScanScope) -> list[str]:
    """Returns each file of the target that the scan scope keeps, relative to the root. The Velocity parse uses it."""
    return _walk(root, scope)
