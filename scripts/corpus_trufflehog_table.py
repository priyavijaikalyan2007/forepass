# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b5a9cbe7-7a7f-4fc0-92b2-d4ddbef166a1
# Created: 2026

# COMPONENT: ForePassCorpusTrufflehogTable
# PURPOSE: Derives the table of TruffleHog's default detectors, with each one's keywords and patterns, from a checkout
#   of TruffleHog's source at the pinned tag, for the fixture corpus (#300).
# RELATES: [[ForePassCorpusTrufflehog]] [[ForePassFixtureCorpus]]
# FLOW: a checkout at the tag -> defaults.go, main.go, each detector's package -> corpus/trufflehog-detectors.toml
# SECURITY: Reads the checkout as text and never runs it. Writes only the table. The table keeps TruffleHog's license.

"""Derives the table of TruffleHog's default detectors.

TruffleHog's binary cannot list its detectors or their patterns, so the
table comes from its source at the tag that tools.lock pins. Check out the
tag into an empty folder first, for example:

    git clone --depth 1 --branch v3.100.1 --filter=blob:none --sparse \\
        https://github.com/trufflesecurity/trufflehog.git
    git -C trufflehog sparse-checkout set --no-cone pkg/detectors pkg/common pkg/engine/defaults /main.go /LICENSE

Then run, with `-I`, since the script reads a checkout that it does not trust:

    python3 -I scripts/corpus_trufflehog_table.py --source trufflehog --version 3.100.1

The script reads `buildDetectorList` in defaults.go. It drops each detector
that a feature flag turns off, unless main.go turns the flag on for each run.
From each detector's package, and from a scanner that the package embeds, it
reads the type, the keywords, and the patterns. It evaluates each pattern's
Go expression: string literals, `+`, constants, and calls of Go functions
that the checkout defines, such as `detectors.PrefixRegex`. It reads each such
function from the checkout, so nothing of TruffleHog is written into this
script. A part that it cannot evaluate is listed, and the script fails.

The table keeps TruffleHog's license, the GNU Affero General Public License,
version 3, since it holds TruffleHog's patterns. The user chose this on 31
December 2026 (#300).
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

_MODULE = "github.com/trufflesecurity/trufflehog/v3/"
_HEADER = """# SPDX-License-Identifier: AGPL-3.0-only
# Repository: forepass
# File GUID: a99f0ade-a872-4588-b4c0-2a6fb208215b
# Created: 2026

# The default detectors of TruffleHog {version}, with each one's keywords and patterns, for the fixture corpus (#300).
# scripts/corpus_trufflehog_table.py derives this file from TruffleHog's source at the tag v{version}:
# https://github.com/trufflesecurity/trufflehog/tree/v{version}
# The keywords and the patterns are TruffleHog's, and TruffleHog is released under the GNU Affero General Public
# License, version 3. So this file keeps that license, whose text is corpus/trufflehog-detectors.LICENSE.txt.
# THIRD_PARTY_NOTICES.md names this file. Do not edit it. Run the script again for a new version.
"""


class Unreadable(ValueError):
    """Raised when an expression holds a part that the evaluator does not know."""


@dataclass
class Detector:
    """One default detector: its package, its type, its keywords, and its patterns."""

    package: str
    name: str = ""
    keywords: list[str] = field(default_factory=list)
    patterns: dict[str, str] = field(default_factory=dict)
    unread: list[str] = field(default_factory=list)


@dataclass
class _Function:
    params: list[str]
    body: str


class _Package:
    """The Go files of one package of the checkout, other than its tests."""

    def __init__(self, source: Path, path: str) -> None:
        self.path = path
        self.text = "\n".join(file.read_text(encoding="utf-8") for file in sorted((source / path).glob("*.go"))
                              if not file.name.endswith("_test.go"))
        self.imports = _imports(self.text)
        self.functions = _functions(self.text)
        self.symbols = _symbols(self.text)


class Checkout:
    """A checkout of TruffleHog's source, read as text."""

    def __init__(self, source: Path) -> None:
        self.source = source
        self._packages: dict[str, _Package] = {}

    def package(self, path: str) -> _Package:
        if path not in self._packages:
            if not (self.source / path).is_dir():
                raise Unreadable(f"the checkout has no package {path}")
            self._packages[path] = _Package(self.source, path)
        return self._packages[path]


def enabled_packages(source: Path) -> tuple[list[str], list[str]]:
    """Returns the package of each detector that the CLI runs, in the order of defaults.go, and those that it drops.

    Raises:
        Unreadable: If a line of the list names no scanner in the form that the reader knows.
    """
    defaults = (source / "pkg/engine/defaults/defaults.go").read_text(encoding="utf-8")
    imports = _imports(defaults)
    body = defaults[defaults.index("func buildDetectorList()"):]
    listed, filtered = body.split("DeleteFunc", 1)
    listed = listed[listed.index("[]detectors.Detector{"):listed.index("\n\t}\n")]
    aliases = []
    for line in listed.splitlines()[1:]:
        line = re.sub(r"\s*//.*$", "", line).strip()
        if not line:
            continue
        # An entry is a scanner's zero value, such as &slack.Scanner{}, or its constructor, such as
        # aws_access_keys.New().
        entry = re.fullmatch(r"&(\w+)\.Scanner\{\},?|(\w+)\.New\(\),?", line)
        if not entry:
            raise Unreadable(f"buildDetectorList holds a line that the reader does not know: {line}")
        aliases.append(entry.group(1) or entry.group(2))
    flags = {}
    for case, flag in re.findall(r"case ([^:]+):\s*return !feature\.(\w+)\.Load\(\)", filtered):
        for alias in re.findall(r"\*(\w+)\.Scanner", case):
            flags[alias] = flag
    main = (source / "main.go").read_text(encoding="utf-8")
    # Only a store at the top level of the function, one tab in, turns a flag on for each run.
    on = set(re.findall(r"^\tfeature\.(\w+)\.Store\(true\)", main, re.MULTILINE))
    kept = [imports[alias] for alias in aliases if alias not in flags or flags[alias] in on]
    dropped = [imports[alias] for alias in aliases if alias in flags and flags[alias] not in on]
    return kept, dropped


def read_detector(checkout: Checkout, path: str) -> Detector:
    """Reads a detector's type, keywords, and patterns from its package and the scanners that it embeds."""
    detector = Detector(path)
    package = checkout.package(path)
    chain = [package] + _embedded(checkout, package)
    for holder in chain:
        returned = _method_return(holder.text, "Type")
        if returned is not None:
            named = re.fullmatch(r"detector_typepb\.DetectorType_(\w+)", returned)
            detector.name = named.group(1) if named else ""
            break
    # TruffleHog names a finding by the type of its result. A detector can give its results another type than its own,
    # as the Twilio API key detector gives Twilio, so that type names its findings.
    reported = set(re.findall(r"DetectorType:\s*detector_typepb\.DetectorType_(\w+)", package.text))
    if len(reported) == 1:
        detector.name = reported.pop()
    for holder in chain:
        returned = _method_return(holder.text, "Keywords")
        if returned is not None:
            try:
                detector.keywords = _Evaluator(checkout, holder).value(returned)
            except Unreadable as error:
                detector.unread.append(f"Keywords: {error}")
            break
    detector.patterns, unread = _patterns(checkout, package)
    detector.unread += unread
    if not detector.name:
        detector.unread.append("no type")
    if not detector.keywords:
        detector.unread.append("no keyword")
    if not detector.patterns:
        detector.unread.append("no pattern")
    return detector


def _patterns(checkout: Checkout, package: _Package) -> tuple[dict[str, str], list[str]]:
    """Returns each pattern that the detector finds a secret with, by its Go name, and what it could not read.

    A pattern is a package-level name set to `regexp.MustCompile(...)`, or to a call of a function that compiles one,
    such as `GetDCTokenPat(keywords)`. A name set to a list of patterns gives each one as `name[0]`, `name[1]`, and so
    on. A pattern that the package uses only with `MatchString`, such as a pattern of placeholders, rejects a value
    rather than finding one, so the table holds no such pattern.
    """
    patterns: dict[str, str] = {}
    unread: list[str] = []
    evaluator = _Evaluator(checkout, package)
    for name, expression in package.symbols.items():
        if _only_matches(package.text, name):
            continue
        calls = _calls(expression, "regexp.MustCompile(")
        if not calls and _compiles_by_function(checkout, package, expression):
            calls = [expression]
        for index, call in enumerate(calls):
            key = name if len(calls) == 1 else f"{name}[{index}]"
            try:
                patterns[key] = evaluator.value(call)
            except Unreadable as error:
                unread.append(f"{key}: {error}")
    # A detector can find its secret with another package's pattern, such as aws.SecretPat.FindAllStringSubmatch.
    for alias, name in re.findall(r"\b(\w+)\.(\w+)\.Find\w*\(", package.text):
        path = package.imports.get(alias, "")
        if path.startswith("pkg/detectors") and \
                checkout.package(path).symbols.get(name, "").startswith("regexp.MustCompile("):
            try:
                patterns.setdefault(f"{alias}.{name}", evaluator.value(f"{alias}.{name}"))
            except Unreadable as error:
                unread.append(f"{alias}.{name}: {error}")
    return patterns, unread


def _only_matches(text: str, name: str) -> bool:
    """Tells whether each use of a name, other than where it is set, calls MatchString or Match on it."""
    uses = [match for match in re.finditer(r"(?<![\w.])" + re.escape(name) + r"\b(?!\s*=[^=])", text)]
    return bool(uses) and all(re.match(r"\.Match(?:String)?\(", text[use.end():]) for use in uses)


def _compiles_by_function(checkout: Checkout, package: _Package, expression: str) -> bool:
    """Tells whether an expression calls a function of a detector's package that compiles a pattern."""
    call = re.fullmatch(r"(\w+)\.(\w+)\((.*)\)", expression, re.DOTALL)
    if not call or not package.imports.get(call.group(1), "").startswith("pkg/detectors/"):
        return False
    function = checkout.package(package.imports[call.group(1)]).functions.get(call.group(2))
    return function is not None and "regexp.MustCompile(" in function.body


def _imports(text: str) -> dict[str, str]:
    """Returns the path in the module of each import of the module's own packages, by its alias."""
    imports = {}
    for alias, path in re.findall(r'^\s*(?:(\w+)\s+)?"' + re.escape(_MODULE) + r'([^"]+)"', text, re.MULTILINE):
        imports[alias or path.rsplit("/", 1)[-1]] = path
    return imports


def _embedded(checkout: Checkout, package: _Package) -> list[_Package]:
    """Returns the packages of the scanners that the package's Scanner embeds, such as `v1.Scanner`, in order."""
    found = []
    struct = re.search(r"type [Ss]canner struct \{(.*?)\n\}", package.text, re.DOTALL)
    for alias in re.findall(r"^\s*\*?(\w+)\.\w+\s*$", struct.group(1) if struct else "", re.MULTILINE):
        path = package.imports.get(alias, "")
        if path.startswith("pkg/detectors/"):
            embedded = checkout.package(path)
            found += [embedded] + _embedded(checkout, embedded)
    return found


def _method_return(text: str, name: str) -> str | None:
    """Returns the expression that a scanner's method returns last, such as the list of `Keywords()`."""
    match = re.search(r"func \((?:\w+ )?\*?\w*[Ss]canner\) " + name + r"\(\)[^{]*\{", text)
    if not match:
        return None
    body = _body(text, match.end())
    index = body.rfind("return ")
    return _expression_at(body, index + len("return ")) if index >= 0 else None


def _body(text: str, start: int) -> str:
    """Returns the text between a brace that ends before the position and the brace that closes it."""
    depth, position = 1, start
    while position < len(text) and depth:
        position = _skip_literal(text, position)
        depth += {"{": 1, "}": -1}.get(text[position], 0)
        position += 1
    return text[start:position - 1]


def _skip_literal(text: str, position: int) -> int:
    """Returns the position of the last character of a literal or a comment that starts at the position.

    A string, a rune such as '"', and a comment can each hold a bracket or a quote that the caller must not count.
    When no literal or comment starts at the position, the position comes back as it is.
    """
    char = text[position]
    if text.startswith("//", position):
        end = text.find("\n", position)
        return (len(text) if end < 0 else end) - 1
    if text.startswith("/*", position):
        return text.index("*/", position + 2) + 1
    if char == "`":
        return text.index("`", position + 1)
    if char in "\"'":
        position += 1
        while text[position] != char:
            position += 2 if text[position] == "\\" else 1
    return position


def _function_spans(text: str) -> list[tuple[int, int]]:
    return [(match.end(), match.end() + len(_body(text, match.end())))
            for match in re.finditer(r"^func [^\n]*\{", text, re.MULTILINE)]


def _functions(text: str) -> dict[str, _Function]:
    """Returns each function of the package, with the names of its parameters, by its name."""
    functions = {}
    for match in re.finditer(r"^func (\w+)\(([^)]*)\)[^{\n]*\{", text, re.MULTILINE):
        params = [group.strip().split()[0] for group in match.group(2).split(",") if group.strip()]
        functions[match.group(1)] = _Function(params, _body(text, match.end()))
    return functions


def _calls(text: str, opener: str) -> list[str]:
    """Returns the argument of each call that starts with the opener, at the package level, outside any function."""
    spans = _function_spans(text)
    found = []
    index = text.find(opener)
    while index >= 0:
        start = index + len(opener)
        if not any(low <= index < high for low, high in spans):
            depth, position = 1, start
            while position < len(text) and depth:
                position = _skip_literal(text, position)
                depth += {"(": 1, ")": -1}.get(text[position], 0)
                position += 1
            found.append(text[start:position - 1].strip().rstrip(",").strip())
        index = text.find(opener, start)
    return found


def _symbols(text: str) -> dict[str, str]:
    """Returns each package-level name that is set to an expression, such as `keyPat = ...` or `const x = ...`."""
    spans = _function_spans(text)
    symbols = {}
    for match in re.finditer(r"^[ \t]*(?:const\s+|var\s+)?(\w+)(?:\s+(?:string|\[\]string))?\s*=[ \t]*", text,
                             re.MULTILINE):
        if not any(low <= match.start() < high for low, high in spans):
            symbols.setdefault(match.group(1), _expression_at(text, match.end()))
    return symbols


def _expression_at(text: str, start: int) -> str:
    """Returns the expression that starts at the position and ends at the end of its line, past open brackets."""
    depth, position = 0, start
    while position < len(text):
        position = _skip_literal(text, position)
        char = text[position]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                break
        elif char == "\n" and depth == 0:
            break
        position += 1
    return text[start:position].strip()


_TOKEN = re.compile(r'\s*(?:(`[^`]*`)|("(?:[^"\\]|\\.)*")|([A-Za-z_][\w.]*)|(\+)|(\()|(\))|(,)|(\[\]string\{)|(\})|(\d+)'
                    r'|(//[^\n]*))')
_KINDS = ("raw", "str", "name", "plus", "open", "close", "comma", "list", "end", "number", "comment")


def _tokens(expression: str) -> list[tuple[str, str]]:
    tokens, position = [], 0
    while position < len(expression) and expression[position:].strip():
        match = _TOKEN.match(expression, position)
        if not match:
            raise Unreadable(f"cannot read {expression[position:position + 20]!r}")
        kind = next(kind for kind, value in zip(_KINDS, match.groups()) if value is not None)
        if kind != "comment":
            tokens.append((kind, match.group(_KINDS.index(kind) + 1)))
        position = match.end()
    return tokens


class _Evaluator:
    """Evaluates a Go expression of strings and lists of strings, in the scope of a package."""

    def __init__(self, checkout: Checkout, package: _Package, bound: dict | None = None, depth: int = 0) -> None:
        if depth > 12:
            raise Unreadable("names refer to each other too deeply")
        self.checkout, self.package, self.bound, self.depth = checkout, package, bound or {}, depth
        self.tokens: list[tuple[str, str]] = []
        self.index = 0

    def value(self, expression: str):
        self.tokens, self.index = _tokens(expression), 0
        value = self._sum()
        if self.index != len(self.tokens):
            raise Unreadable(f"unexpected {self.tokens[self.index]}")
        return value

    def _peek(self) -> str | None:
        return self.tokens[self.index][0] if self.index < len(self.tokens) else None

    def _take(self, kind: str) -> str:
        if self._peek() != kind:
            raise Unreadable(f"expected {kind}, found {self._peek()}")
        self.index += 1
        return self.tokens[self.index - 1][1]

    def _sum(self):
        parts = [self._term()]
        while self._peek() == "plus":
            self._take("plus")
            parts.append(self._term())
        if len(parts) == 1:
            return parts[0]
        if not all(isinstance(part, str) for part in parts):
            raise Unreadable("adds a value that is not a string")
        return "".join(parts)

    def _arguments(self, closer: str) -> list:
        items = []
        while self._peek() not in (closer, None):
            items.append(self._sum())
            if self._peek() == "comma":
                self._take("comma")
        self._take(closer)
        return items

    def _term(self):
        kind = self._peek()
        if kind is None:
            raise Unreadable("the expression ends early")
        text = self.tokens[self.index][1]
        self.index += 1
        if kind == "raw":
            return text[1:-1]
        if kind == "str":
            return _go_string(text)
        if kind == "number":
            return int(text)
        if kind == "list":
            return self._arguments("end")
        if kind == "open":
            value = self._sum()
            self._take("close")
            return value
        if kind != "name":
            raise Unreadable(f"unexpected {kind}")
        if self._peek() == "open":
            self._take("open")
            return self._call(text, self._arguments("close"))
        return self._name(text)

    def _name(self, name: str):
        if name in self.bound:
            return self.bound[name]
        package, local = self._scope(name)
        if local not in package.symbols:
            raise Unreadable(f"unknown name {name}")
        return _Evaluator(self.checkout, package, depth=self.depth + 1).value(package.symbols[local])

    def _scope(self, name: str) -> tuple[_Package, str]:
        """Returns the package that defines a name, such as common.EmailPattern, and the name in it."""
        if "." not in name:
            return self.package, name
        alias, local = name.split(".", 1)
        path = self.package.imports.get(alias)
        if path is None and alias == "detectors" and self.package.path.startswith("pkg/detectors/"):
            path = "pkg/detectors"
        if path is None:
            raise Unreadable(f"unknown package {alias}")
        return self.checkout.package(path), local

    def _call(self, function: str, arguments: list):
        # The functions of Go's standard library that patterns use. Each acts as Go's documentation says.
        if function == "regexp.MustCompile" and len(arguments) == 1:
            return arguments[0]
        if function == "regexp.QuoteMeta" and len(arguments) == 1:
            return re.sub(r"([\\.+*?()|\[\]{}^$])", r"\\\1", arguments[0])
        if function == "strings.Join" and len(arguments) == 2 and isinstance(arguments[0], list):
            return arguments[1].join(arguments[0])
        if function == "strconv.Itoa" and len(arguments) == 1:
            return str(arguments[0])
        if function == "fmt.Sprintf" and arguments and isinstance(arguments[0], str):
            values = iter(arguments[1:])
            try:
                text = re.sub(r"%[sdv]", lambda _match: str(next(values)), arguments[0])
            except StopIteration as error:
                raise Unreadable("fmt.Sprintf has too few arguments") from error
            return text.replace("%%", "%")
        package, local = self._scope(function)
        defined = package.functions.get(local)
        if defined is None or len(defined.params) != len(arguments):
            raise Unreadable(f"unknown function {function}")
        return self._run(package, defined, dict(zip(defined.params, arguments)))

    def _run(self, package: _Package, function: _Function, bound: dict):
        """Evaluates a function whose body sets local names with := and ends by returning an expression."""
        scope = dict(bound)
        for name, expression in re.findall(r"^\s*(\w+)\s*:=\s*(.+?)\s*$", function.body, re.MULTILINE):
            scope[name] = _Evaluator(self.checkout, package, scope, self.depth + 1).value(expression)
        index = function.body.rfind("return ")
        if index < 0:
            raise Unreadable("the function returns nothing")
        returned = _expression_at(function.body, index + len("return "))
        return _Evaluator(self.checkout, package, scope, self.depth + 1).value(returned)


def _go_string(literal: str) -> str:
    """Returns the value of a Go string literal in double quotes."""
    body, out, index = literal[1:-1], [], 0
    simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "a": "\a", "b": "\b", "f": "\f",
              "v": "\v"}
    while index < len(body):
        char = body[index]
        if char != "\\":
            out.append(char)
            index += 1
            continue
        code = body[index + 1]
        if code in simple:
            out.append(simple[code])
            index += 2
        elif code == "x":
            out.append(chr(int(body[index + 2:index + 4], 16)))
            index += 4
        elif code in "uU":
            width = 4 if code == "u" else 8
            out.append(chr(int(body[index + 2:index + 2 + width], 16)))
            index += 2 + width
        else:
            raise Unreadable(f"unknown escape {code}")
    return "".join(out)


def toml_string(text: str) -> str:
    """Returns a TOML string of the text, in printable ASCII alone.

    A literal string holds the text as it stands. When the text holds a single quote, or a character that is not
    printable ASCII, a basic string escapes each such character by its code, so the file holds no hidden character.
    """
    if all(32 <= ord(char) < 127 for char in text) and "'" not in text:
        return f"'{text}'"
    out = []
    for char in text:
        if char in '"\\':
            out.append("\\" + char)
        elif 32 <= ord(char) < 127:
            out.append(char)
        elif ord(char) < 0x10000:
            out.append("\\" + f"u{ord(char):04x}")
        else:
            out.append("\\" + f"U{ord(char):08x}")
    return '"' + "".join(out) + '"'


def render(version: str, detectors: list[Detector]) -> str:
    """Returns the text of the table."""
    lines = [_HEADER.format(version=version), f'version = "{version}"', ""]
    for detector in detectors:
        lines += ["[[detector]]", f'name = "{detector.name}"', f'package = "{detector.package}"',
                  "keywords = [" + ", ".join(toml_string(word) for word in detector.keywords) + "]",
                  "[detector.patterns]"]
        lines += [f"{toml_string(name)} = {toml_string(pattern)}" for name, pattern in detector.patterns.items()]
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", required=True, help="A checkout of TruffleHog's source at the pinned tag.")
    parser.add_argument("--version", required=True, help="The version that tools.lock pins, such as 3.100.1.")
    parser.add_argument("--out", default="corpus/trufflehog-detectors.toml", help="The table to write.")
    options = parser.parse_args(argv)
    source = Path(options.source)
    checkout = Checkout(source)
    kept, dropped = enabled_packages(source)
    detectors = [read_detector(checkout, path) for path in kept]
    print(f"A feature flag that main.go leaves off drops {len(dropped)} detector(s):")
    for path in dropped:
        print(f"- {path}")
    unread = [detector for detector in detectors if detector.unread]
    if unread:
        print(f"The script could not read {len(unread)} detector(s), so it wrote no table:")
        for detector in unread:
            print(f"- {detector.package}: {'; '.join(detector.unread)[:300]}")
        return 1
    text = render(options.version, detectors)
    loaded = tomllib.loads(text)
    if [(item["name"], item["keywords"], item["patterns"]) for item in loaded["detector"]] != \
            [(detector.name, detector.keywords, detector.patterns) for detector in detectors]:
        print("The table does not read back as the detectors, so the script wrote no table.")
        return 1
    Path(options.out).parent.mkdir(parents=True, exist_ok=True)
    Path(options.out).write_text(text, encoding="utf-8")
    names = {detector.name for detector in detectors}
    print(f"Wrote {len(detectors)} detectors, with {len(names)} names, to {options.out}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
