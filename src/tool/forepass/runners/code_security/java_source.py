# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7d076802-ad7a-4d7d-b6e6-6370c9e440c2
# Created: 2026

# COMPONENT: ForePassJavaSource
# PURPOSE: Reads the declarations of a Java source file: its package, imports, and types, in-process.
# RELATES: [[ForePassJavaServicesCheck]]
# FLOW: java_services -> java_source.read -> skeleton without comments and strings -> types and members
# SECURITY: Reads text only. It runs and compiles nothing.

"""A light reader of Java declarations.

It is not a compiler. It removes comments and the text of strings, then
reads the package, the imports, each type with its modifiers, annotations,
and supertypes, and a few members of each type: its constructors, its
`String getId()` method, and its `static final String` constants. A
declaration may span lines.
"""

import re
from dataclasses import dataclass, field

_MODIFIERS = frozenset(
    {"public", "protected", "private", "abstract", "static", "final", "sealed", "non-sealed", "strictfp"}
)
_TYPE_KEYWORD = re.compile(r"(?<![\w$.@])(class|interface|enum|record)\s+([A-Za-z_$][\w$]*)")
_ANNOTATION_TYPE = re.compile(r"@\s*interface\s+([A-Za-z_$][\w$]*)")
_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
_IMPORT = re.compile(r"^\s*import\s+(static\s+)?([\w.]+)(\s*\.\s*\*)?\s*;", re.MULTILINE)
_ANNOTATION = re.compile(r"@\s*([A-Za-z_$][\w$.]*)\s*(\((?:[^()]|\([^()]*\))*\))?")
_STRING_MARK = re.compile(r'"S(\d+)"')
_CLASS_LITERAL = re.compile(r"([A-Za-z_$][\w$.]*)\s*\.\s*class\b")
_GET_ID = re.compile(r"\bString\s+getId\s*\(\s*\)\s*(?:throws\s+[\w.,\s]+)?\{")
_RETURN = re.compile(r"\breturn\s+([^;]+);")
_ORDER = re.compile(r"\bint\s+order\s*\(\s*\)\s*\{")
_NEW = re.compile(r"\bnew\s+([A-Za-z_$][\w$.]*)\s*[(<]")
_CONSTANT = re.compile(
    r"((?:\b(?:public|protected|private|static|final)\s+)*)\bString\s+([A-Za-z_$][\w$]*)\s*=\s*\"S(\d+)\"\s*;"
)


@dataclass
class JavaType:
    """One type declaration.

    Attributes:
        name: The simple name.
        canonical: The canonical name, such as `com.example.Outer.Inner`.
        binary: The binary name, such as `com.example.Outer$Inner`, as a services file writes it.
        kind: "class", "interface", "enum", "record", or "annotation".
        modifiers: The modifiers, such as "public" and "abstract".
        annotations: Each annotation as (name, arguments text).
        supertypes: The names after `extends` and `implements`, as written, without type arguments.
        line: The one-based line of the declaration's name.
        outer: The canonical name of the enclosing type, or None for a top-level type.
        constructors: Each declared constructor as (is public, has no parameters).
        constants: The value of each `static final String` constant, by name.
        get_id: The expression that `String getId()` returns, as written, or None.
        get_id_line: The one-based line of that return, or None.
        get_id_literal: The string that the expression is, when it is a literal, or None.
        declares_order: Whether the type declares `int order()`.
    """

    name: str
    canonical: str
    binary: str
    kind: str
    modifiers: frozenset[str]
    annotations: tuple[tuple[str, str], ...]
    supertypes: tuple[str, ...]
    line: int
    outer: str | None
    constructors: list[tuple[bool, bool]] = field(default_factory=list)
    constants: dict[str, str] = field(default_factory=dict)
    get_id: str | None = None
    get_id_line: int | None = None
    get_id_literal: str | None = None
    declares_order: bool = False

    @property
    def is_public(self) -> bool:
        """Returns whether the type is public."""
        return "public" in self.modifiers

    @property
    def is_concrete_class(self) -> bool:
        """Returns whether the type is a class that is not abstract."""
        return self.kind == "class" and "abstract" not in self.modifiers


@dataclass
class JavaFile:
    """The declarations of one Java source file.

    Attributes:
        package: The package, or "" for the unnamed package.
        imports: The single-type imports, as written.
        wildcard_imports: The packages or types of each `.*` import.
        types: Each type, outer types first.
        instantiated: The name of each type that a `new` expression creates, as written.
    """

    package: str
    imports: tuple[str, ...]
    wildcard_imports: tuple[str, ...]
    types: list[JavaType]
    instantiated: frozenset[str] = frozenset()

    def class_literals(self, arguments: str) -> list[str]:
        """Returns the names of the class literals in an annotation's arguments, such as `Foo.class`."""
        return _CLASS_LITERAL.findall(arguments)


def read(text: str) -> JavaFile:
    """Reads the declarations of Java source text."""
    skeleton, strings = _skeleton(text)
    package_match = _PACKAGE.search(skeleton)
    package = package_match.group(1) if package_match else ""
    imports = []
    wildcards = []
    for match in _IMPORT.finditer(skeleton):
        if match.group(1):
            continue
        (wildcards if match.group(3) else imports).append(match.group(2))
    depth = _depths(skeleton)
    lines = _line_starts(skeleton)
    found = []
    for match in _TYPE_KEYWORD.finditer(skeleton):
        kind, name = match.group(1), match.group(2)
        if kind == "record" and not re.match(r"\s*(?:<[^{(]*>)?\s*\(", skeleton[match.end() :]):
            continue
        found.append((match.start(), match.end(2), kind, name))
    for match in _ANNOTATION_TYPE.finditer(skeleton):
        found.append((match.start(), match.end(1), "annotation", match.group(1)))
    found.sort()
    types: list[JavaType] = []
    spans: list[tuple[int, int, JavaType]] = []
    for start, name_end, kind, name in found:
        brace = _header_end(skeleton, name_end)
        if brace is None:
            continue
        end = _matching_brace(skeleton, brace)
        outer = next((item for item in reversed(spans) if item[0] < start < item[1]), None)
        outer_type = outer[2] if outer else None
        prefix = _prefix(skeleton, start)
        annotations = tuple((m.group(1), m.group(2) or "") for m in _ANNOTATION.finditer(prefix))
        words = set(_ANNOTATION.sub(" ", prefix).split())
        modifiers = frozenset(words & _MODIFIERS)
        if outer_type is not None:
            canonical = f"{outer_type.canonical}.{name}"
            binary = f"{outer_type.binary}${name}"
        else:
            canonical = f"{package}.{name}" if package else name
            binary = canonical
        java_type = JavaType(
            name=name,
            canonical=canonical,
            binary=binary,
            kind=kind,
            modifiers=modifiers,
            annotations=annotations,
            supertypes=_supertypes(skeleton[name_end:brace], kind),
            line=_line_of(lines, name_end - 1),
            outer=outer_type.canonical if outer_type else None,
        )
        _read_members(java_type, skeleton, strings, depth, lines, brace, end)
        types.append(java_type)
        spans.append((brace, end, java_type))
    return JavaFile(
        package=package,
        imports=tuple(imports),
        wildcard_imports=tuple(wildcards),
        types=types,
        instantiated=frozenset(_NEW.findall(skeleton)),
    )


def _skeleton(text: str) -> tuple[str, list[str]]:
    """Returns the text with comments blanked and each string replaced by `"S<n>"`, and the strings.

    Line breaks stay where they were, so a line number of the skeleton is a line number of the text.
    """
    out: list[str] = []
    strings: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        pair = text[index : index + 2]
        if pair == "//":
            end = text.find("\n", index)
            end = length if end == -1 else end
            index = end
        elif pair == "/*":
            end = text.find("*/", index + 2)
            end = length if end == -1 else end + 2
            out.append("\n" * text.count("\n", index, end))
            index = end
        elif text.startswith('"""', index):
            end = _string_end(text, index + 3, '"""')
            value = text[index + 3 : end]
            out.append(f'"S{len(strings)}"' + "\n" * value.count("\n"))
            strings.append(value)
            index = end + 3
        elif char == '"':
            end = _string_end(text, index + 1, '"')
            strings.append(text[index + 1 : end])
            out.append(f'"S{len(strings) - 1}"')
            index = end + 1
        elif char == "'":
            end = _string_end(text, index + 1, "'")
            out.append("'c'")
            index = end + 1
        else:
            out.append(char)
            index += 1
    return "".join(out), strings


def _string_end(text: str, index: int, quote: str) -> int:
    """Returns the index of the closing quote of a string, or the end of the line for a broken one."""
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text.startswith(quote, index):
            return index
        if len(quote) == 1 and text[index] == "\n":
            return index
        index += 1
    return len(text)


def _depths(skeleton: str) -> list[int]:
    """Returns the brace depth before each character."""
    depth = 0
    result = []
    for char in skeleton:
        result.append(depth)
        if char == "{":
            depth += 1
        elif char == "}":
            depth = max(0, depth - 1)
    return result


def _line_starts(skeleton: str) -> list[int]:
    """Returns the offset where each line starts."""
    return [0] + [index + 1 for index, char in enumerate(skeleton) if char == "\n"]


def _line_of(starts: list[int], offset: int) -> int:
    """Returns the one-based line of an offset."""
    low, high = 0, len(starts)
    while low < high:
        middle = (low + high) // 2
        if starts[middle] <= offset:
            low = middle + 1
        else:
            high = middle
    return low


def _header_end(skeleton: str, index: int) -> int | None:
    """Returns the offset of the `{` that opens a type's body, outside parentheses and type arguments."""
    parens = 0
    angles = 0
    while index < len(skeleton):
        char = skeleton[index]
        if char == "(":
            parens += 1
        elif char == ")":
            parens -= 1
        elif char == "<":
            angles += 1
        elif char == ">":
            angles = max(0, angles - 1)
        elif char == "{" and parens == 0 and angles == 0:
            return index
        elif char in ";}" and parens == 0:
            return None
        index += 1
    return None


def _matching_brace(skeleton: str, brace: int) -> int:
    """Returns the offset of the `}` that closes a `{`, or the end of the text."""
    depth = 0
    for index in range(brace, len(skeleton)):
        if skeleton[index] == "{":
            depth += 1
        elif skeleton[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return len(skeleton)


def _prefix(skeleton: str, start: int) -> str:
    """Returns the modifiers and annotations before a declaration, back to the previous statement."""
    index = start - 1
    parens = 0
    while index >= 0:
        char = skeleton[index]
        if char == ")":
            parens += 1
        elif char == "(":
            parens -= 1
        elif char in ";{}" and parens == 0:
            break
        index -= 1
    return skeleton[index + 1 : start]


def _strip_type_arguments(text: str) -> str:
    """Removes each `<...>`, nested ones included."""
    out = []
    depth = 0
    for char in text:
        if char == "<":
            depth += 1
        elif char == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(char)
    return "".join(out)


def _supertypes(header: str, kind: str) -> tuple[str, ...]:
    """Returns the names after `extends` and `implements` in a type header."""
    header = _strip_type_arguments(header)
    if kind == "record":
        header = re.sub(r"^\s*\((?:[^()]|\([^()]*\))*\)", " ", header, count=1)
    header = _ANNOTATION.sub(" ", header)
    names: list[str] = []
    for keyword in ("extends", "implements"):
        match = re.search(rf"\b{keyword}\b(.*?)(?=\bimplements\b|\bpermits\b|$)", header, re.DOTALL)
        if match:
            names.extend(part.strip() for part in match.group(1).split(",") if part.strip())
    return tuple(re.sub(r"\s+", "", name) for name in names)


def _read_members(
    java_type: JavaType,
    skeleton: str,
    strings: list[str],
    depth: list[int],
    lines: list[int],
    brace: int,
    end: int,
) -> None:
    """Reads the constructors, the `getId` method, and the string constants that the type declares."""
    member_depth = depth[brace] + 1
    body = skeleton[brace + 1 : end]
    offset = brace + 1

    def at_member_level(position: int) -> bool:
        return depth[offset + position] == member_depth

    for match in _CONSTANT.finditer(body):
        words = set(match.group(1).split())
        if at_member_level(match.start(2)) and (
            java_type.kind == "interface" or {"static", "final"} <= words
        ):
            java_type.constants[match.group(2)] = strings[int(match.group(3))]
    if java_type.kind in ("class", "enum"):
        constructor = re.compile(rf"(?<![\w$.]){re.escape(java_type.name)}\s*\(([^)]*)\)\s*(?:throws\s+[\w.,\s]+)?\{{")
        for match in constructor.finditer(body):
            if not at_member_level(match.start()):
                continue
            prefix = _prefix(skeleton, offset + match.start())
            words = _ANNOTATION.sub(" ", prefix).split()
            if any(word not in ("public", "protected", "private") for word in words):
                continue
            java_type.constructors.append(("public" in words, not match.group(1).strip()))
    java_type.declares_order = any(at_member_level(match.start()) for match in _ORDER.finditer(body))
    for match in _GET_ID.finditer(body):
        if not at_member_level(match.start()):
            continue
        method_end = _matching_brace(skeleton, offset + match.end() - 1)
        returned = _RETURN.search(skeleton, offset + match.end(), method_end)
        if returned is None:
            break
        expression = returned.group(1).strip()
        java_type.get_id = expression
        java_type.get_id_line = _line_of(lines, returned.start())
        literal = _STRING_MARK.fullmatch(expression)
        if literal:
            java_type.get_id_literal = strings[int(literal.group(1))]
        break
