# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2773ae1b-2126-4342-8b9a-e8ea2fd69bd0
# Created: 2026

# COMPONENT: ForePassArchitectureRules
# PURPOSE: Checks the class uses that a tool read against the target's [architecture]: layers, forbidden
#          dependencies, and cycles between components, rows T07-01 to T07-03.
# RELATES: [[ForePassArchUnitRunner]] [[ForePassJdepsRunner]] [[ForePassConfiguration]] [[ForePassNormalizer]]
# FLOW: tool uses -> collapse to top-level classes -> components -> violations -> findings at the class declaration
# SECURITY: Reads only source files inside the target, to find a class's file and its declaration line.

"""The architecture rules of category 7, for each tool that reads class uses (#474).

ArchUnit and jdeps each read which class uses which. ForePass checks those
uses once, here, so the two tools differ only in what they read. A finding
names one pair of top-level classes. Both tools place it at the declaration of
the using class, so the merged view joins their findings of one pair.

The rules:

- T07-01: a layer uses a layer above it. With `layers_skip = false`, the
  default, a layer that uses a layer more than one step below it skips a layer,
  and that is a finding too.
- T07-02: a component uses a component that a forbidden dependency names.
- T07-03: components that depend on each other in a cycle. One finding names
  each cycle group. It sits at the first class pair of the edge with the
  fewest class pairs, since that edge is the likely one to cut.

Without components, no rule runs. The note then counts the package cycles, as
the user chose on 27 December 2026.
"""

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import prose, sarif
from forepass.core.configuration import Architecture
from forepass.runners import scan_scope
from forepass.runners.code_security import spotbugs

LAYER_RULE = "layer-violation"
FORBIDDEN_RULE = "forbidden-dependency"
CYCLE_RULE = "component-cycle"
ROWS = {LAYER_RULE: "T07-01", FORBIDDEN_RULE: "T07-02", CYCLE_RULE: "T07-03"}
ISSUE_PROPERTY = "forepass/issue"
_SHOWN_LINES = 5
_SHOWN_EDGES = 6
_SHOWN_MEMBERS = 8
_COMMENT = re.compile(r"^\s*(?://|/\*|\*)")


@dataclass(frozen=True)
class Use:
    """One class that uses another, as a tool read it from class files.

    Attributes:
        origin: The using class, such as "com.example.web.Controller" or "com.example.web.Controller$Inner".
        target: The used class.
        lines: The source lines of the uses, when the tool reads them.
        source_name: The name of the using class's source file, such as "Controller.java", when the tool reads it.
    """

    origin: str
    target: str
    lines: tuple[int, ...] = ()
    source_name: str | None = None


@dataclass(frozen=True)
class Violation:
    """One broken rule: a class pair, or a cycle of components.

    Attributes:
        rule: LAYER_RULE, FORBIDDEN_RULE, or CYCLE_RULE.
        origin: The using top-level class.
        target: The used top-level class.
        lines: The source lines of the uses, when the tool reads them.
        source_name: The using class's source file name, when the tool reads it.
        message: The finding's message, without the lines.
        key: The issue: the class pair, or the components of a cycle. It keeps the fingerprint stable.
    """

    rule: str
    origin: str
    target: str
    lines: tuple[int, ...]
    source_name: str | None
    message: str
    key: str


@dataclass
class Report:
    """The findings of one tool's uses, and what the run left out.

    Attributes:
        findings: The findings.
        no_source: Violations in a class with no source file in the target, such as generated code.
        out_of_scope: Violations in a file out of the scan scope.
        note: The sentences for the run's message.
    """

    findings: list[sarif.Finding] = field(default_factory=list)
    no_source: int = 0
    out_of_scope: int = 0
    note: str = ""


def top_level(name: str) -> str:
    """Returns the top-level class of a class name, such as "a.B" for "a.B$Inner"."""
    return name.split("$", 1)[0]


def package_of(name: str) -> str:
    """Returns the package of a class name, or "" for the unnamed package."""
    return name.rpartition(".")[0]


def collapse(uses: Iterable[Use]) -> list[Use]:
    """Joins the uses of each pair of top-level classes, and drops a use inside one top-level class."""
    lines: dict[tuple[str, str], set[int]] = defaultdict(set)
    names: dict[tuple[str, str], str | None] = {}
    for use in uses:
        pair = (top_level(use.origin), top_level(use.target))
        if pair[0] == pair[1]:
            continue
        lines[pair].update(line for line in use.lines if line > 0)
        if names.get(pair) is None:
            names[pair] = use.source_name
    return [Use(origin, target, tuple(sorted(lines[(origin, target)])), names[(origin, target)])
            for origin, target in sorted(lines)]


class Components:
    """Finds the component of a class: the component with the most exact package pattern that holds it."""

    def __init__(self, architecture: Architecture) -> None:
        self._patterns: list[tuple[tuple[int, int], str, str, bool]] = []
        for component in architecture.components:
            for pattern in component.java:
                below = pattern.endswith("..")
                package = pattern.removesuffix("..")
                # More segments win. At equal segments, the exact package wins over the package and its subpackages.
                rank = (package.count(".") + 1, 0 if below else 1)
                self._patterns.append((rank, package, component.name, below))
        self._patterns.sort(key=lambda item: item[0], reverse=True)
        self._cache: dict[str, str | None] = {}

    def of(self, class_name: str) -> str | None:
        """Returns the name of the component that holds a class, or None."""
        package = package_of(class_name)
        if package not in self._cache:
            self._cache[package] = next(
                (
                    name
                    for _, pattern, name, below in self._patterns
                    if package == pattern or (below and package.startswith(pattern + "."))
                ),
                None,
            )
        return self._cache[package]


def violations(uses: Sequence[Use], architecture: Architecture) -> list[Violation]:
    """Returns each broken rule of the architecture, for uses already collapsed to top-level classes."""
    components = Components(architecture)
    found: list[Violation] = []
    layer_index = {name: index for index, name in enumerate(architecture.layers)}
    forbidden: dict[str, set[str]] = defaultdict(set)
    for rule in architecture.forbidden:
        forbidden[rule.origin].update(rule.targets)
    edges: dict[tuple[str, str], list[Use]] = defaultdict(list)
    for use in uses:
        origin, target = components.of(use.origin), components.of(use.target)
        if origin is None or target is None or origin == target:
            continue
        edges[(origin, target)].append(use)
        pair = f"{use.origin} -> {use.target}"
        if origin in layer_index and target in layer_index:
            message = _layer_message(use, origin, target, layer_index, architecture)
            if message:
                found.append(Violation(LAYER_RULE, use.origin, use.target, use.lines, use.source_name, message, pair))
        if target in forbidden.get(origin, ()):
            message = (
                f"The class {use.origin} of the component {origin} uses the class {use.target} of the component"
                f" {target}. A forbidden dependency of [architecture] says that {origin} may not use {target}."
            )
            found.append(Violation(FORBIDDEN_RULE, use.origin, use.target, use.lines, use.source_name, message, pair))
    found.extend(_cycles(edges))
    return found


def _layer_message(
    use: Use, origin: str, target: str, layer_index: Mapping[str, int], architecture: Architecture
) -> str | None:
    """Returns the message of a layer rule that a use breaks, or None."""
    step = layer_index[target] - layer_index[origin]
    if step < 0:
        return (
            f"The class {use.origin} of the layer {origin} uses the class {use.target} of the layer {target}, a layer"
            f" above it. In [architecture] layers, a layer uses only the layers below it."
        )
    if step > 1 and not architecture.layers_skip:
        skipped = ", ".join(architecture.layers[layer_index[origin] + 1 : layer_index[target]])
        return (
            f"The class {use.origin} of the layer {origin} uses the class {use.target} of the layer {target}, so it"
            f" skips the layer(s) {skipped}. Each layer uses only the layer right below it, unless [architecture]"
            " sets layers_skip = true."
        )
    return None


def _cycles(edges: Mapping[tuple[str, str], list[Use]]) -> list[Violation]:
    """Returns one violation for each group of components that depend on each other in a cycle."""
    graph: dict[str, set[str]] = defaultdict(set)
    for origin, target in edges:
        graph[origin].add(target)
    found = []
    for group in strongly_connected(graph):
        members = sorted(group)
        # The edges with the fewest class pairs come first, since they are the likely ones to cut.
        inside = sorted(
            (pair for pair in edges if pair[0] in group and pair[1] in group), key=lambda pair: (len(edges[pair]), pair)
        )
        weakest = inside[0]
        use = edges[weakest][0]
        counts = prose.sentences(f"{origin} uses {target} in {len(edges[(origin, target)])} class pair(s)"
                                 for origin, target in inside[:_SHOWN_EDGES])
        if len(inside) > _SHOWN_EDGES:
            counts += f" The cycle has {len(inside) - _SHOWN_EDGES} more edge(s)."
        names = _join(members) if len(members) <= _SHOWN_MEMBERS else (
            ", ".join(members[:_SHOWN_MEMBERS]) + f", and {len(members) - _SHOWN_MEMBERS} more"
        )
        message = (
            f"The {len(members)} components {names} depend on each other in a cycle. {counts} The fewest class"
            f" pairs are at {weakest[0]} to {weakest[1]}, where the class {use.origin} uses the class {use.target}"
        )
        more = len(edges[weakest]) - 1
        message += f", and {more} more class pair(s)." if more else "."
        found.append(
            Violation(CYCLE_RULE, use.origin, use.target, use.lines, use.source_name, message,
                      "cycle " + ", ".join(members))
        )
    return found


def strongly_connected(graph: Mapping[str, Iterable[str]]) -> list[set[str]]:
    """Returns each group of two or more nodes that reach each other, by Tarjan's algorithm, without recursion."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    groups: list[set[str]] = []
    nodes = sorted(set(graph) | {target for targets in graph.values() for target in targets})
    for start in nodes:
        if start in index:
            continue
        work = [(start, iter(sorted(graph.get(start, ()))))]
        index[start] = low[start] = len(index)
        stack.append(start)
        on_stack.add(start)
        while work:
            node, children = work[-1]
            child = next(children, None)
            if child is not None:
                if child not in index:
                    index[child] = low[child] = len(index)
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(sorted(graph.get(child, ())))))
                elif child in on_stack:
                    low[node] = min(low[node], index[child])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == index[node]:
                group = set()
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    group.add(member)
                    if member == node:
                        break
                if len(group) > 1:
                    groups.append(group)
    return groups


def package_cycles(uses: Sequence[Use]) -> tuple[int, int, int]:
    """Returns the cycle groups of the target's packages, the packages in them, and all the target's packages."""
    packages = {package_of(use.origin) for use in uses}
    graph: dict[str, set[str]] = defaultdict(set)
    for use in uses:
        origin, target = package_of(use.origin), package_of(use.target)
        if origin != target and target in packages:
            graph[origin].add(target)
    groups = strongly_connected(graph)
    return len(groups), sum(len(group) for group in groups), len(packages)


def unmatched(uses: Sequence[Use], architecture: Architecture) -> list[str]:
    """Returns the components that hold no class that the tool read, so no rule checks them."""
    components = Components(architecture)
    held = {components.of(name) for use in uses for name in (use.origin, use.target)}
    return [component.name for component in architecture.components if component.name not in held]


def report(
    tool_id: str,
    tool_label: str,
    uses: Sequence[Use],
    architecture: Architecture | None,
    source_root: Path,
    source_folders: tuple[tuple[str, Path | None], ...],
    scope: scan_scope.ScanScope | None = None,
) -> Report:
    """Checks a tool's uses against the architecture, and returns its findings and its note.

    Args:
        tool_id: The tool, which prefixes each rule, such as "archunit".
        tool_label: The tool's name in the note, such as "ArchUnit 1.5.1".
        uses: The tool's uses.
        architecture: The target's architecture, or None when it declares none.
        source_root: The target root.
        source_folders: Each source folder of the built modules, relative to the target root, with the host path of
            its module's classes.
        scope: The scan scope. A finding in a file out of it is omitted.
    """
    collapsed = collapse(uses)
    if architecture is None or not architecture.components:
        groups, cyclic, packages = package_cycles(collapsed)
        return Report(
            note=(
                f" {tool_label} read {packages} package(s). {cyclic} of them form {groups} cycle group(s), where each"
                " package of a group reaches each other one. No component is declared, so the rules of rows T07-01"
                " to T07-03 did not run. Declare components in [architecture] to check them."
            )
        )
    result = Report()
    found_files: dict[tuple[str, str | None], tuple[str | None, bool]] = {}
    for violation in violations(collapsed, architecture):
        relative = _relative_source(violation.origin, violation.source_name)
        cache_key = (violation.origin, violation.source_name)
        if cache_key not in found_files:
            found_files[cache_key] = spotbugs.source_file(source_root, source_folders, relative)
        uri = found_files[cache_key][0]
        if uri is None:
            result.no_source += 1
            continue
        if scope is not None and scope.excludes(uri):
            result.out_of_scope += 1
            continue
        message = violation.message
        if violation.lines:
            shown = ", ".join(str(line) for line in violation.lines[:_SHOWN_LINES])
            extra = len(violation.lines) - _SHOWN_LINES
            message += f" {tool_label} read the use at line(s) {shown}{f', and {extra} more' if extra > 0 else ''}."
        result.findings.append(
            sarif.Finding(
                rule_id=f"{tool_id}.{violation.rule}",
                message=message,
                uri=uri,
                start_line=declaration_line(source_root / uri, violation.origin),
                level="warning",
                fingerprint_key=violation.key,
                properties={"forepass/row": ROWS[violation.rule], ISSUE_PROPERTY: violation.key},
            )
        )
    missing = unmatched(collapsed, architecture)
    result.note = f" It found {len(result.findings)} broken rule(s) of [architecture]."
    if missing:
        result.note += (
            f" The component(s) {_join(missing)} hold no class that {tool_label} read, so no rule checks them. Check"
            " their package patterns."
        )
    if result.no_source:
        result.note += (
            f" It omitted {result.no_source} broken rule(s) in classes with no source file in the target, such as"
            " generated code."
        )
    if result.out_of_scope:
        result.note += f" It omitted {result.out_of_scope} broken rule(s) in files out of the scan scope."
    return result


def _relative_source(class_name: str, source_name: str | None) -> str:
    """Returns the path of a class's source file relative to its source folder, such as "com/example/A.java"."""
    package = package_of(class_name)
    name = source_name or class_name.rpartition(".")[2] + ".java"
    return f"{package.replace('.', '/')}/{name}" if package else name


def declaration_line(path: Path, class_name: str) -> int | None:
    """Returns the line that declares a top-level class in its source file, or None when ForePass cannot find it.

    Both tools place a finding there, so the merged view joins their findings of one class pair.
    """
    simple = re.escape(class_name.rpartition(".")[2])
    declaration = re.compile(rf"\b(?:class|interface|enum|record|@interface|object)\s+{simple}\b")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for number, line in enumerate(text.splitlines(), start=1):
        if not _COMMENT.match(line) and declaration.search(line):
            return number
    return None


def _join(names: Sequence[str]) -> str:
    """Joins names as a list in a sentence."""
    if len(names) <= 2:
        return " and ".join(names)
    return ", ".join(names[:-1]) + f", and {names[-1]}"
