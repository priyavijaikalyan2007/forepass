# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 22766ef0-340c-4974-94c1-c0eef95ec496
# Created: 2026

# COMPONENT: ForePassMavenPom
# PURPOSE: Reads a Maven pom.xml into a small element tree with line numbers, safely.
# RELATES: [[ForePassJavaServicesCheck]]
# FLOW: a check -> maven_pom.read -> expat -> Element tree -> dependencies and their scopes
# SECURITY: A pom.xml in a target is untrusted XML. The reader refuses any DOCTYPE, so no entity is
#           declared or expanded, and it fetches nothing.

"""A small, safe reader for Maven `pom.xml` files.

`xml.etree.ElementTree` keeps no line numbers, so this reader drives expat
itself. It refuses a document with a DOCTYPE, which is the only place where
XML declares entities. A Maven `pom.xml` has no DOCTYPE.
"""

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from xml.parsers import expat

from forepass.runners import exclusions
from forepass.runners.scan_scope import ScanScope

_MAX_FILE_BYTES = 2 * 1024 * 1024


class PomError(Exception):
    """A pom.xml that the reader refuses: too large, not XML, or with a DOCTYPE."""


@dataclass
class Element:
    """One XML element.

    Attributes:
        tag: The local name, without the Maven namespace.
        line: The one-based line where the element starts.
        text: The text directly inside the element, stripped.
        children: The child elements, in order.
    """

    tag: str
    line: int
    text: str = ""
    children: list["Element"] = field(default_factory=list)

    def child(self, tag: str) -> "Element | None":
        """Returns the first child with a tag, or None."""
        return next((element for element in self.children if element.tag == tag), None)

    def children_named(self, tag: str) -> Iterator["Element"]:
        """Yields each child with a tag."""
        return (element for element in self.children if element.tag == tag)

    def path(self, *tags: str) -> "Element | None":
        """Returns the element at a path of first children, or None."""
        node: Element | None = self
        for tag in tags:
            node = node.child(tag) if node is not None else None
        return node

    def text_of(self, tag: str) -> str:
        """Returns the text of the first child with a tag, or ""."""
        node = self.child(tag)
        return node.text if node is not None else ""


@dataclass(frozen=True)
class Dependency:
    """One `<dependency>` element.

    Attributes:
        group_id: The groupId, as written.
        artifact_id: The artifactId, as written.
        scope: The scope, as written, or "" when there is none.
        type: The type, as written, or "".
        version: The version, as written, or "".
        element: The element, for its line and the line of its scope.
    """

    group_id: str
    artifact_id: str
    scope: str
    type: str
    version: str
    element: Element


def parse(text: str) -> Element:
    """Parses pom.xml text into its root element.

    Raises:
        PomError: If the text is not well-formed XML or holds a DOCTYPE.
    """
    parser = expat.ParserCreate(namespace_separator="}")
    stack: list[Element] = []
    texts: list[list[str]] = []
    root: list[Element] = []

    def refuse_doctype(*_: object) -> None:
        raise PomError("The pom.xml declares a DOCTYPE, which ForePass does not read.")

    def start(name: str, _attributes: dict[str, str]) -> None:
        element = Element(tag=name.rsplit("}", 1)[-1], line=parser.CurrentLineNumber)
        if stack:
            stack[-1].children.append(element)
        else:
            root.append(element)
        stack.append(element)
        texts.append([])

    def end(_name: str) -> None:
        element = stack.pop()
        element.text = "".join(texts.pop()).strip()

    def data(chunk: str) -> None:
        if texts:
            texts[-1].append(chunk)

    parser.StartDoctypeDeclHandler = refuse_doctype
    parser.EntityDeclHandler = refuse_doctype
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = data
    try:
        parser.Parse(text, True)
    except expat.ExpatError as error:
        raise PomError(f"The pom.xml is not well-formed XML: {error}.") from error
    if not root:
        raise PomError("The pom.xml has no root element.")
    return root[0]


def read(path: Path) -> Element:
    """Reads a pom.xml file into its root element.

    Raises:
        PomError: If the file is too large, cannot be read, is not XML, or holds a DOCTYPE.
    """
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            raise PomError("The pom.xml is over 2 MB.")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise PomError(f"The pom.xml cannot be read: {error}.") from error
    return parse(text)


def dependencies(container: Element | None) -> list[Dependency]:
    """Returns each `<dependency>` of a `<dependencies>` element's parent, such as the project.

    Args:
        container: The element that holds `<dependencies>`, such as the project or
            its `<dependencyManagement>`.
    """
    block = container.child("dependencies") if container is not None else None
    if block is None:
        return []
    return [
        Dependency(
            group_id=item.text_of("groupId"),
            artifact_id=item.text_of("artifactId"),
            scope=item.text_of("scope"),
            type=item.text_of("type"),
            version=item.text_of("version"),
            element=item,
        )
        for item in block.children_named("dependency")
    ]


def parent_path(pom_path: Path, project: Element) -> Path | None:
    """Returns the file of the parent pom that `<relativePath>` names, or None when there is no such file.

    It is None when the pom has no parent, and when an empty `<relativePath/>` says that the parent comes
    from a repository. Maven's default relativePath is `../pom.xml`.
    """
    parent = project.child("parent")
    if parent is None:
        return None
    relative = parent.child("relativePath")
    if relative is None:
        candidate = pom_path.parent.parent / "pom.xml"
    elif not relative.text:
        return None
    else:
        candidate = pom_path.parent / relative.text
        if candidate.is_dir():
            candidate = candidate / "pom.xml"
    return candidate


def parent_chain(root: Path, pom_path: Path, pom: Element) -> tuple[list[tuple[Path, Element]], bool]:
    """Returns a pom and its parent poms in the target, nearest first, and whether the chain is complete.

    The chain is not complete when a parent comes from a repository, lies outside the target, or cannot be
    read. Its properties and its dependencyManagement are then out of sight.

    Args:
        root: The target folder, resolved.
        pom_path: The pom file.
        pom: The pom's root element.
    """
    chain = [(pom_path.resolve(), pom)]
    while True:
        current_path, current = chain[-1]
        if current.child("parent") is None:
            return chain, True
        candidate = parent_path(current_path, current)
        if candidate is None:
            # An empty relativePath means the parent comes from a repository.
            return chain, False
        try:
            resolved = candidate.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            return chain, False
        if any(resolved == path for path, _ in chain) or not resolved.is_file():
            return chain, False
        try:
            chain.append((resolved, read(resolved)))
        except PomError:
            return chain, False


@dataclass(frozen=True)
class Property:
    """One property that a pom of a chain defines.

    Attributes:
        value: The value, as written.
        path: The pom file that defines it.
        line: The line of its element.
    """

    value: str
    path: Path
    line: int


_REFERENCE = re.compile(r"\$\{([^}]+)\}")
_MAX_RESOLVE_DEPTH = 10


def properties(chain: list[tuple[Path, Element]]) -> dict[str, Property]:
    """Returns the properties of a pom chain. The nearest pom wins, as in Maven.

    It holds each `<properties>` entry, and `project.version`, `project.groupId`,
    `project.artifactId`, and `project.parent.version` of the nearest pom.
    """
    found: dict[str, Property] = {}
    for path, project in chain:
        block = project.child("properties")
        for entry in block.children if block is not None else []:
            found.setdefault(entry.tag, Property(entry.text, path, entry.line))
    path, nearest = chain[0]
    parent = nearest.child("parent")
    version = nearest.child("version") or (parent.child("version") if parent is not None else None)
    if version is not None:
        found.setdefault("project.version", Property(version.text, path, version.line))
    if parent is not None and parent.child("version") is not None:
        node = parent.child("version")
        found.setdefault("project.parent.version", Property(node.text, path, node.line))
    group = nearest.child("groupId") or (parent.child("groupId") if parent is not None else None)
    if group is not None:
        found.setdefault("project.groupId", Property(group.text, path, group.line))
    artifact = nearest.child("artifactId")
    if artifact is not None:
        found.setdefault("project.artifactId", Property(artifact.text, path, artifact.line))
    return found


def resolve(value: str, defined: dict[str, Property]) -> tuple[str, Property | None] | None:
    """Resolves the `${name}` references of a value.

    Returns:
        The resolved value and the property that holds its literal, or None when a reference stays
        unresolved. The property is None when the value holds no reference.
    """
    holder: Property | None = None
    for _ in range(_MAX_RESOLVE_DEPTH):
        match = _REFERENCE.search(value)
        if match is None:
            return value, holder
        entry = defined.get(match.group(1))
        if entry is None:
            return None
        if match.group(0) == value:
            holder = entry
        value = value[: match.start()] + entry.value + value[match.end():]
    return None


def pom_files(root: Path, scope: ScanScope) -> list[str]:
    """Returns each `pom.xml` in the scan scope, relative to the target root, sorted.

    The walk leaves out the folders that ForePass always leaves out, such as `target`.
    """
    found: list[str] = []
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not scope.excludes((relative_dir / name).as_posix())
        )
        if "pom.xml" in files:
            relative = (relative_dir / "pom.xml").as_posix()
            path = Path(directory) / "pom.xml"
            if not scope.excludes(relative) and path.is_file() and not path.is_symlink():
                found.append(relative)
    return sorted(found)
