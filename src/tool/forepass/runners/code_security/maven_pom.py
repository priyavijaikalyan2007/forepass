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

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from xml.parsers import expat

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
        element: The element, for its line and the line of its scope.
    """

    group_id: str
    artifact_id: str
    scope: str
    type: str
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
