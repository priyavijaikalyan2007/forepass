# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b49b21e4-26f9-412f-a038-06e7986899be
# Created: 2026

# COMPONENT: ForePassJavaClasses
# PURPOSE: Reads the header, the methods, and the annotations of Java class files, from class folders and jars.
# RELATES: [[ForePassJavaServicesCheck]] [[ForePassJavaBuild]] [[ForePassJazzerRunner]]
# FLOW: ClassIndex(roots) -> header(name) -> is_subtype(name, interface) -> True, False, or None
# SECURITY: Reads only, in-process, with a size limit on each class file and each jar entry. It runs no class
#           and follows no link out of the folders it is given.

"""A reader of Java class file headers.

The Java Virtual Machine Specification, section 4.1, lays out a class file:
the magic number `0xCAFEBABE`, two version numbers, the constant pool, the
access flags, the class, the superclass, and the interfaces. `read_header`
stops there, since the walk of a class's supertypes needs nothing more. Section
4.4 gives the size of each constant pool entry. A `long` or a `double` takes two
slots.

`read_members` reads on, through the fields and the methods of section 4.1, to
the class's and each method's annotations, of the attributes
`RuntimeVisibleAnnotations` and `RuntimeInvisibleAnnotations` of section 4.7.16.
The fuzz runner finds Jazzer's fuzz tests with it.

A class name here is in the internal form of the class file, such as
`org/keycloak/authentication/AuthenticatorFactory`, with `$` for a nested
class.
"""

import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

_MAGIC = 0xCAFEBABE
_MAX_CLASS_BYTES = 16 * 1024 * 1024
_ACC_INTERFACE = 0x0200
_ACC_ABSTRACT = 0x0400
_ACC_PUBLIC = 0x0001

# The size, after the tag, of each constant pool entry with a fixed size. Section 4.4 of the specification.
_FIXED = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
_UTF8, _CLASS, _LONG, _DOUBLE = 1, 7, 5, 6
_ACC_STATIC = 0x0008
_ANNOTATION_ATTRIBUTES = ("RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations")
# The element value tags of section 4.7.16.1 whose value is one constant pool index.
_CONSTANT_TAGS = frozenset(b"BCDFIJSZsc")

# The packages of the Java platform. A platform class cannot implement a type outside the platform.
_PLATFORM = ("java/", "javax/", "jdk/", "sun/", "com/sun/")


class ClassFileError(ValueError):
    """A class file that the reader refuses: too short, too large, or not a class file."""


@dataclass(frozen=True)
class ClassHeader:
    """The header of one class file.

    Attributes:
        name: The class's internal name.
        super_name: The superclass's internal name, or None for java/lang/Object.
        interfaces: The internal names of the interfaces that the class names itself.
        access: The access flags.
    """

    name: str
    super_name: str | None
    interfaces: tuple[str, ...]
    access: int

    @property
    def is_interface(self) -> bool:
        """Returns whether the class file holds an interface."""
        return bool(self.access & _ACC_INTERFACE)

    @property
    def is_abstract(self) -> bool:
        """Returns whether the class is abstract. An interface is abstract too."""
        return bool(self.access & (_ACC_ABSTRACT | _ACC_INTERFACE))

    @property
    def is_public(self) -> bool:
        """Returns whether the class is public."""
        return bool(self.access & _ACC_PUBLIC)


def read_header(data: bytes) -> ClassHeader:
    """Reads the header of a class file.

    Raises:
        ClassFileError: If the bytes are not a class file that the reader can read.
    """
    return _read(data, members=False)[0]


@dataclass(frozen=True)
class Method:
    """One method of a class file.

    Attributes:
        name: The method's name, such as "parse", or "<init>" for a constructor.
        descriptor: The method's descriptor, such as "([B)V".
        access: The access flags.
        annotations: The descriptors of the method's annotation types, such as
            "Lcom/code_intelligence/jazzer/junit/FuzzTest;".
    """

    name: str
    descriptor: str
    access: int
    annotations: tuple[str, ...]

    @property
    def is_public(self) -> bool:
        """Returns whether the method is public."""
        return bool(self.access & _ACC_PUBLIC)

    @property
    def is_static(self) -> bool:
        """Returns whether the method is static."""
        return bool(self.access & _ACC_STATIC)


@dataclass(frozen=True)
class ClassMembers:
    """The header, the annotations, and the methods of one class file.

    Attributes:
        header: The class's header.
        annotations: The descriptors of the class's own annotation types.
        methods: The class's methods, in file order.
        source_file: The name of the source file that the class came from, as its SourceFile attribute names it,
            such as "Parser.java" or "Greeter.groovy", or None when it names none.
    """

    header: ClassHeader
    annotations: tuple[str, ...]
    methods: tuple[Method, ...]
    source_file: str | None = None


def read_members(data: bytes) -> ClassMembers:
    """Reads the header, the annotations, and the methods of a class file.

    Raises:
        ClassFileError: If the bytes are not a class file that the reader can read.
    """
    header, members = _read(data, members=True)
    annotations, methods, source = members or ((), (), None)
    return ClassMembers(header=header, annotations=annotations, methods=methods, source_file=source)


def _read(
    data: bytes, *, members: bool
) -> tuple[ClassHeader, tuple[tuple[str, ...], tuple[Method, ...], str | None] | None]:
    """Reads a class file's header, and its annotations and methods when asked."""
    if len(data) > _MAX_CLASS_BYTES:
        raise ClassFileError("The class file is over 16 MB.")
    try:
        if struct.unpack_from(">I", data, 0)[0] != _MAGIC:
            raise ClassFileError("The file does not start with the class file magic number.")
        count = struct.unpack_from(">H", data, 8)[0]
        offset = 10
        utf8: dict[int, str] = {}
        classes: dict[int, int] = {}
        index = 1
        while index < count:
            tag = data[offset]
            offset += 1
            if tag == _UTF8:
                length = struct.unpack_from(">H", data, offset)[0]
                utf8[index] = data[offset + 2 : offset + 2 + length].decode("utf-8", errors="replace")
                offset += 2 + length
            elif tag in _FIXED:
                if tag == _CLASS:
                    classes[index] = struct.unpack_from(">H", data, offset)[0]
                offset += _FIXED[tag]
                if tag in (_LONG, _DOUBLE):
                    index += 1
            else:
                raise ClassFileError(f"The constant pool holds an unknown tag {tag}.")
            index += 1
        access, this_index, super_index, interface_count = struct.unpack_from(">HHHH", data, offset)
        offset += 8
        interface_indexes = struct.unpack_from(f">{interface_count}H", data, offset)
        offset += 2 * interface_count
        found = _members(data, offset, utf8) if members else None
    except (struct.error, IndexError, RecursionError) as error:
        raise ClassFileError("The class file ends too early.") from error

    def name_of(class_index: int) -> str:
        name = utf8.get(classes.get(class_index, -1))
        if name is None:
            raise ClassFileError("The class file names a class that its constant pool does not hold.")
        return name

    header = ClassHeader(
        name=name_of(this_index),
        super_name=name_of(super_index) if super_index else None,
        interfaces=tuple(name_of(item) for item in interface_indexes),
        access=access,
    )
    return header, found


def _members(
    data: bytes, offset: int, utf8: dict[int, str]
) -> tuple[tuple[str, ...], tuple[Method, ...], str | None]:
    """Reads the fields, the methods, and the class attributes that follow the interfaces."""
    field_count = struct.unpack_from(">H", data, offset)[0]
    offset += 2
    for _ in range(field_count):
        offset, _annotations, _source = _attributes(data, offset + 6, utf8)
    method_count = struct.unpack_from(">H", data, offset)[0]
    offset += 2
    methods: list[Method] = []
    for _ in range(method_count):
        access, name_index, descriptor_index = struct.unpack_from(">HHH", data, offset)
        offset, annotations, _source = _attributes(data, offset + 6, utf8)
        methods.append(Method(
            name=utf8.get(name_index, ""),
            descriptor=utf8.get(descriptor_index, ""),
            access=access,
            annotations=annotations,
        ))
    _end, class_annotations, source = _attributes(data, offset, utf8)
    return class_annotations, tuple(methods), source


def _attributes(data: bytes, offset: int, utf8: dict[int, str]) -> tuple[int, tuple[str, ...], str | None]:
    """Reads an attribute table. Returns the offset after it, the annotation types that it names, and its SourceFile.

    JVMS 4.7.10 gives SourceFile as a u2 index of the constant pool's name of the source file.
    """
    count = struct.unpack_from(">H", data, offset)[0]
    offset += 2
    annotations: list[str] = []
    source: str | None = None
    for _ in range(count):
        name_index, length = struct.unpack_from(">HI", data, offset)
        offset += 6
        end = offset + length
        if end > len(data):
            raise ClassFileError("The class file ends too early.")
        if utf8.get(name_index) in _ANNOTATION_ATTRIBUTES:
            number = struct.unpack_from(">H", data, offset)[0]
            position = offset + 2
            for _ in range(number):
                annotations.append(utf8.get(struct.unpack_from(">H", data, position)[0], ""))
                position = _skip_annotation(data, position)
        elif utf8.get(name_index) == "SourceFile" and length == 2:
            source = utf8.get(struct.unpack_from(">H", data, offset)[0])
        offset = end
    return offset, tuple(annotations), source


def _skip_annotation(data: bytes, offset: int) -> int:
    """Returns the offset after one annotation structure of section 4.7.16."""
    pairs = struct.unpack_from(">H", data, offset + 2)[0]
    offset += 4
    for _ in range(pairs):
        offset = _skip_element_value(data, offset + 2)
    return offset


def _skip_element_value(data: bytes, offset: int) -> int:
    """Returns the offset after one element value of section 4.7.16.1."""
    tag = data[offset]
    offset += 1
    if tag in _CONSTANT_TAGS:
        return offset + 2
    if tag == ord("e"):
        return offset + 4
    if tag == ord("@"):
        return _skip_annotation(data, offset)
    if tag == ord("["):
        values = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        for _ in range(values):
            offset = _skip_element_value(data, offset)
        return offset
    raise ClassFileError(f"An annotation holds an unknown element value tag {tag}.")


class ClassIndex:
    """Finds class files by internal name in class folders and jars, in classpath order."""

    def __init__(self, roots: list[Path], *, within: Path | None = None) -> None:
        """Opens an index.

        Args:
            roots: The class folders and jars, in classpath order.
            within: A folder that each root and each class file must resolve inside, or None for no limit.
        """
        self._within = within.resolve() if within is not None else None
        self._folders: list[Path] = []
        self._jars: list[tuple[Path, dict[str, zipfile.ZipInfo]]] = []
        self._cache: dict[str, ClassHeader | None] = {}
        self.unreadable = 0
        self.dropped = 0
        for root in roots:
            if not self._allowed(root):
                self.dropped += 1
            elif root.is_dir():
                self._folders.append(root)
            elif root.is_file() and root.suffix in (".jar", ".zip"):
                self._open_jar(root)
            else:
                self.dropped += 1

    @property
    def complete(self) -> bool:
        """Returns whether the index read each root and each class file that it looked up.

        A class that a complete index does not hold is in no root. An incomplete index cannot tell.
        """
        return self.dropped == 0 and self.unreadable == 0

    def header(self, name: str) -> ClassHeader | None:
        """Returns the header of the first class file with an internal name, or None when no root holds it."""
        if name not in self._cache:
            self._cache[name] = self._find(name)
        return self._cache[name]

    def is_subtype(self, name: str, supertype: str) -> bool | None:
        """Returns whether a class is the supertype or extends or implements it, through its supertypes.

        Returns None when the answer depends on a class that no root holds. A class of the Java platform is
        read as a dead end, since it cannot implement a type outside the platform. So for such a supertype,
        each class of the platform needs no root.
        """
        platform_target = supertype.startswith(_PLATFORM)
        seen: set[str] = set()
        pending = [name]
        unknown = False
        while pending:
            current = pending.pop()
            if current == supertype:
                return True
            if current in seen:
                continue
            seen.add(current)
            if current == "java/lang/Object" or (current.startswith(_PLATFORM) and not platform_target):
                continue
            header = self.header(current)
            if header is None:
                unknown = True
                continue
            if header.super_name is not None:
                pending.append(header.super_name)
            pending.extend(header.interfaces)
        return None if unknown else False

    def _find(self, name: str) -> ClassHeader | None:
        relative = f"{name}.class"
        for folder in self._folders:
            path = folder / relative
            if path.is_file() and self._allowed(path):
                return self._parse(path.read_bytes() if path.stat().st_size <= _MAX_CLASS_BYTES else b"")
        for jar, entries in self._jars:
            info = entries.get(relative)
            if info is None or info.file_size > _MAX_CLASS_BYTES:
                continue
            try:
                with zipfile.ZipFile(jar) as archive, archive.open(info) as handle:
                    return self._parse(handle.read(_MAX_CLASS_BYTES + 1))
            except (OSError, zipfile.BadZipFile, RuntimeError):
                self.unreadable += 1
        return None

    def _parse(self, data: bytes) -> ClassHeader | None:
        try:
            return read_header(data)
        except ClassFileError:
            self.unreadable += 1
            return None

    def _open_jar(self, jar: Path) -> None:
        try:
            with zipfile.ZipFile(jar) as archive:
                entries = {info.filename: info for info in archive.infolist() if info.filename.endswith(".class")}
        except (OSError, zipfile.BadZipFile):
            self.unreadable += 1
            return
        self._jars.append((jar, entries))

    def _allowed(self, path: Path) -> bool:
        if self._within is None:
            return True
        try:
            return path.resolve(strict=True).is_relative_to(self._within)
        except (OSError, RuntimeError):
            return False


def internal(binary_name: str) -> str:
    """Returns the internal name of a binary name, such as com/example/Outer$Inner for com.example.Outer$Inner."""
    return binary_name.replace(".", "/")
