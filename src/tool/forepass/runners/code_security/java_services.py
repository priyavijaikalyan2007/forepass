# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: aa33c583-fd89-4b22-9061-0f8ce0642f68
# Created: 2026

# COMPONENT: ForePassJavaServicesCheck
# PURPOSE: Checks Java META-INF/services files and Keycloak provider registrations, in-process.
# RELATES: [[ForePassRunner]] [[ForePassJavaSource]] [[ForePassMavenPom]] [[ForePassKeycloakSpiData]]
# FLOW: code track -> JavaServicesRunner.run -> read Java sources, services files, and pom.xml -> SARIF
# SECURITY: Reads the target without changing it, in-process. It compiles and runs nothing, and it
#           refuses a pom.xml with a DOCTYPE.

"""The Java services file and Keycloak provider check.

Java's `ServiceLoader` reads each `META-INF/services/<interface>` file and
creates each class that a line names. Keycloak finds its provider factories
this way, in `DefaultProviderLoader`, and does not catch the error that a bad
line raises. The check reports:

- `java-services.unloadable-provider`, an error: a services line that
  ServiceLoader cannot load. It is not a class name, it names no class of the
  target, or it names a class that is abstract, not public, an inner class,
  only in test sources, or without a public constructor with no parameters.
- `java-services.unregistered-keycloak-factory`, a warning: a Keycloak
  provider factory in the source that no services file names, so Keycloak
  never loads it.
- `java-services.duplicate-keycloak-id`, a warning: two factories of one SPI
  whose `getId()` returns the same value. Keycloak keeps one of them.
- `java-services.keycloak-not-provided`, a warning: a Keycloak dependency of a
  provider module outside the `provided` scope.

A line that names a class of a dependency jar is not checked, because that
needs the build's classpath.
"""

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import sarif
from forepass.runners import base, exclusions
from forepass.runners.code_security import java_source, keycloak_spi, maven_pom
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "java-services"
RULE_PREFIX = "java-services."
RULE_UNLOADABLE = RULE_PREFIX + "unloadable-provider"
RULE_UNREGISTERED = RULE_PREFIX + "unregistered-keycloak-factory"
RULE_DUPLICATE_ID = RULE_PREFIX + "duplicate-keycloak-id"
RULE_NOT_PROVIDED = RULE_PREFIX + "keycloak-not-provided"

_INFO_URI = "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/ServiceLoader.html"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_SERVICES = re.compile(r"(?:^|/)META-INF/services/([^/]+)$")
_TEST_SOURCE = re.compile(r"(?:^|/)src/(?:test|it|testFixtures|integrationTest|integration-test)(?:/|$)")
_BINARY_NAME = re.compile(r"^[^\W\d][\w$]*(?:\.[^\W\d][\w$]*)*$")
_PROVIDER_FACTORY = "org.keycloak.provider.ProviderFactory"
_AUTO_SERVICE = ("AutoService", "com.google.auto.service.AutoService")
_KEYCLOAK_GROUP = "org.keycloak"
# Keycloak's two BOMs, keycloak-spi-bom and keycloak-parent, set no scope at 26.8.3, so a Keycloak
# dependency without a scope is in the compile scope under either of them.
_BUNDLED_SCOPES = frozenset({"compile", "runtime"})


@dataclass(frozen=True)
class Source:
    """One parsed Java source file.

    Attributes:
        path: The path, relative to the target root.
        test: Whether the file is a test source, which the main jar does not hold.
        java: The declarations of the file.
    """

    path: str
    test: bool
    java: java_source.JavaFile


@dataclass(frozen=True)
class ServicesLine:
    """One line of a services file that names a provider.

    Attributes:
        path: The services file, relative to the target root.
        line: The one-based line.
        interface: The file name, which is the binary name of the service.
        provider: The provider's binary name, as written.
    """

    path: str
    line: int
    interface: str
    provider: str


@dataclass
class Project:
    """What the check reads from a target.

    Attributes:
        sources: Each Java source file.
        services: Each provider line of each main services file.
        poms: The path of each pom.xml, relative to the target root.
        keycloak: Whether any Java source or pom.xml names `org.keycloak`.
    """

    sources: list[Source] = field(default_factory=list)
    services: list[ServicesLine] = field(default_factory=list)
    poms: list[str] = field(default_factory=list)
    keycloak: bool = False


class Index:
    """Finds the types of the target by name, and resolves a name as written in a source file."""

    def __init__(self, sources: Iterable[Source]) -> None:
        self.types: dict[str, tuple[java_source.JavaType, Source]] = {}
        self.test_types: dict[str, tuple[java_source.JavaType, Source]] = {}
        self.packages: set[str] = set()
        self.simple: dict[str, list[str]] = {}
        for source in sources:
            self.packages.add(source.java.package)
            table = self.test_types if source.test else self.types
            for java_type in source.java.types:
                table.setdefault(java_type.canonical, (java_type, source))
                self.simple.setdefault(java_type.name, []).append(java_type.canonical)

    def resolve(self, name: str, source: Source, context: java_source.JavaType | None) -> str | None:
        """Returns the canonical name that a type name means in a source file, or None when unknown."""
        name = name.strip()
        if not name:
            return None
        first, _, rest = name.partition(".")
        if rest and first[:1].islower():
            return name
        resolved = self._resolve_simple(first, source, context)
        if resolved is None:
            return None
        return f"{resolved}.{rest}" if rest else resolved

    def _resolve_simple(self, name: str, source: Source, context: java_source.JavaType | None) -> str | None:
        """Resolves a simple name: a type of the same file, an import, the same package, or a wildcard."""
        scope = context
        while scope is not None:
            candidate = f"{scope.canonical}.{name}"
            if self._known(candidate):
                return candidate
            scope = self._lookup(scope.outer) if scope.outer else None
        for java_type in source.java.types:
            if java_type.outer is None and java_type.name == name:
                return java_type.canonical
        for imported in source.java.imports:
            if imported == name or imported.endswith("." + name):
                return imported
        package = source.java.package
        same_package = f"{package}.{name}" if package else name
        if self._known(same_package):
            return same_package
        for wildcard in source.java.wildcard_imports:
            candidate = f"{wildcard}.{name}"
            if self._known(candidate) or candidate in keycloak_spi.FACTORY_INTERFACES:
                return candidate
        return None

    def _known(self, canonical: str) -> bool:
        return canonical in self.types or canonical in self.test_types

    def _lookup(self, canonical: str | None) -> java_source.JavaType | None:
        entry = self.types.get(canonical or "") or self.test_types.get(canonical or "")
        return entry[0] if entry else None

    def entry(self, canonical: str) -> tuple[java_source.JavaType, Source] | None:
        """Returns a type and its file, from the main sources first."""
        return self.types.get(canonical) or self.test_types.get(canonical)


class JavaServicesRunner:
    """Checks the target's services files and Keycloak providers in-process."""

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the tool identifier."""
        return TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Reads the target's Java sources, services files, and pom.xml files, and returns the findings."""
        root = context.target_path.resolve()
        project = load(root, context.scope)
        if not project.services and not project.keycloak:
            return base.RunnerResult(
                tool_id=TOOL_ID,
                status=base.RunnerStatus.SKIPPED,
                sarif=None,
                message=(
                    "The target has no META-INF/services file and no Keycloak code, so the services check did"
                    " not run."
                ),
            )
        report = check(root, project)
        message = (
            f"The services check read {len(project.services)} services line(s), {len(project.sources)} Java"
            f" file(s), and {len(project.poms)} pom.xml file(s), and reported {len(report.findings)} finding(s)."
        )
        if report.unchecked:
            message += (
                f" {report.unchecked} line(s) name a class of a dependency, which needs the build's classpath."
            )
        if report.skipped_poms:
            message += f" It could not read {report.skipped_poms} pom.xml file(s)."
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)


@dataclass
class Report:
    """The result of the check.

    Attributes:
        findings: Each finding.
        unchecked: The services lines that name a class outside the target.
        skipped_poms: The pom.xml files that the reader refused.
    """

    findings: list[sarif.Finding] = field(default_factory=list)
    unchecked: int = 0
    skipped_poms: int = 0


def load(root: Path, scope: ScanScope) -> Project:
    """Reads the target's Java sources, main services files, and pom.xml paths."""
    project = Project()
    for relative in _walk(root, scope):
        name = relative.rsplit("/", 1)[-1]
        services = _SERVICES.search(relative)
        if relative.endswith(".java"):
            text = _read(root / relative)
            if text is None:
                continue
            project.keycloak = project.keycloak or _KEYCLOAK_GROUP in text
            project.sources.append(Source(relative, bool(_TEST_SOURCE.search(relative)), java_source.read(text)))
        elif services and not _TEST_SOURCE.search(relative) and _BINARY_NAME.match(services.group(1)):
            text = _read(root / relative)
            if text is not None:
                project.services.extend(_services_lines(relative, services.group(1), text))
        elif name == "pom.xml":
            project.poms.append(relative)
            text = _read(root / relative)
            project.keycloak = project.keycloak or (text is not None and _KEYCLOAK_GROUP in text)
    return project


def check(root: Path, project: Project) -> Report:
    """Runs each check on what `load` read."""
    index = Index(project.sources)
    report = Report()
    registered = _registrations(index, project)
    report.findings.extend(_services_findings(index, project, report))
    report.findings.extend(_unregistered_findings(index, registered))
    report.findings.extend(_duplicate_findings(index, registered))
    report.findings.extend(_scope_findings(root, project, registered, report))
    return report


def _services_lines(relative: str, interface: str, text: str) -> list[ServicesLine]:
    """Returns each provider line of a services file.

    Java drops what follows `#`, and the spaces and tabs around a name.
    """
    lines = []
    for number, raw in enumerate(text.splitlines(), start=1):
        provider = raw.split("#", 1)[0].strip(" \t\r﻿")
        if provider:
            lines.append(ServicesLine(relative, number, interface, provider))
    return lines


def _registrations(index: Index, project: Project) -> dict[str, list[tuple[str, ServicesLine | None]]]:
    """Returns each registered main class: each interface it is registered under, with its services line.

    A class with `@AutoService(Interface.class)` is registered too, with no services line.
    """
    registered: dict[str, list[tuple[str, ServicesLine | None]]] = {}
    for line in project.services:
        registered.setdefault(line.provider.replace("$", "."), []).append((line.interface, line))
    for source in project.sources:
        if source.test:
            continue
        for java_type in source.java.types:
            for name, arguments in java_type.annotations:
                if name not in _AUTO_SERVICE:
                    continue
                for literal in source.java.class_literals(arguments):
                    interface = index.resolve(literal, source, java_type) or literal
                    registered.setdefault(java_type.canonical, []).append((interface, None))
    return registered


def _services_findings(index: Index, project: Project, report: Report) -> list[sarif.Finding]:
    """Returns a finding for each services line that ServiceLoader cannot load."""
    findings = []
    for line in project.services:
        problem = _line_problem(index, line)
        if problem is None:
            continue
        if problem == "":
            report.unchecked += 1
            continue
        findings.append(
            sarif.Finding(
                rule_id=RULE_UNLOADABLE,
                message=(
                    f"The line '{line.provider}' {problem} ServiceLoader then fails with"
                    " ServiceConfigurationError, and Keycloak does not catch it where it loads providers."
                ),
                uri=line.path,
                start_line=line.line,
                level="error",
                fingerprint_key=f"{RULE_UNLOADABLE}:{line.interface}:{line.provider}",
            )
        )
    return findings


def _line_problem(index: Index, line: ServicesLine) -> str | None:
    """Returns why a services line cannot load, "" when it cannot be checked, or None when it loads."""
    provider = line.provider
    if not _BINARY_NAME.match(provider):
        return "is not a class name. Write one binary class name on each line, such as com.example.AcmeFactory."
    canonical = provider.replace("$", ".")
    main = index.types.get(canonical)
    if main is None:
        if canonical in index.test_types:
            return "names a class of the test sources, which the jar does not hold."
        package, _, top = provider.split("$", 1)[0].rpartition(".")
        others = [name for name in index.simple.get(top, []) if name != canonical]
        if others:
            return f"names no class of the target. A class {top} is at {others[0]}. Name it by its package."
        if package in index.packages:
            return f"names no class of the target, though the target declares the package {package}."
        return ""
    java_type = main[0]
    if java_type.kind == "record":
        return None
    if java_type.kind != "class" or "abstract" in java_type.modifiers:
        return "names an interface or an abstract class, which ServiceLoader cannot create."
    if not java_type.is_public:
        return "names a class that is not public. Make it public."
    if java_type.outer is not None:
        outer = index.entry(java_type.outer)
        if outer is not None and outer[0].kind in ("class", "enum") and "static" not in java_type.modifiers:
            return "names an inner class, which ServiceLoader cannot create. Make it a static nested class."
    if java_type.constructors and (True, True) not in java_type.constructors:
        return "names a class with no public constructor without parameters, which ServiceLoader needs."
    return None


def _factory_interfaces(
    index: Index, java_type: java_source.JavaType, source: Source, seen: set[str] | None = None
) -> set[str]:
    """Returns the Keycloak factory interfaces that a type reaches, through its supertypes in the target.

    An interface of the target that extends `ProviderFactory` counts too, as the factory interface of an
    SPI that the target defines. A supertype outside the target and outside the pinned Keycloak types adds
    nothing, because its ancestry is unknown.
    """
    seen = seen if seen is not None else set()
    if java_type.canonical in seen:
        return set()
    seen.add(java_type.canonical)
    found: set[str] = set()
    for written in java_type.supertypes:
        resolved = index.resolve(written, source, java_type)
        if resolved is None:
            continue
        if resolved in keycloak_spi.FACTORY_INTERFACES:
            found.add(resolved)
        elif resolved in keycloak_spi.FACTORY_BASES:
            found.add(keycloak_spi.FACTORY_BASES[resolved])
        elif resolved == _PROVIDER_FACTORY and java_type.kind == "interface":
            found.add(java_type.canonical)
        else:
            entry = index.entry(resolved)
            if entry is not None:
                found |= _factory_interfaces(index, entry[0], entry[1], seen)
    return found


def _unregistered_findings(
    index: Index, registered: dict[str, list[tuple[str, ServicesLine | None]]]
) -> list[sarif.Finding]:
    """Returns a finding for each Keycloak provider factory of the main sources that nothing registers."""
    findings = []
    for canonical, (java_type, source) in sorted(index.types.items()):
        if not java_type.is_concrete_class or not java_type.is_public or canonical in registered:
            continue
        if java_type.outer is not None and "static" not in java_type.modifiers:
            continue
        interfaces = _factory_interfaces(index, java_type, source)
        if not interfaces:
            continue
        interface = sorted(interfaces)[0]
        findings.append(
            sarif.Finding(
                rule_id=RULE_UNREGISTERED,
                message=(
                    f"The class {java_type.name} implements {interface}, but no META-INF/services file names"
                    f" it, so Keycloak never loads it. Add the line {java_type.binary} to"
                    f" META-INF/services/{interface}."
                ),
                uri=source.path,
                start_line=java_type.line,
                fingerprint_key=f"{RULE_UNREGISTERED}:{canonical}",
            )
        )
    return findings


def _duplicate_findings(
    index: Index, registered: dict[str, list[tuple[str, ServicesLine | None]]]
) -> list[sarif.Finding]:
    """Returns a finding for each factory whose id an earlier factory of the same SPI already returns."""
    by_interface: dict[str, list[tuple[str, java_source.JavaType, Source]]] = {}
    for canonical, entries in registered.items():
        main = index.types.get(canonical)
        if main is None:
            continue
        for interface in sorted({interface for interface, _ in entries}):
            by_interface.setdefault(interface, []).append((canonical, main[0], main[1]))
    findings = []
    for interface, factories in sorted(by_interface.items()):
        first: dict[str, java_source.JavaType] = {}
        for _, java_type, source in sorted(factories, key=lambda item: (item[2].path, item[1].line)):
            provider_id, owner = _provider_id(index, java_type, source)
            if provider_id is None:
                continue
            if provider_id not in first:
                first[provider_id] = java_type
                continue
            findings.append(
                sarif.Finding(
                    rule_id=RULE_DUPLICATE_ID,
                    message=(
                        f"The factories {first[provider_id].name} and {java_type.name} of {interface} both return"
                        f" the id '{provider_id}'. Keycloak keeps one factory for each id of an SPI, and logs"
                        " the other only at debug level. Give each factory its own id."
                    ),
                    uri=source.path,
                    start_line=owner.get_id_line or java_type.line,
                    fingerprint_key=f"{RULE_DUPLICATE_ID}:{interface}:{java_type.canonical}",
                )
            )
    return findings


def _provider_id(
    index: Index, java_type: java_source.JavaType, source: Source, depth: int = 0
) -> tuple[str | None, java_source.JavaType]:
    """Returns the literal id that `getId()` returns, and the type that declares the method.

    The id resolves from a string literal, or from a `static final String` constant of the same class or
    of a class of the target. Otherwise it is None, and the check reports nothing for the factory.
    """
    if java_type.get_id is None:
        if depth > 8:
            return None, java_type
        for written in java_type.supertypes:
            resolved = index.resolve(written, source, java_type)
            entry = index.types.get(resolved or "")
            if entry is not None and entry[0].kind == "class":
                return _provider_id(index, entry[0], entry[1], depth + 1)
        return None, java_type
    if java_type.get_id_literal is not None:
        return java_type.get_id_literal, java_type
    expression = java_type.get_id
    holder_name, _, constant = expression.rpartition(".")
    holder = java_type
    if holder_name:
        resolved = index.resolve(holder_name, source, java_type)
        entry = index.entry(resolved or "")
        if entry is None:
            return None, java_type
        holder = entry[0]
    return holder.constants.get(constant), java_type


def _scope_findings(
    root: Path, project: Project, registered: dict[str, list[tuple[str, ServicesLine | None]]], report: Report
) -> list[sarif.Finding]:
    """Returns a finding for each Keycloak dependency of a provider module outside the provided scope."""
    modules = _provider_modules(project, registered)
    findings = []
    for relative in project.poms:
        folder = relative.rsplit("/", 1)[0] if "/" in relative else ""
        if folder not in modules:
            continue
        try:
            pom = maven_pom.read(root / relative)
        except maven_pom.PomError:
            report.skipped_poms += 1
            continue
        managed = _managed_scopes(root, root / relative, pom)
        for dependency in maven_pom.dependencies(pom):
            group = dependency.group_id
            if not _is_keycloak_group(group) or dependency.type == "pom":
                continue
            if dependency.scope:
                scope: str | None = dependency.scope
            elif managed is None:
                # A parent outside the target may set the scope, so the check cannot tell.
                scope = None
            else:
                scope = managed.get((group, dependency.artifact_id), "compile")
            if scope is None or scope not in _BUNDLED_SCOPES:
                continue
            scope_node = dependency.element.child("scope")
            anchor = scope_node if scope_node is not None else dependency.element
            findings.append(
                sarif.Finding(
                    rule_id=RULE_NOT_PROVIDED,
                    message=(
                        f"The provider module depends on {group}:{dependency.artifact_id} in the {scope} scope."
                        " Keycloak supplies its own classes, and its guide puts Keycloak dependencies in the"
                        " provided scope. A build that bundles dependencies then copies Keycloak's classes into"
                        " the provider jar, which Keycloak loads without isolation. Use the provided scope."
                    ),
                    uri=relative,
                    start_line=anchor.line,
                    fingerprint_key=f"{RULE_NOT_PROVIDED}:{group}:{dependency.artifact_id}",
                )
            )
    return findings


def _is_keycloak_group(group: str) -> bool:
    """Returns whether a Maven groupId is Keycloak's, such as org.keycloak or org.keycloak.bom."""
    return group == _KEYCLOAK_GROUP or group.startswith(_KEYCLOAK_GROUP + ".")


def _provider_modules(
    project: Project, registered: dict[str, list[tuple[str, ServicesLine | None]]]
) -> set[str]:
    """Returns the folder of each module that registers a Keycloak provider in its main sources or resources."""
    modules = set()
    for line in project.services:
        if line.interface.startswith(_KEYCLOAK_GROUP + ".") and "/src/main/" in "/" + line.path:
            modules.add(("/" + line.path).split("/src/main/", 1)[0].lstrip("/"))
    by_canonical = {java_type.canonical: source for source in project.sources for java_type in source.java.types}
    for canonical, entries in registered.items():
        source = by_canonical.get(canonical)
        if source is None or source.test or "/src/main/" not in "/" + source.path:
            continue
        if any(interface.startswith(_KEYCLOAK_GROUP + ".") and line is None for interface, line in entries):
            modules.add(("/" + source.path).split("/src/main/", 1)[0].lstrip("/"))
    return modules


def _managed_scopes(root: Path, pom_path: Path, pom: maven_pom.Element) -> dict[tuple[str, str], str] | None:
    """Returns the scope that dependencyManagement sets for each (groupId, artifactId), from a pom and its parents.

    Returns None when a parent pom is outside the target or cannot be read, because its
    dependencyManagement may set a scope that the check cannot see. The nearest pom wins.
    """
    managed: dict[tuple[str, str], str] = {}
    current_path, current = pom_path, pom
    seen: set[Path] = set()
    while True:
        for dependency in maven_pom.dependencies(current.child("dependencyManagement")):
            if dependency.scope and dependency.scope != "import":
                managed.setdefault((dependency.group_id, dependency.artifact_id), dependency.scope)
        if current.child("parent") is None:
            return managed
        parent_path = maven_pom.parent_path(current_path, current)
        if parent_path is None:
            # An empty relativePath means the parent comes from a repository.
            return None
        try:
            resolved = parent_path.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            return None
        if resolved in seen or not resolved.is_file():
            return None
        seen.add(resolved)
        try:
            current_path, current = resolved, maven_pom.read(resolved)
        except maven_pom.PomError:
            return None


def _walk(root: Path, scope: ScanScope) -> Iterable[str]:
    """Yields each regular file in the scope, as a target-relative path, without the default exclusions."""
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        relative_dir = Path(directory).relative_to(root)
        subdirectories[:] = sorted(
            name
            for name in subdirectories
            if name not in exclusions.DEFAULT_EXCLUDE_DIRS and not scope.excludes((relative_dir / name).as_posix())
        )
        for name in sorted(files):
            relative = (relative_dir / name).as_posix()
            path = Path(directory) / name
            if not scope.excludes(relative) and path.is_file() and not path.is_symlink():
                yield relative


def _read(path: Path) -> str | None:
    """Reads a text file as UTF-8, or returns None when it is too large or binary."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")
