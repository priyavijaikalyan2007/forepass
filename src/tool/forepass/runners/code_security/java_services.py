# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: aa33c583-fd89-4b22-9061-0f8ce0642f68
# Created: 2026

# COMPONENT: ForePassJavaServicesCheck
# PURPOSE: Checks Java META-INF/services files and Keycloak provider registrations, in-process.
# RELATES: [[ForePassRunner]] [[ForePassJavaSource]] [[ForePassMavenPom]] [[ForePassKeycloakSpiData]]
#          [[ForePassJavaBuild]] [[ForePassJavaClasses]]
# FLOW: code track -> JavaServicesRunner.run -> read Java sources, services files, and pom.xml, and the class
#       files of the Java build when it ran -> SARIF
# SECURITY: Reads the target without changing it, in-process. It runs nothing itself, and it refuses a pom.xml
#           with a DOCTYPE. It reads class files only inside the Java build's work folder.

"""The Java services file and Keycloak provider check.

Java's `ServiceLoader` reads each `META-INF/services/<interface>` file and
creates each class that a line names. Keycloak finds its provider factories
this way, in `DefaultProviderLoader`, and does not catch the error that a bad
line raises. The check reads the services files of Keycloak interfaces only,
because another framework may read its own with other rules. It reports:

- `java-services.unloadable-provider`, an error: a services line that
  ServiceLoader cannot load. It is not a class name, or it names a class of
  the target that is abstract, not public, an inner class, only in test
  sources, or without a public constructor with no parameters.
- `java-services.missing-provider-class`, a warning: a services line that
  names no class of the target, where the target shows the class should be
  its own. A generated class can cause it, so it is not an error.
- `java-services.unregistered-keycloak-factory`, a warning: a Keycloak
  provider factory in the source that no services file names, so Keycloak
  never loads it.
- `java-services.duplicate-keycloak-id`, a warning: two factories of one SPI
  in one module whose `getId()` returns the same value, where neither declares
  `order()`. Keycloak keeps one of them.
- `java-services.keycloak-not-provided`: a provider module's dependency on an
  artifact that the Keycloak server ships, outside the `provided` scope. It is
  a warning when the build bundles or copies dependencies, and a note when it
  does not.
- `java-services.provider-not-subtype`, an error: a services line whose class,
  as its class files show, neither implements nor extends the service. Java's
  ServiceLoader fails with "Provider ... not a subtype".

The last check reads class files, so it needs the Java build stage (#447). It
reads the module's own classes and its compile classpath. With the build, a
line that names a class of a dependency jar is checked too.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import sarif
from forepass.runners import base, scan_scope
from forepass.runners.code_security import java_build, java_classes, java_source, keycloak_spi, maven_pom
from forepass.runners.scan_scope import ScanScope

TOOL_ID = "java-services"
RULE_PREFIX = "java-services."
RULE_UNLOADABLE = RULE_PREFIX + "unloadable-provider"
RULE_MISSING = RULE_PREFIX + "missing-provider-class"
RULE_UNREGISTERED = RULE_PREFIX + "unregistered-keycloak-factory"
RULE_DUPLICATE_ID = RULE_PREFIX + "duplicate-keycloak-id"
RULE_NOT_PROVIDED = RULE_PREFIX + "keycloak-not-provided"
RULE_NOT_SUBTYPE = RULE_PREFIX + "provider-not-subtype"

_INFO_URI = "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/ServiceLoader.html"
_MAX_FILE_BYTES = 2 * 1024 * 1024
_SERVICES = re.compile(r"(?:^|/)META-INF/services/([^/]+)$")
_TEST_SOURCE = re.compile(r"(?:^|/)src/(?:test[\w-]*|it|integration[\w-]*)(?:/|$)")
_BINARY_NAME = re.compile(r"^[^\W\d][\w$]*(?:\.[^\W\d][\w$]*)*$")
# Other JVM languages compile to classes that a services line can name, and the Java reader cannot read them.
_OTHER_JVM_SUFFIXES = (".kt", ".kts", ".groovy", ".scala")
_PACKAGE_LINE = re.compile(r"^\s*package\s+([\w.]+)", re.MULTILINE)
# A class of another package counts as a hint only when the two packages share this many leading parts.
_SHARED_ROOT_PARTS = 2
_PROVIDER_FACTORY = "org.keycloak.provider.ProviderFactory"
_AUTO_SERVICE = ("AutoService", "com.google.auto.service.AutoService")
_KEYCLOAK_GROUP = "org.keycloak"
# The Keycloak types that a wildcard import can bring in, which the check knows without the classpath.
_PINNED_TYPES = keycloak_spi.FACTORY_INTERFACES | frozenset(keycloak_spi.FACTORY_BASES) | {_PROVIDER_FACTORY}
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
        other_jvm_packages: The packages of Kotlin, Groovy, and Scala sources.
        unreadable: The Java files that the reader could not read, relative to the target root.
    """

    sources: list[Source] = field(default_factory=list)
    services: list[ServicesLine] = field(default_factory=list)
    poms: list[str] = field(default_factory=list)
    keycloak: bool = False
    other_jvm_packages: set[str] = field(default_factory=set)
    unreadable: list[str] = field(default_factory=list)


class Index:
    """Finds the types of the target by name, and resolves a name as written in a source file."""

    def __init__(self, sources: Iterable[Source]) -> None:
        self.sources = list(sources)
        self.types: dict[str, tuple[java_source.JavaType, Source]] = {}
        self.test_types: dict[str, tuple[java_source.JavaType, Source]] = {}
        self.packages: set[str] = set()
        self.simple: dict[str, list[str]] = {}
        for source in self.sources:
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
            if self._known(candidate) or candidate in _PINNED_TYPES:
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

    def __init__(self, build: "java_build.JavaBuildStage | None" = None) -> None:
        self._build = build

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
        keycloak_lines = any(line.interface.startswith(_KEYCLOAK_GROUP + ".") for line in project.services)
        if not project.keycloak and not keycloak_lines:
            return base.RunnerResult(no_input=True, 
                tool_id=TOOL_ID,
                status=base.RunnerStatus.SKIPPED,
                sarif=None,
                message=(
                    "The target has no Keycloak code or Keycloak services file, so the services check did not"
                    " run."
                ),
            )
        build = self._build.result(context) if self._build is not None else None
        report = check(root, project, build)
        message = (
            f"The services check read {len(project.services)} services line(s), {len(project.sources)} Java"
            f" file(s), and {len(project.poms)} pom.xml file(s), and reported {len(report.findings)} finding(s)."
        )
        built = build is not None and bool(build.built_modules)
        if report.unchecked and not built:
            message += (
                f" {report.unchecked} line(s) name a class of a dependency, which needs the build's classpath."
            )
        if built:
            message += f" It checked {report.class_checked} line(s) against the class files of the Java build."
            if report.class_unchecked:
                message += (
                    f" It could not check {report.class_unchecked} line(s) that way, because no compiled module"
                    " holds the services file, or a supertype is in no jar of the classpath."
                )
        elif project.services:
            message += (
                " It did not read class files, so not whether each provider implements its service, because the"
                " Java build compiled no module. The java-build row says why."
            )
        if report.skipped_poms:
            message += f" It could not read {report.skipped_poms} pom.xml file(s)."
        if project.unreadable:
            message += f" It could not read {len(project.unreadable)} Java file(s)."
        log = sarif.build_log(TOOL_ID, report.findings, information_uri=_INFO_URI)
        # A file with a line that the check could not read in full may still hold an earlier finding there.
        unchecked = frozenset(report.unchecked_paths) | frozenset(project.unreadable)
        return base.RunnerResult(tool_id=TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=unchecked)


@dataclass
class Report:
    """The result of the check.

    Attributes:
        findings: Each finding.
        unchecked: The services lines that name a class outside the target.
        skipped_poms: The pom.xml files that the reader refused.
        unchecked_paths: The files with a line or a build file that the check could not read in full.
    """

    findings: list[sarif.Finding] = field(default_factory=list)
    unchecked: int = 0
    skipped_poms: int = 0
    class_checked: int = 0
    class_unchecked: int = 0
    unchecked_paths: set[str] = field(default_factory=set)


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
            try:
                java = java_source.read(text)
            except (IndexError, ValueError, RecursionError):
                project.unreadable.append(relative)
                continue
            project.sources.append(Source(relative, bool(_TEST_SOURCE.search(relative)), java))
        elif relative.endswith(_OTHER_JVM_SUFFIXES):
            text = _read(root / relative)
            package = _PACKAGE_LINE.search(text or "")
            if package:
                project.other_jvm_packages.add(package.group(1))
        elif services and not _TEST_SOURCE.search(relative) and _BINARY_NAME.match(services.group(1)):
            text = _read(root / relative)
            if text is not None:
                project.services.extend(_services_lines(relative, services.group(1), text))
        elif name == "pom.xml":
            project.poms.append(relative)
            text = _read(root / relative)
            project.keycloak = project.keycloak or (text is not None and _KEYCLOAK_GROUP in text)
    return project


def check(root: Path, project: Project, build: "java_build.JavaBuild | None" = None) -> Report:
    """Runs each check on what `load` read, and on the class files of the Java build when it compiled."""
    index = Index(project.sources)
    report = Report()
    registered = _registrations(index, project)
    report.findings.extend(_services_findings(index, project, report, build))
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
        provider = raw.split("#", 1)[0].strip(" \t\r\ufeff")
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


def _services_findings(
    index: Index, project: Project, report: Report, build: "java_build.JavaBuild | None" = None
) -> list[sarif.Finding]:
    """Returns a finding for each services line that ServiceLoader cannot load."""
    findings = []
    classes = _ModuleClasses(build)
    for line in project.services:
        if not line.interface.startswith(_KEYCLOAK_GROUP + "."):
            # Another framework may read its services files with its own loader and its own rules.
            continue
        problem = _line_problem(index, project, line)
        missing = problem is not None and problem.startswith("names no class")
        if problem is None or problem == "" or (missing and classes.holds(line)):
            # A class that the build holds, such as one that a build step generates, is read from its class file.
            if problem == "":
                report.unchecked += 1
                report.unchecked_paths.add(line.path)
            other_jvm = line.provider.split("$", 1)[0].rpartition(".")[0] in project.other_jvm_packages
            finding = classes.check(line, from_source=problem is None, report=report, other_jvm=other_jvm)
            if finding is not None:
                findings.append(finding)
            continue
        rule = RULE_MISSING if missing else RULE_UNLOADABLE
        findings.append(
            sarif.Finding(
                rule_id=rule,
                message=(
                    f"The line '{line.provider}' {problem} ServiceLoader then fails with"
                    " ServiceConfigurationError, and Keycloak does not catch it where it loads providers."
                    + (" If a build step generates the class, accept this finding." if missing else "")
                ),
                uri=line.path,
                start_line=line.line,
                level="warning" if missing else "error",
                fingerprint_key=f"{rule}:{line.interface}:{line.provider}",
            )
        )
    return findings


class _ModuleClasses:
    """Checks services lines against the class files of the module that holds each services file."""

    def __init__(self, build: "java_build.JavaBuild | None") -> None:
        self._build = build
        self._indexes: dict[str, tuple[java_classes.ClassIndex, bool]] = {}

    def holds(self, line: ServicesLine) -> bool:
        """Returns whether the class files of the line's module hold the class that the line names."""
        found = self._index(line.path)
        return (
            found is not None
            and bool(_BINARY_NAME.match(line.provider))
            and found[0].header(java_classes.internal(line.provider)) is not None
        )

    def check(
        self, line: ServicesLine, *, from_source: bool, report: Report, other_jvm: bool = False
    ) -> sarif.Finding | None:
        """Returns a finding for a line whose class files show it cannot load, or None.

        A line whose class the sources declare is checked for its supertypes only. A line whose class the
        sources do not declare is checked for the class itself too, in the module's classes and its classpath.
        A class is missing only when the index read each root and the module's classpath is known, and the
        class's package holds no Kotlin, Groovy, or Scala source, whose classes the build may write elsewhere.
        """
        found = self._index(line.path)
        if found is None or not _BINARY_NAME.match(line.provider):
            report.class_unchecked += 1
            report.unchecked_paths.add(line.path)
            return None
        index, classpath_known = found
        provider = java_classes.internal(line.provider)
        header = index.header(provider)
        if header is None:
            if from_source or other_jvm or not classpath_known or not index.complete:
                report.class_unchecked += 1
                report.unchecked_paths.add(line.path)
                return None
            report.class_checked += 1
            return _class_finding(
                RULE_MISSING,
                line,
                "names no class of the module's build or of its compile classpath. The compile classpath leaves"
                " out runtime-scoped dependencies, and a class that the server supplies at run time can cause it"
                " too.",
                "warning",
            )
        if not from_source and header.is_abstract:
            report.class_checked += 1
            return _class_finding(
                RULE_UNLOADABLE, line, "names an interface or an abstract class, as its class file shows.", "error"
            )
        if not from_source and not header.is_public:
            report.class_checked += 1
            return _class_finding(
                RULE_UNLOADABLE, line, "names a class that is not public, as its class file shows.", "error"
            )
        subtype = index.is_subtype(provider, java_classes.internal(line.interface))
        if subtype is None:
            report.class_unchecked += 1
            report.unchecked_paths.add(line.path)
            return None
        report.class_checked += 1
        if subtype:
            return None
        return _class_finding(
            RULE_NOT_SUBTYPE,
            line,
            f"names a class that neither implements nor extends {line.interface}, as the class files of the build"
            " show. ServiceLoader fails with ServiceConfigurationError: Provider ... not a subtype.",
            "error",
        )

    def _index(self, services_path: str) -> tuple[java_classes.ClassIndex, bool] | None:
        """Returns the class index of the nearest module that holds a services file, and whether its classpath
        is known. Returns None when the nearest module did not compile, or no module holds the file.
        """
        build = self._build
        if build is None or build.workdir is None:
            return None
        modules = [
            module
            for module in build.modules
            if not module.folder or services_path.startswith(module.folder + "/")
        ]
        if not modules:
            return None
        module = max(modules, key=lambda item: len(item.folder))
        if not module.built or module.classes is None:
            return None
        if module.folder not in self._indexes:
            roots = [module.classes, *module.classpath]
            index = java_classes.ClassIndex(roots, within=build.workdir)
            self._indexes[module.folder] = (index, module.classpath_known)
        return self._indexes[module.folder]


def _class_finding(rule: str, line: ServicesLine, problem: str, level: str) -> sarif.Finding:
    """Returns a finding of a services line that the class files show cannot load."""
    tail = "" if rule == RULE_NOT_SUBTYPE else (
        " ServiceLoader then fails with ServiceConfigurationError, and Keycloak does not catch it where it loads"
        " providers."
    )
    return sarif.Finding(
        rule_id=rule,
        message=f"The line '{line.provider}' {problem}{tail}",
        uri=line.path,
        start_line=line.line,
        level=level,
        fingerprint_key=f"{rule}:{line.interface}:{line.provider}",
    )


def _line_problem(index: Index, project: Project, line: ServicesLine) -> str | None:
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
        if package in project.other_jvm_packages:
            return ""
        root = package.split(".")[:_SHARED_ROOT_PARTS]
        others = [
            name
            for name in index.simple.get(top, [])
            if name != canonical and name.split(".")[:_SHARED_ROOT_PARTS] == root and len(root) == _SHARED_ROOT_PARTS
        ]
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
    # Only the main sources count. A test often creates a factory with `new` to test it.
    main_sources = [source for source in index.sources if not source.test]
    created = {name.rsplit(".", 1)[-1] for source in main_sources for name in source.java.instantiated}
    # A class that another class of the target extends is a base, such as one that a factory made in code
    # extends.
    extended = {
        written.rsplit(".", 1)[-1]
        for source in main_sources
        for java_type in source.java.types
        for written in java_type.supertypes
    }
    findings = []
    for canonical, (java_type, source) in sorted(index.types.items()):
        if not java_type.is_concrete_class or not java_type.is_public or canonical in registered:
            continue
        if java_type.outer is not None and "static" not in java_type.modifiers:
            continue
        # ServiceLoader needs a public constructor without parameters. A class without one, or one that the
        # target creates with `new`, is made in code, not loaded from a services file.
        if java_type.constructors and (True, True) not in java_type.constructors:
            continue
        if java_type.name in created or java_type.name in extended:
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
    """Returns a finding for each factory whose id an earlier factory of the same SPI and module returns.

    A module builds one jar, so its factories always load together. Two modules may never be deployed
    together, so the check does not compare across them. A pair where either factory declares `order()`
    is left out, because Keycloak's guide overrides a provider that way, and Keycloak keeps the higher order.
    """
    groups: dict[tuple[str, str], list[tuple[java_source.JavaType, Source]]] = {}
    for canonical, entries in registered.items():
        main = index.types.get(canonical)
        if main is None:
            continue
        module = _module_of(main[1].path)
        for interface in sorted({interface for interface, _ in entries}):
            groups.setdefault((module, interface), []).append(main)
    findings = []
    for (_, interface), factories in sorted(groups.items()):
        first: dict[str, java_source.JavaType] = {}
        for java_type, source in sorted(factories, key=lambda item: (item[1].path, item[0].line)):
            provider_id, owner = _provider_id(index, java_type, source)
            if provider_id is None:
                continue
            earlier = first.get(provider_id)
            if earlier is None:
                first[provider_id] = java_type
                continue
            if earlier.declares_order or java_type.declares_order:
                continue
            findings.append(
                sarif.Finding(
                    rule_id=RULE_DUPLICATE_ID,
                    message=(
                        f"The factories {earlier.canonical} and {java_type.canonical} of {interface} both return"
                        f" the id '{provider_id}'. Keycloak keeps one factory for each id of an SPI, and logs"
                        " the other only at debug level. Give each factory its own id, or declare order()."
                    ),
                    uri=source.path,
                    start_line=owner.get_id_line or java_type.line,
                    fingerprint_key=f"{RULE_DUPLICATE_ID}:{interface}:{java_type.canonical}",
                )
            )
    return findings


def _module_of(relative: str) -> str:
    """Returns the module folder of a file, the part of its path before `src/`."""
    padded = "/" + relative
    return padded.split("/src/", 1)[0].lstrip("/") if "/src/" in padded else ""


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
    """Returns a finding for each Keycloak dependency of a provider module outside the provided scope.

    A dependency that a parent pom in the target declares is inherited, so it counts for the module. Its
    finding lands in the parent pom, once.
    """
    modules = _provider_modules(project, registered)
    findings = []
    seen: set[tuple[str, int]] = set()
    for relative in project.poms:
        folder = relative.rsplit("/", 1)[0] if "/" in relative else ""
        if folder not in modules:
            continue
        try:
            pom = maven_pom.read(root / relative)
        except maven_pom.PomError:
            report.skipped_poms += 1
            report.unchecked_paths.add(relative)
            continue
        chain, complete = maven_pom.parent_chain(root, root / relative, pom)
        if keycloak_spi.builds_keycloak(chain):
            # A module of Keycloak itself builds the server, so its Keycloak dependencies belong in it.
            continue
        managed = _managed_scopes(chain) if complete else None
        # A parent outside the target may bundle, so an incomplete chain counts as bundling.
        bundles = bundles_dependencies(chain) or not complete
        declared: set[tuple[str, str]] = set()
        for path, project_element in chain:
            for dependency in maven_pom.dependencies(project_element):
                key = (dependency.group_id, dependency.artifact_id)
                if key in declared:
                    continue
                declared.add(key)
                finding = _scope_finding(root, path, dependency, managed, bundles)
                if finding is not None and (finding.uri, finding.start_line or 0) not in seen:
                    seen.add((finding.uri, finding.start_line or 0))
                    findings.append(finding)
    return findings


def _scope_finding(
    root: Path,
    path: Path,
    dependency: maven_pom.Dependency,
    managed: dict[tuple[str, str], str] | None,
    bundles: bool,
) -> sarif.Finding | None:
    """Returns the finding of one dependency, or None when its scope is fine or cannot be told.

    It is a warning when the build bundles dependencies, and a note when it does not today.
    """
    group = dependency.group_id
    if group != _KEYCLOAK_GROUP or dependency.artifact_id not in keycloak_spi.SERVER_ARTIFACTS:
        return None
    if dependency.type == "pom":
        return None
    if dependency.scope:
        scope: str | None = dependency.scope
    elif managed is None:
        # A parent outside the target may set the scope, so the check cannot tell.
        scope = None
    else:
        scope = managed.get((group, dependency.artifact_id), "compile")
    if scope is None or scope not in _BUNDLED_SCOPES:
        return None
    scope_node = dependency.element.child("scope")
    anchor = scope_node if scope_node is not None else dependency.element
    if bundles:
        consequence = (
            " This build bundles dependencies, so it copies Keycloak's classes into the provider jar, which"
            " Keycloak loads without isolation."
        )
    else:
        consequence = (
            " This build does not bundle dependencies today. If it starts to, it copies Keycloak's classes into"
            " the provider jar, which Keycloak loads without isolation."
        )
    return sarif.Finding(
        rule_id=RULE_NOT_PROVIDED,
        message=(
            f"The provider module depends on {group}:{dependency.artifact_id} in the {scope} scope."
            " The Keycloak server ships this artifact, and Keycloak's guide puts Keycloak dependencies in the"
            f" provided scope.{consequence} Use the provided scope."
        ),
        uri=path.relative_to(root).as_posix(),
        start_line=anchor.line,
        level="warning" if bundles else "note",
        fingerprint_key=f"{RULE_NOT_PROVIDED}:{group}:{dependency.artifact_id}",
    )


# The plugins that put dependencies into the build's output: shade and assembly build one jar with them, and
# the dependency plugin copies or unpacks them, such as into Keycloak's providers folder.
_BUNDLING_PLUGINS = frozenset({"maven-shade-plugin", "maven-assembly-plugin"})
_COPYING_GOALS = frozenset({"copy-dependencies", "unpack-dependencies"})


def bundles_dependencies(chain: list[tuple[Path, maven_pom.Element]]) -> bool:
    """Returns whether a pom chain's build bundles or copies its dependencies.

    It reads the plugins of `<build>`, also in profiles, but not `<pluginManagement>`, which turns nothing on.
    """
    for _, project in chain:
        builds = [project.child("build")]
        profiles = project.child("profiles")
        for profile in profiles.children_named("profile") if profiles is not None else []:
            builds.append(profile.child("build"))
        for build in builds:
            plugins = build.child("plugins") if build is not None else None
            for plugin in plugins.children_named("plugin") if plugins is not None else []:
                artifact = plugin.text_of("artifactId")
                if artifact in _BUNDLING_PLUGINS:
                    return True
                if artifact == "maven-dependency-plugin" and _COPYING_GOALS & set(_goals(plugin)):
                    return True
    return False


def _goals(plugin: maven_pom.Element) -> list[str]:
    """Returns the goals of a plugin's executions."""
    executions = plugin.child("executions")
    goals = []
    for execution in executions.children_named("execution") if executions is not None else []:
        block = execution.child("goals")
        goals.extend(goal.text for goal in (block.children_named("goal") if block is not None else []))
    return goals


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


def _managed_scopes(chain: list[tuple[Path, maven_pom.Element]]) -> dict[tuple[str, str], str]:
    """Returns the scope that dependencyManagement sets for each (groupId, artifactId). The nearest pom wins."""
    managed: dict[tuple[str, str], str] = {}
    for _, project_element in chain:
        for dependency in maven_pom.dependencies(project_element.child("dependencyManagement")):
            if dependency.scope and dependency.scope != "import":
                managed.setdefault((dependency.group_id, dependency.artifact_id), dependency.scope)
    return managed


def _walk(root: Path, scope: ScanScope) -> list[str]:
    """Returns each regular file in the scan scope, as a sorted target-relative path."""
    return scan_scope.scoped_files(root, scope)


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
