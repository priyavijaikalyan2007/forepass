# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: c6fb355d-6323-43c6-8d48-bcd30840e069
# Created: 2026

# COMPONENT: ForePassJavacCalls
# PURPOSE: Rewrites a javac call that ForePass's Java build recorded, for a second compile by a tool that runs inside
#   javac, such as Error Prone or Infer.
# RELATES: [[ForePassErrorProneRunner]] [[ForePassInferRunner]] [[ForePassJavaBuild]]

"""The javac calls of the Java build, rewritten for a second compile.

ForePass's own build records the arguments of each javac call. A tool that runs
inside javac compiles each call again, with the build's own options, annotation
processors, and sources. The rewrite drops the options that the second compile
sets itself, such as the output folders, and the options that stop it, such as
`-Werror`. A module with no record compiles its sources against its classes and
classpath.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass

from forepass.runners.code_security import java_build

# The javac options that take a value, so that the value is not read as a source file.
_VALUE_OPTIONS = frozenset(
    {
        "-d", "-s", "-h", "-classpath", "-cp", "--class-path", "-sourcepath", "--source-path", "-processorpath",
        "--processor-path", "--processor-module-path", "-p", "--module-path", "--module-source-path",
        "--upgrade-module-path", "--system", "-bootclasspath", "--boot-class-path", "-extdirs", "-endorseddirs",
        "-encoding", "-source", "--source", "-target", "--target", "--release", "-processor", "--add-modules",
        "--limit-modules", "--add-exports", "--add-reads", "--patch-module", "-m", "--module",
        "--default-module-for-created-files", "-Xmaxerrs", "-Xmaxwarns",
    }
)
# The options of the build that the second compile replaces or drops. It writes its own output folders, sets its own
# lint and limits, and must not fail on a warning. A target's own Error Prone run is replaced by ForePass's.
_DROPPED_VALUES = frozenset({"-d", "-s", "-h", "-Xmaxerrs", "-Xmaxwarns"})
_DROPPED_PREFIXES = (
    "-Werror", "-nowarn", "-Xlint", "-Xdoclint", "-Xplugin:ErrorProne", "-XDcompilePolicy", "--should-stop",
    "-XDshould-stop", "-XDaddTypeAnnotationsToSymbol", "-J", "-verbose", "-Xprint", "-XprintRounds",
    "-XprintProcessorInfo", "-implicit:", "-Xlog",
)
_PROCESSOR_PATH = frozenset({"-processorpath", "--processor-path"})
_CLASS_PATH = frozenset({"-classpath", "-cp", "--class-path"})
# The jars of a target's own Error Prone run, which the second compile leaves off the processor path.
_OWN_JARS = re.compile(r"/(error_prone_core|error_prone_check_api|dataflow-errorprone|nullaway)-[^/]*\.jar$")
_RELEASE_OPTIONS = frozenset({"-source", "--source", "-target", "--target", "--release"})

# The newest JDK of the tool images (#476), and the oldest release that their javac compiles for.
_JDK = max(java_build.JDK_HOMES)
_OLDEST_RELEASE = 8


@dataclass(frozen=True)
class Call:
    """A javac call for a second compile.

    Attributes:
        options: The options of the call, without output folders, lint, limits, or a processor path.
        sources: The source files of the call.
        processors: The entries of the processor path that the call keeps.
    """

    options: tuple[str, ...]
    sources: tuple[str, ...]
    processors: tuple[str, ...]


def recorded(args: tuple[str, ...]) -> Call:
    """Returns the call for one recorded javac call of the build, with some of its options dropped."""
    options: list[str] = []
    sources: list[str] = []
    processor_path: str | None = None
    classpath = ""
    proc_none = False
    position = 0
    while position < len(args):
        arg = args[position]
        if arg in _VALUE_OPTIONS and position + 1 < len(args):
            value = args[position + 1]
            position += 2
            if arg in _DROPPED_VALUES:
                continue
            if arg in _PROCESSOR_PATH:
                processor_path = value
                continue
            if arg in _CLASS_PATH:
                classpath = value
            if arg in _RELEASE_OPTIONS:
                # javac takes releases 8 to its own. A newer one compiles at javac's default release.
                release = javac_release(value)
                if release is None:
                    continue
                value = release
            options += [arg, value]
            continue
        position += 1
        if arg.startswith(_DROPPED_PREFIXES):
            continue
        if arg == "-proc:none":
            proc_none = True
        if not arg.startswith("-") and arg.endswith(".java"):
            sources.append(arg)
            continue
        options.append(arg)
    if processor_path is not None:
        processors = [entry for entry in processor_path.split(":") if entry and not _OWN_JARS.search(entry)]
    elif proc_none:
        processors = []
    else:
        # javac finds processors on the classpath when no processor path is set, so the second compile keeps that.
        processors = [entry for entry in classpath.split(":") if entry]
    return Call(tuple(options), tuple(sources), tuple(processors))


def fallback(module: java_build.JavaModule, build: java_build.JavaBuild, sources: list[str]) -> Call:
    """Returns the call for a module with no recorded javac call.

    The module's own classes are on the classpath, so a type that an annotation processor generated still resolves.
    javac finds annotation processors on the classpath, as it does when a build names no processor path.
    """
    classes = [build.container_path(module.classes)] if module.classes is not None else []
    classpath = [*classes, *(build.container_path(path) for path in module.classpath)]
    options = ["-classpath", ":".join(classpath)]
    release = javac_release(module.release)
    if release:
        options += ["--release", release]
    jars = [entry for entry in classpath if entry.endswith(".jar")]
    return Call(tuple(options), tuple(sources), tuple(jars))


def jdk_of(options: Sequence[str]) -> int:
    """Returns the JDK of the tool images whose javac runs a call: JDK 25 for a release of 22 to 25, else JDK 21.

    The newest of the call's release, source, and target decides, so "-source 8 -target 25" runs on JDK 25.
    """
    numbers = [
        number
        for index, arg in enumerate(options[:-1])
        if arg in _RELEASE_OPTIONS and (number := java_build.release_number(options[index + 1])) is not None
    ]
    return java_build.jdk_for(str(max(numbers)) if numbers else None) or _JDK


def javac_release(value: str | None) -> str | None:
    """Returns a release that the javac of the tool images takes with --release, from a value such as "1.8" or "17".

    Maven takes the old form "1.8", and javac's --release takes "8". javac compiles for release 8 and later, so an
    older release becomes 8. A release that is not a number, or that is newer than JDK 25, gives None.
    """
    if not value:
        return None
    text = value.strip().removeprefix("1.") if value.strip().startswith("1.") else value.strip()
    if not text.isdigit():
        return None
    number = int(text)
    if number > _JDK:
        return None
    return str(max(number, _OLDEST_RELEASE))
