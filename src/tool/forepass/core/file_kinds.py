# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ae6c733b-978b-40eb-9460-0107da3d22b2
# Created: 2026

# COMPONENT: ForePassFileKinds
# PURPOSE: Detects the language and the kind of each file in a run's scope, from the file system alone (#305).
# RELATES: [[ForePassScanScope]] [[ForePassRunRecord]] [[ForePassNotTested]]
# FLOW: the scope's files -> names, suffixes, folders, and the first bytes of each file -> the target's corrections
#       -> a language and a kind for each file -> the counts in the report
# SECURITY: Reads at most the first 8 KiB of each file in the scope, and follows no link. It never opens a prose
#           document, as the brief asks. A file name is target text, so a report shows only counts and safe suffixes.

"""Detects the language and the kind of each file of a target.

The brief asks ForePass to detect languages and file kinds from the file system
alone, and to record the result in the report. ForePass never reads a target's
prose documents or its `PROJECT_PROFILE.md` for this. The setting `file_kinds`
of the target's `forepass.toml` corrects a detection that is wrong.

A file has one language, or none when no rule names it, and one kind. The kinds
are separate, as the brief says: vendored code, generated code, tests,
documents, dependency manifests, build files, and source.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

# The kinds of a file, in the order that decides between them: a vendored test is vendored, a lock file that says it
# is generated is a dependency manifest, and a document in a test folder is a document.
VENDORED = "vendored"
GENERATED = "generated"
TEST = "test"
DOCUMENT = "document"
MANIFEST = "dependency manifest"
BUILD = "build file"
SOURCE = "source"
KINDS = (VENDORED, MANIFEST, GENERATED, DOCUMENT, TEST, BUILD, SOURCE)

# Each language with its suffixes and its exact file names. A suffix is lower case, and a name matches exactly.
LANGUAGES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "Python": ((".py", ".pyi", ".pyw"), ()),
    "Java": ((".java",), ()),
    "Kotlin": ((".kt", ".kts"), ()),
    "Scala": ((".scala", ".sc"), ()),
    "Groovy": ((".groovy", ".gradle"), ()),
    "C#": ((".cs", ".csx"), ()),
    "F#": ((".fs", ".fsi", ".fsx"), ()),
    "Visual Basic": ((".vb",), ()),
    "Go": ((".go",), ()),
    "Rust": ((".rs",), ()),
    "Swift": ((".swift",), ()),
    "Ruby": ((".rb", ".rake", ".gemspec"), ("Gemfile", "Rakefile")),
    "PHP": ((".php",), ()),
    "C": ((".c", ".h"), ()),
    "C++": ((".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"), ()),
    "Dart": ((".dart",), ()),
    "Lua": ((".lua",), ()),
    "R": ((".r",), ()),
    "JavaScript": ((".js", ".mjs", ".cjs", ".jsx"), ()),
    "TypeScript": ((".ts", ".mts", ".cts", ".tsx"), ()),
    "Shell": ((".sh", ".bash", ".ksh", ".bats"), ()),
    "Zsh": ((".zsh",), ()),
    "PowerShell": ((".ps1", ".psm1", ".psd1"), ()),
    "Batch": ((".bat", ".cmd"), ()),
    "SQL": ((".sql",), ()),
    "PL/SQL": ((".pls", ".pks", ".pkb"), ()),
    "HTML": ((".html", ".htm", ".xhtml"), ()),
    "CSS": ((".css",), ()),
    "SCSS": ((".scss", ".sass"), ()),
    "Less": ((".less",), ()),
    "Vue": ((".vue",), ()),
    "Svelte": ((".svelte",), ()),
    "FreeMarker": ((".ftl", ".ftlh", ".ftlx"), ()),
    "Velocity": ((".vm", ".vtl"), ()),
    "Jinja": ((".j2", ".jinja", ".jinja2"), ()),
    "Nunjucks": ((".njk", ".nunjucks"), ()),
    "Handlebars": ((".hbs", ".handlebars"), ()),
    "EJS": ((".ejs",), ()),
    "Razor": ((".cshtml", ".razor"), ()),
    "Markdown": ((".md", ".markdown", ".mdx"), ()),
    "reStructuredText": ((".rst",), ()),
    "AsciiDoc": ((".adoc", ".asciidoc"), ()),
    "Text": ((".txt",), ()),
    "Dockerfile": ((".dockerfile",), ("Dockerfile", "Containerfile")),
    "YAML": ((".yml", ".yaml"), ()),
    "JSON": ((".json", ".jsonc", ".json5"), ()),
    "TOML": ((".toml",), ()),
    "XML": ((".xml", ".xsd", ".xsl", ".xslt", ".wsdl"), ()),
    "MSBuild": ((".csproj", ".fsproj", ".vbproj", ".props", ".targets", ".sln", ".slnx"), ()),
    "Java properties": ((".properties",), ()),
    "INI": ((".ini", ".cfg", ".conf"), ()),
    "Terraform": ((".tf", ".tfvars"), ()),
    "HCL": ((".hcl",), ()),
    "Protocol Buffers": ((".proto",), ()),
    "GraphQL": ((".graphql", ".gql"), ()),
    "Makefile": ((".mk",), ("Makefile", "makefile", "GNUmakefile")),
    "CMake": ((".cmake",), ("CMakeLists.txt",)),
    "Nix": ((".nix",), ()),
    "Jupyter notebook": ((".ipynb",), ()),
}
# A Dockerfile is named Dockerfile or Containerfile, in any case, with a suffix such as Dockerfile.dev, or ends in
# .dockerfile, such as api.Dockerfile. This is the rule of the hadolint runner, and a test checks that they agree.
_DOCKERFILE_BASES = ("dockerfile", "containerfile")
# The shells that ShellCheck checks, as a shebang names them. A test checks it against the ShellCheck runner.
SHELL_PROGRAMS = frozenset({"sh", "bash", "dash", "ksh", "busybox", "bats"})
# The language of each other program that a shebang can name.
_SHEBANG_LANGUAGES = {"zsh": "Zsh", "node": "JavaScript", "ruby": "Ruby", "pwsh": "PowerShell"}
_PYTHON_PROGRAM = re.compile(r"^python[0-9.]*$")

# Folders that hold another project's code, copied in.
_VENDORED_FOLDERS = frozenset({"vendor", "vendored", "third_party", "third-party", "thirdparty", "external",
                               "bower_components", "jspm_packages", "Pods", "Carthage"})
# Markers that a code generator writes near the top of a file it made.
_GENERATED_MARKERS = (b"@generated", b"<auto-generated", b"DO NOT EDIT", b"Code generated by", b"AUTO-GENERATED",
                      b"auto-generated by", b"This file was automatically generated")
# A minified file has very long lines. A line this long in the first bytes of a script or a style sheet marks it.
_MINIFIED_LINE = 1000
_MINIFIABLE = frozenset({"JavaScript", "TypeScript", "CSS"})
_HEAD_BYTES = 8192
# A folder name that a test layout uses. "it" and "specs" are left out, since a folder of Italian translations or of
# specification documents has those names too.
_TEST_FOLDERS = frozenset({"test", "tests", "__tests__", "spec", "testdata", "test-data", "e2e", "integration-tests"})
_TEST_NAMES = re.compile(
    r"^(?:test_.+\.py|.+_test\.(?:py|go|rb|exs?)|conftest\.py|.+(?:Tests?|IT|Spec)\.(?:java|kt|kts|groovy|scala|cs)"
    r"|.+\.(?:test|spec)\.(?:[cm]?[jt]sx?)|.+_spec\.rb|.+\.bats)$"
)
_DOCUMENT_LANGUAGES = frozenset({"Markdown", "reStructuredText", "AsciiDoc"})
_DOCUMENT_NAMES = frozenset({"LICENSE", "LICENCE", "COPYING", "NOTICE", "AUTHORS", "CHANGELOG", "CHANGES"})
_MANIFEST_NAMES = re.compile(
    r"^(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?"
    r"|requirements[\w.-]*\.(?:txt|in)|constraints[\w.-]*\.txt|Pipfile|Pipfile\.lock|poetry\.lock|uv\.lock"
    r"|pyproject\.toml|setup\.cfg|go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|Gemfile|Gemfile\.lock|composer\.json"
    r"|composer\.lock|packages\.lock\.json|packages\.config|Directory\.Packages\.props|gradle\.lockfile"
    r"|libs\.versions\.toml|Package\.swift|Package\.resolved|pubspec\.yaml|pubspec\.lock|mix\.exs|mix\.lock)$"
)
_BUILD_NAMES = re.compile(
    r"^(?:pom\.xml|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|gradlew(?:\.bat)?|mvnw(?:\.cmd)?"
    r"|build\.xml|Makefile|makefile|GNUmakefile|CMakeLists\.txt|setup\.py|Directory\.Build\.(?:props|targets)"
    r"|.+\.(?:csproj|fsproj|vbproj|sln|slnx)|Rakefile|BUILD(?:\.bazel)?|WORKSPACE(?:\.bazel)?|MODULE\.bazel)$"
)
NAMES = tuple(LANGUAGES)


@dataclass(frozen=True)
class Correction:
    """One entry of the setting `file_kinds`: the files that it matches, and the language or kind that it sets.

    Attributes:
        paths: Globs relative to the target root.
        language: The language that the files have, or None to keep the detected one.
        kind: The kind that the files have, or None to keep the detected one.
    """

    paths: tuple[str, ...]
    language: str | None = None
    kind: str | None = None


@dataclass(frozen=True)
class Detected:
    """The language and the kind of one file.

    Attributes:
        language: The language, or None when no rule names it.
        kind: One of KINDS.
        corrected: Whether the setting file_kinds set the language or the kind.
        found_language: The language that the detection found, before a correction. A tool picks its files by their
            names and contents, not by the setting, so the not-tested report reads this one (#517).
        found_kind: The kind that the detection found, before a correction.
        by_shebang: Whether the file's shebang gave its found language. Most tools pick files by name, so they do
            not read such a file.
    """

    language: str | None
    kind: str
    corrected: bool = False
    found_language: str | None = None
    found_kind: str | None = None
    by_shebang: bool = False

    def __post_init__(self) -> None:
        if not self.corrected:
            object.__setattr__(self, "found_language", self.language)
            object.__setattr__(self, "found_kind", self.kind)


@dataclass(frozen=True)
class Detection:
    """The language and the kind of each file in a run's scope.

    Attributes:
        files: Each file's detection, by target-relative path.
    """

    files: Mapping[str, Detected] = field(default_factory=dict)

    def languages(self) -> list[tuple[str, int]]:
        """Returns each language with its count of files, the most files first, then by name."""
        counts = Counter(item.language for item in self.files.values() if item.language)
        return sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))

    def kinds(self) -> list[tuple[str, int]]:
        """Returns each kind with its count of files, in the order of KINDS."""
        counts = Counter(item.kind for item in self.files.values())
        return [(kind, counts[kind]) for kind in KINDS if counts[kind]]

    def unnamed(self) -> list[tuple[str, int]]:
        """Returns each suffix of the files that no rule names, with its count, the most files first.

        A file with no suffix counts under "(no suffix)". A suffix shows only safe characters.
        """
        counts = Counter(safe_suffix(path) for path, item in self.files.items() if not item.language)
        return sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))

    def corrected(self) -> int:
        """Returns the number of files whose language or kind the setting file_kinds set."""
        return sum(1 for item in self.files.values() if item.corrected)

    def record(self) -> dict:
        """Returns the detection for run.json: the counts, and no file name."""
        return {
            "languages": dict(self.languages()),
            "kinds": dict(self.kinds()),
            "no_language": dict(self.unnamed()),
            "corrected": self.corrected(),
        }


# The characters of a suffix that a report shows. Each other one shows as a question mark, since a suffix is target
# text (#517).
_UNSAFE = re.compile(r"[^\w.+()-]")
_MAX_SUFFIX = 40


def safe_suffix(path: str) -> str:
    """Returns a path's suffix as a report shows it: at most 40 safe characters, or "(no suffix)"."""
    return _UNSAFE.sub("?", suffix_of(path)[:_MAX_SUFFIX]) or "(no suffix)"


def prose(path: str) -> bool:
    """Returns whether a file is a prose document by its name, such as README.md, notes.txt, or LICENSE."""
    name = path.rsplit("/", 1)[-1]
    if _MANIFEST_NAMES.fullmatch(name) or name in LANGUAGES["CMake"][1]:
        return False
    named = language_of(path)
    return named in _DOCUMENT_LANGUAGES or named == "Text" or name.split(".", 1)[0] in _DOCUMENT_NAMES


def suffix_of(path: str) -> str:
    """Returns a path's last suffix in lower case, such as ".py", or "" when its name has none."""
    name = path.rsplit("/", 1)[-1]
    stem, dot, suffix = name.rpartition(".")
    return f".{suffix.lower()}" if dot and stem else ""


def shebang_program(head: bytes) -> str | None:
    """Returns the program that a file's first line names after "#!", as the ShellCheck runner reads it.

    `#!/usr/bin/env -S bash -e` names bash. A file with no shebang gives None.
    """
    first = head.split(b"\n", 1)[0][:256]
    if not first.startswith(b"#!"):
        return None
    words = first[2:].decode("utf-8", errors="replace").split()
    program = words[0].rsplit("/", 1)[-1] if words else ""
    if program == "env":
        rest = [word for word in words[1:] if not word.startswith("-")]
        program = rest[0].rsplit("/", 1)[-1] if rest else ""
    return program or None


def is_dockerfile(name: str) -> bool:
    """Returns whether a file name is a Dockerfile's, as the hadolint runner picks one."""
    lowered = name.lower()
    named = lowered in _DOCKERFILE_BASES or lowered.startswith(tuple(f"{base}." for base in _DOCKERFILE_BASES))
    return named or lowered.endswith(".dockerfile")


def language_of(path: str, head: bytes = b"") -> str | None:
    """Returns the language of a file from its name, else from its first line, or None when no rule names it.

    A shell script whose shebang names another shell, such as zsh, takes that shell's language.
    """
    return language_and_source(path, head)[0]


def language_and_source(path: str, head: bytes = b"") -> tuple[str | None, bool]:
    """Returns the language of a file, and whether its shebang gave it, since most tools pick files by name."""
    name = path.rsplit("/", 1)[-1]
    for language, (_suffixes, names) in LANGUAGES.items():
        if name in names:
            return language, False
    if is_dockerfile(name):
        return "Dockerfile", False
    program = shebang_program(head)
    suffix = suffix_of(path)
    if suffix:
        found = next((language for language, (suffixes, _n) in LANGUAGES.items() if suffix in suffixes), None)
        if found == "Shell" and program and program not in SHELL_PROGRAMS:
            return _shebang_language(program), True
        return found, False
    language = _shebang_language(program) if program else None
    return language, language is not None


def _shebang_language(program: str) -> str | None:
    if program in SHELL_PROGRAMS:
        return "Shell"
    if _PYTHON_PROGRAM.fullmatch(program):
        return "Python"
    return _SHEBANG_LANGUAGES.get(program)


def kind_of(path: str, language: str | None, head: bytes = b"") -> str:
    """Returns the kind of a file from its folders, its name, its language, and its first bytes."""
    folders = path.split("/")[:-1]
    name = path.rsplit("/", 1)[-1]
    if any(folder in _VENDORED_FOLDERS for folder in folders):
        return VENDORED
    if _MANIFEST_NAMES.fullmatch(name):
        return MANIFEST
    if _generated(name, language, head):
        return GENERATED
    if language in _DOCUMENT_LANGUAGES or name.split(".", 1)[0] in _DOCUMENT_NAMES:
        return DOCUMENT
    if _test(folders, name):
        return TEST
    if _BUILD_NAMES.fullmatch(name):
        return BUILD
    return SOURCE


def _generated(name: str, language: str | None, head: bytes) -> bool:
    if re.search(r"\.min\.(?:js|css|mjs)$", name):
        return True
    top = head[:1024]
    if any(marker in top for marker in _GENERATED_MARKERS):
        return True
    return language in _MINIFIABLE and any(len(line) > _MINIFIED_LINE for line in head.split(b"\n"))


def _test(folders: Sequence[str], name: str) -> bool:
    if _TEST_NAMES.fullmatch(name):
        return True
    lowered = [folder.lower() for folder in folders]
    # A .NET test project is a folder named like App.Tests or App.UnitTests.
    return any(folder in _TEST_FOLDERS or re.search(r"\.(?:unit|integration)?tests?$", folder) for folder in lowered)


def detect(
    root: Path,
    paths: Iterable[str],
    corrections: Sequence[Correction] = (),
    *,
    matcher: Callable[[str], re.Pattern[str]],
) -> Detection:
    """Detects the language and the kind of each file, then applies the corrections in order, so a later one wins.

    Args:
        root: The target root.
        paths: The target-relative paths of the files in the scope.
        corrections: The entries of the setting file_kinds.
        matcher: Turns a glob relative to the target root into a pattern.
    """
    patterns = [(tuple(matcher(glob) for glob in item.paths), item) for item in corrections]
    found: dict[str, Detected] = {}
    for path in paths:
        # The brief says that ForePass does not read a target's prose documents, so a document is known by its
        # name alone, and its content is never opened.
        head = b"" if prose(path) else _head(root / path)
        found_language, by_shebang = language_and_source(path, head)
        language = found_language
        kind = found_kind = kind_of(path, language, head)
        corrected = False
        for compiled, item in patterns:
            if any(pattern.fullmatch(path) for pattern in compiled):
                language = item.language or language
                kind = item.kind or kind
                corrected = True
        found[path] = Detected(language, kind, corrected, found_language, found_kind, by_shebang)
    return Detection(found)


def _head(path: Path) -> bytes:
    """Returns the first bytes of a regular file, or nothing for a link or a file that cannot be read."""
    try:
        if path.is_symlink() or not path.is_file():
            return b""
        with path.open("rb") as handle:
            return handle.read(_HEAD_BYTES)
    except OSError:
        return b""
