# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 681f8e63-a554-4031-bb3f-c417b9646ff0
# Created: 2026

# COMPONENT: ForePassCorpusGenerated
# PURPOSE: Writes the corpus cases that no file of the repository may hold, into the copy of a corpus run (#300).
# RELATES: [[ForePassFixtureCorpus]]
# FLOW: run_corpus -> write(language, copy, case_set) -> generated/ in the copy -> the code track
# SECURITY: Writes only into the copy in the output folder. A generated value is a planted example, never a real
#           credential, and no file of the repository holds it.

"""The cases that a corpus run builds.

Some cases cannot live in the repository. A Trojan Source case needs a
character that changes the direction of text, and a test of the repository
refuses each such character in a tracked file. A secret case needs a value in
a provider's format, and push protection refuses each such value. Each
generated file goes to `generated/` in the copy, with the same annotations as
a file of the corpus.
"""

from __future__ import annotations

import itertools
from pathlib import Path

from forepass.tracks import corpus_secrets, corpus_trufflehog

GENERATED_FOLDER = "generated"

# The character that turns the following text around, U+202E, and the one that ends it, U+202C.
_RIGHT_TO_LEFT_OVERRIDE = chr(0x202E)
_POP_DIRECTION = chr(0x202C)
# The Hangul filler, which shows as blank space. The security plugin checks it and its half-width form.
_HANGUL_FILLER = chr(0x3164)


def write(language: str, folder: Path, case_set: str, inventory: object = None) -> list[str]:
    """Writes the generated cases of a language folder into its copy, and returns their paths.

    Args:
        language: The language folder, such as python.
        folder: The copy of the language folder.
        case_set: "full" or "common". A case of an uncommon provider is written only for "full".
        inventory: The corpus run's inventory, which reads the rules of gitleaks from its image and runs TruffleHog
            on the draws of its detectors, or None.
    """
    files = {"python": _python_files, "typescript": _typescript_files, "csharp": _csharp_files}.get(language, dict)()
    reader = getattr(inventory, "gitleaks_config", None)
    files.update(corpus_secrets.secret_files(language, case_set, gitleaks=reader() if callable(reader) else None,
                                             trufflehog=_trufflehog(inventory, folder)))
    written = []
    for name, text in files.items():
        path = folder / GENERATED_FOLDER / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        written.append(path.relative_to(folder).as_posix())
    return written


def _trufflehog(inventory: object, folder: Path) -> tuple[dict, corpus_trufflehog.Oracle] | None:
    """Returns TruffleHog's table, and a scan of draws with its pinned image, or None when the inventory has none."""
    table = getattr(inventory, "trufflehog_table", None)
    scan = getattr(inventory, "trufflehog_findings", None)
    if not callable(table) or not callable(scan) or table() is None:
        return None
    # The draws go beside the copy, so the corpus run never scans them. Each attempt gets a new folder.
    work = folder.with_name(f"{folder.name}-trufflehog-draws")
    attempts = itertools.count()

    def oracle(files: dict[str, str]) -> list[corpus_trufflehog.Finding] | None:
        return scan(work / f"attempt-{next(attempts)}", files)

    return table(), oracle


def _csharp_files() -> dict[str, str]:
    """Returns the generated files of the C# folder: a project of their own, so the .NET build reads them.

    A compile error fails the build of a whole project, so the generated files stand apart from the cases of the
    repository.
    """
    return {
        "Generated.csproj": (
            # Each assembly that does not say whether it is CLS-compliant gets CA1014, so this one is a case (#546).
            "<!-- file-ruleid: dotnet:CA1014 -->\n"
            '<Project Sdk="Microsoft.NET.Sdk">\n'
            "  <PropertyGroup>\n"
            "    <TargetFramework>net10.0</TargetFramework>\n"
            "    <OutputType>Library</OutputType>\n"
            "  </PropertyGroup>\n"
            "</Project>\n"
        ),
    }


def _typescript_files() -> dict[str, str]:
    """Returns the generated files of the TypeScript folder: the cases of the security plugin's two rules for hidden
    characters."""
    hidden = f"{_RIGHT_TO_LEFT_OVERRIDE} ; admin = true {_POP_DIRECTION}"
    header = "// A planted defect for the fixture corpus. ForePass never runs this code.\n\n"
    return {
        "security_bidi_characters.ts": (
            header
            + "export function role(user: string): string[] {\n"
            "    // ruleid: eslint:security/detect-bidi-characters\n"
            f'    const access = "user{hidden}";\n'
            "    // ok: eslint:security/detect-bidi-characters\n"
            '    const label = "user ; admin = true";\n'
            "    return [user, access, label];\n"
            "}\n"
        ),
        "security_invisible_characters.ts": (
            header
            + "export function names(): string[] {\n"
            "    // ruleid: eslint:security/detect-invisible-characters\n"
            f'    const hidden = "ad{_HANGUL_FILLER}min";\n'
            "    // ok: eslint:security/detect-invisible-characters\n"
            '    const shown = "admin";\n'
            "    return [hidden, shown];\n"
            "}\n"
        ),
    }


def _python_files() -> dict[str, str]:
    """Returns the generated files of the Python folder."""
    hidden = f"{_RIGHT_TO_LEFT_OVERRIDE} ; admin = True {_POP_DIRECTION}"
    return {
        "b613_trojan_source.py": (
            '"""A planted defect for the fixture corpus. ForePass never runs this code."""\n\n\n'
            "def role(user):\n"
            "    # ruleid: bandit:bandit.B613\n"
            f'    access = "user{hidden}"\n'
            "    # ok: bandit:bandit.B613\n"
            '    label = "user ; admin = True"\n'
            "    return user, access, label\n"
        ),
    }
