# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a93849c5-6989-470a-bf9f-b6745e636fa7
# Created: 2026

# COMPONENT: ForePassCoverage
# PURPOSE: Works out which categories, languages, and assets a run did not examine, for not-tested.md (#517).
# RELATES: [[ForePassFileKinds]] [[ForePassCategories]] [[ForePassNotTested]]
# FLOW: each runner's result + its declared files and categories + the detected files -> the categories that a check
#       ran for, and the files that no check read
# SECURITY: Reads only the bundled Opengrep rules. A file name is target text, so the report shows only counts and
#           the safe characters of a suffix.

"""Works out what a run did not examine.

The brief asks `not-tested.md` to name "the categories, languages, and assets
that the run did not examine". This module declares, for each check, the files
that it reads and the categories that it can report. A check counts only when
it ran. A check that ran but could not read some files counts in part, and
those files count as unread.

A check that reads every file, such as a secret scanner, says nothing about a
language, so it claims no file. Its categories still count. A check that
claims files counts for a category only when it read a file of that
category's claim. Opengrep's rules name their languages, so its claims come
from the rule files.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from forepass.core import file_kinds, safe_yaml
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import dependency_check, osv_scanner

# The tools whose findings a runner reports, where they differ from the runner's own name.
FINDING_TOOLS: dict[str, tuple[str, ...]] = {
    "template-js": ("nunjucks", "handlebars", "ejs-lint"),
}

# The file names of a Docker Compose file, as the Compose runner reads them. A test checks it against the runner.
COMPOSE_NAME = re.compile(r"^(?:docker-)?compose(?:\.[A-Za-z0-9_.-]+)?\.ya?ml$", re.IGNORECASE)
# The suffixes of a shell script that ShellCheck reads. A script with no suffix is read when its shebang names a
# shell that ShellCheck checks, which file_kinds detects as Shell. A test checks both against the runner.
SHELL_SUFFIXES = (".sh", ".bash", ".bats")
# The suffixes of a GitHub Actions workflow that actionlint reads. A test checks it against the runner.
WORKFLOW_SUFFIXES = (".yml", ".yaml")
# The Dependabot files. A test checks them against the runner.
DEPENDABOT_FILES = (".github/dependabot.yml", ".github/dependabot.yaml")
# A Java services file. A test checks it against the runner.
SERVICES_FILE = re.compile(r"(?:^|/)META-INF/services/([^/]+)$")
# The files that Bandit reads: its default include, *.py and *.pyw, read from bandit/core/config.py of Bandit 1.9.4.
BANDIT_SUFFIXES = (".py", ".pyw")
# The Python files that Ruff reads: its default include, from `ruff check --show-settings` of Ruff 0.17.6. It reads
# notebooks too, and the Python blocks of Markdown, which no claim counts.
RUFF_SUFFIXES = (".py", ".pyi")
# The template engines of each template runner. A test checks them against the runners.
TEMPLATE_ENGINES = {
    "jinja": frozenset({"jinja"}),
    "djlint": frozenset({"jinja", "nunjucks", "handlebars"}),
    "template-js": frozenset({"nunjucks", "handlebars", "ejs"}),
}


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1]


@dataclass(frozen=True)
class Claim:
    """The files that a check reads.

    A language claim reads each file whose detected language is one of `languages`, when `path` accepts it. A path
    claim reads each file that `path` accepts, and `label` names those files in the report, so one Compose file does
    not stand for all of YAML. A template claim reads each template whose engine is one of `engines`. A tool picks
    its files by their names and contents, so a claim reads the language that the detection found, before the
    setting file_kinds corrects it.

    Attributes:
        languages: The languages of the files, as file_kinds names them.
        path: A test of the file's target-relative path, or None for any path.
        label: The name of a path claim's files, such as "Docker Compose files".
        engines: The template engines whose templates the check reads.
        categories: The categories of this claim, when they differ from the check's own, as for Opengrep.
        suffixes: The suffixes that the check reads, when it reads fewer than its languages have, as Bandit reads
            .py and .pyw but not .pyi.
        shebang: Whether the check reads a file that its shebang names, as ShellCheck does. Most tools pick their
            files by name, so a script with no suffix is not theirs.
    """

    languages: frozenset[str] = frozenset()
    path: Callable[[str], bool] | None = None
    label: str = ""
    engines: frozenset[str] = frozenset()
    categories: frozenset[str] | None = None
    suffixes: tuple[str, ...] = ()
    shebang: bool = False

    def reads(self, path: str, detected: file_kinds.Detected, templates: Mapping[str, str]) -> bool:
        """Returns whether the check reads a file, given the template engine of each template of the run."""
        if self.engines:
            return templates.get(path) in self.engines
        if self.languages:
            return (
                detected.found_language in self.languages
                and (self.shebang or not detected.by_shebang)
                and (not self.suffixes or path.lower().endswith(self.suffixes))
                and (self.path is None or self.path(path))
            )
        return self.path is not None and self.path(path)


def _langs(*names: str) -> Claim:
    return Claim(languages=frozenset(names))


def _compose(path: str) -> bool:
    return bool(COMPOSE_NAME.fullmatch(_name(path)))


_JAVA = _langs("Java")
_NOTHING = Claim()
_COMPOSE = Claim(path=_compose, label="Docker Compose files")

# The files that each check reads. A test checks that each runner of each track is here.
CLAIMS: dict[str, tuple[Claim, ...]] = {
    # actionlint reads the workflows of each project folder, in its .github/workflows/.
    "actionlint": (
        Claim(path=lambda p: p.split("/")[-3:-1] == [".github", "workflows"] and p.lower().endswith(WORKFLOW_SUFFIXES),
              label="GitHub Actions workflows"),
    ),
    "archunit": (_JAVA,),
    # Bandit reads test files too. The runner skips only its assert rule, B101, there.
    "bandit": (Claim(languages=frozenset({"Python"}), suffixes=BANDIT_SUFFIXES),),
    # The Cloud Run check picks a YAML file by its content, which a claim cannot see.
    "cloud-run": (_NOTHING,),
    "compose": (_COMPOSE,),
    "dclint": (_COMPOSE,),
    "kics": (_COMPOSE,),
    "dependabot-coverage": (Claim(path=lambda p: p in DEPENDABOT_FILES, label="the Dependabot file"),),
    "dependency-check": (
        Claim(path=lambda p: _name(p) == "pom.xml" or p.lower().endswith(dependency_check.ARCHIVE_SUFFIXES),
              label="Maven builds and Java archives"),
    ),
    # The secret scanners read every file, so they say nothing about a language.
    "detect-secrets": (_NOTHING,),
    "gitleaks": (_NOTHING,),
    "trufflehog": (_NOTHING,),
    "forepass": (_NOTHING,),
    "djlint": (Claim(engines=TEMPLATE_ENGINES["djlint"]),),
    # Roslyn analyzers read the C# and Visual Basic files of a project. They do not read F#, or a .csx script.
    "dotnet": (Claim(languages=frozenset({"C#", "Visual Basic"}), suffixes=(".cs", ".vb")),),
    "errorprone": (_JAVA,),
    # The suffixes of these two languages are the ones that ESLint's config names. A test checks them.
    "eslint": (_langs("JavaScript", "TypeScript"),),
    "freemarker": (_langs("FreeMarker"),),
    "freemarker-template": (_langs("FreeMarker"),),
    "hadolint": (_langs("Dockerfile"),),
    "infer": (_JAVA,),
    # The JaCoCo import reads the target's coverage report, not its code.
    "jacoco": (_NOTHING,),
    "java-build": (_NOTHING,),
    "java-properties": (_langs("Java properties"),),
    "java-services": (Claim(path=lambda p: bool(SERVICES_FILE.search(p)), label="Java services files"),),
    "jdeps": (_JAVA,),
    "jinja": (Claim(engines=TEMPLATE_ENGINES["jinja"]),),
    # The version check reads names in build files and images, not a whole file.
    "keycloak-version": (_NOTHING,),
    "maven-build": (
        Claim(path=lambda p: _name(p) == "pom.xml" or p.startswith(".mvn/") or "/.mvn/" in p, label="Maven files"),
    ),
    "osv-scanner": (Claim(path=lambda p: _name(p) in osv_scanner.ECOSYSTEMS, label="dependency files"),),
    "plpgsql_check": (_langs("SQL"),),
    "pmd": (_JAVA,),
    "ruff": (
        Claim(languages=frozenset({"Python"}), suffixes=RUFF_SUFFIXES),
        _langs("Jupyter notebook"),
    ),
    "shellcheck": (
        Claim(languages=frozenset({"Shell"}), shebang=True,
              path=lambda p: "." not in _name(p) or p.lower().endswith(SHELL_SUFFIXES)),
    ),
    "spotbugs": (_JAVA,),
    "sqlfluff": (_langs("SQL"),),
    "template-js": (Claim(engines=TEMPLATE_ENGINES["template-js"]),),
    "velocity": (_langs("Velocity"),),
    "velocity-template": (_langs("Velocity"),),
    "pit": (_JAVA,),
    "jazzer": (_JAVA,),
}

# Opengrep's names of languages, as its rules write them, with the names of file_kinds. "generic" and "regex" rules
# read any file that their paths select, so they claim no language.
_OPENGREP_LANGUAGES = {
    "python": "Python", "py": "Python", "java": "Java", "go": "Go", "golang": "Go", "javascript": "JavaScript",
    "js": "JavaScript", "typescript": "TypeScript", "ts": "TypeScript", "csharp": "C#", "c#": "C#",
    "kotlin": "Kotlin", "kt": "Kotlin", "scala": "Scala", "ruby": "Ruby", "php": "PHP", "rust": "Rust",
    "swift": "Swift", "c": "C", "cpp": "C++", "c++": "C++", "bash": "Shell", "sh": "Shell", "yaml": "YAML",
    "json": "JSON", "dockerfile": "Dockerfile", "docker": "Dockerfile", "html": "HTML", "terraform": "Terraform",
    "hcl": "HCL", "lua": "Lua", "dart": "Dart", "r": "R",
}

# The kinds of asset beyond the source tree, each with the command that will examine it. None of them runs yet.
ASSETS = (
    ("A running service, such as a live URL", "forepass live"),
    ("A cloud account", "forepass cloud"),
    ("A built package, such as an app or a container image", "forepass artifact"),
    ("AI exploration of a running service", "forepass explore"),
)

# The race-detection limit, from research step 8, gap G1. Infer's RacerD detects data races across methods in Java
# since #459. No tool at level L1 detects one in another language.
_RACE_TAIL = (
    " No tool at level L1 detects a data race outside Java. A rule of category 4 finds a pattern, such as a missing"
    " lock. It does not prove that the code is free of races."
)


def race_limit(examined: Coverage) -> str:
    """Returns the race-detection limit of a run: whether Infer's RacerD read Java, and that no tool reads more."""
    if examined.races_checked:
        # RacerD checks a class that takes a lock or carries @ThreadSafe, as research step 11 read in Infer 1.3.0.
        return (
            "Infer's RacerD checked the Java code that it read for data races across methods, in each class that"
            " takes a lock or carries @ThreadSafe. It does not check a class with neither." + _RACE_TAIL
        )
    return "No check of this run finds a data race. Infer's RacerD finds races in Java, but it read no Java code." + (
        _RACE_TAIL
    )


def opengrep_claims(rules_dir: Path) -> tuple[Claim, ...]:
    """Returns a claim for each language of the Opengrep rules, with the categories of that language's rules."""
    mapping = categories.opengrep_category_map(rules_dir)
    by_language: dict[str, set[str]] = {}
    if rules_dir.is_dir():
        for path in sorted(rules_dir.rglob("*")):
            if path.suffix not in (".yaml", ".yml") or not path.is_file():
                continue
            for rule in _rules(path):
                category = mapping.category_of("opengrep", str(rule.get("id", "")))
                for language in rule.get("languages") or ():
                    name = _OPENGREP_LANGUAGES.get(str(language).lower())
                    if name and category:
                        by_language.setdefault(name, set()).add(category)
    return tuple(
        Claim(languages=frozenset({language}), categories=frozenset(found))
        for language, found in sorted(by_language.items())
    )


def _rules(path: Path) -> list[dict]:
    try:
        loaded = safe_yaml.load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return []
    rules = loaded.get("rules") if isinstance(loaded, dict) else None
    return [rule for rule in rules if isinstance(rule, dict)] if isinstance(rules, list) else []


@dataclass(frozen=True)
class CategoryRow:
    """One category of the taxonomy, with the checks of the run that can report it.

    Attributes:
        number: The category number, such as "1".
        name: The category name.
        checks: Each check that ran and can report the category. A check that could not read some files ends in
            " (in part)".
        read: The languages of the files that those checks read by language, then the labels of the files that
            they read by name, such as "Docker Compose files".
    """

    number: str
    name: str
    checks: tuple[str, ...]
    read: tuple[str, ...]


@dataclass(frozen=True)
class Coverage:
    """What a run examined and did not examine.

    Attributes:
        categories: A row for each of the 19 categories.
        unread: The languages of the files that no check read, with their counts. None when the run did not detect
            its files.
        unread_suffixes: The suffixes of the unread files that no rule names a language for, with their counts.
        unread_kinds: The kinds of the unread files, with their counts.
        unread_total: The number of files that no check read.
        races_checked: Whether Infer's RacerD read Java code in the run, so it looked for data races there.
    """

    categories: tuple[CategoryRow, ...]
    unread: tuple[tuple[str, int], ...] | None = None
    unread_suffixes: tuple[tuple[str, int], ...] = ()
    unread_kinds: tuple[tuple[str, int], ...] = ()
    unread_total: int = 0
    races_checked: bool = False

    def unexamined(self) -> list[CategoryRow]:
        """Returns the categories that no check of the run can report."""
        return [row for row in self.categories if not row.checks]

    def record(self) -> dict:
        """Returns the coverage for run.json, with counts and no file name."""
        detected = self.unread is not None
        return {
            "unexamined_categories": [row.number for row in self.unexamined()],
            "categories": {row.number: {"checks": list(row.checks), "read": list(row.read)} for row in self.categories},
            "unread_files": self.unread_total if detected else None,
            "unread_languages": dict(self.unread) if detected else None,
            "unread_no_language": dict(self.unread_suffixes) if detected else None,
            "unread_kinds": dict(self.unread_kinds) if detected else None,
            "races_checked": self.races_checked,
        }


def assess(
    results: Sequence[base.RunnerResult],
    detection: file_kinds.Detection | None = None,
    *,
    opengrep: tuple[Claim, ...] = (),
    templates: Mapping[str, str] | None = None,
) -> Coverage:
    """Works out what a run examined from the results of its checks and the detected files.

    Args:
        results: The result of each runner.
        detection: The detected files of the run's scope, or None when the run did not detect them.
        opengrep: The claims of the Opengrep rules, from opengrep_claims.
        templates: The template engine of each template of the run, by target-relative path.
    """
    engines = templates or {}
    files = detection.files if detection is not None else {}
    read: set[str] = set()
    races_checked = False
    checks_of: dict[str, list[str]] = {number: [] for number in categories.CATEGORY_NAMES}
    read_of: dict[str, set[str]] = {number: set() for number in categories.CATEGORY_NAMES}
    labels_of: dict[str, set[str]] = {number: set() for number in categories.CATEGORY_NAMES}
    for result in (result for result in results if result.status is base.RunnerStatus.RAN):
        claims = opengrep if result.tool_id == "opengrep" else CLAIMS.get(result.tool_id, ())
        own = _categories_of(result.tool_id)
        # A check that claims files counts for a category only when a claim of that category read one, so Opengrep's
        # Java rules do not count on a target with no Java. A check that claims no file, such as a secret scanner,
        # counts for each of its categories. So does each check of a run that did not detect its files, below.
        claimed = set(own) if all(claim == _NOTHING for claim in claims) else set()
        for claim in claims:
            claim_categories = claim.categories if claim.categories is not None else own
            if detection is None:
                claimed |= claim_categories
            for path, detected in files.items():
                if _unchecked(path, result) or not claim.reads(path, detected, engines):
                    continue
                read.add(path)
                claimed |= claim_categories
                races_checked = races_checked or result.tool_id == "infer"
                for number in claim_categories:
                    if claim.label:
                        labels_of[number].add(claim.label)
                    elif claim.engines:
                        labels_of[number].add("templates")
                    elif detected.found_language:
                        read_of[number].add(detected.found_language)
        label = f"{result.tool_id} (in part)" if base.incomplete(result) else result.tool_id
        for number in claimed:
            checks_of[number].append(label)
    rows = tuple(
        CategoryRow(number, name, tuple(sorted(checks_of[number])),
                    (*sorted(read_of[number]), *sorted(labels_of[number])))
        for number, name in categories.CATEGORY_NAMES.items()
    )
    if detection is None:
        return Coverage(categories=rows, races_checked=races_checked)
    # The report names an unread file by its corrected language and kind, as the user named it.
    unread = {path: item for path, item in files.items() if path not in read}
    kinds = Counter(item.kind for item in unread.values())
    return Coverage(
        categories=rows,
        unread=_ranked(Counter(item.language for item in unread.values() if item.language)),
        unread_suffixes=_ranked(Counter(file_kinds.safe_suffix(path) for path, item in unread.items()
                                        if not item.language)),
        unread_kinds=tuple((kind, kinds[kind]) for kind in file_kinds.KINDS if kinds[kind]),
        unread_total=len(unread),
        races_checked=races_checked,
    )


def _ranked(counts: Counter) -> tuple[tuple[str, int], ...]:
    """Returns counts with the most first, then by name."""
    return tuple(sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])))


def _categories_of(tool_id: str) -> frozenset[str]:
    """Returns the categories that a runner's findings can have."""
    if tool_id == "opengrep":
        return frozenset()
    tools: Iterable[str] = FINDING_TOOLS.get(tool_id, (tool_id,))
    return frozenset().union(*(categories.tool_categories(tool) for tool in tools))


def _unchecked(path: str, result: base.RunnerResult) -> bool:
    """Returns whether a runner named a file, or a folder that holds it, as unchecked."""
    for item in result.unchecked_paths:
        if item == "/" or item == path or (item.endswith("/") and path.startswith(item)):
            return True
    return False
