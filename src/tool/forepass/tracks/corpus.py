# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 81cb1efc-bd56-4bc7-85b6-0189abec8857
# Created: 2026

# COMPONENT: ForePassFixtureCorpus
# PURPOSE: Runs each rule against its defective case and its clean case, and reports each rule that misses its
#          defective case, reports its clean case, or has no case (#301).
# RELATES: [[ForePassCodeTrack]] [[ForePassToolsCheck]] [[ForePassCorpusInventory]]
# FLOW: forepass tools corpus -> copy each language folder of corpus/ -> the code track with the pinned images ->
#       findings.sarif -> compare with the annotations -> corpus.md and corpus.json
# SECURITY: The corpus is ForePass's own code, copied to the output folder. The run uses the same containers and
#           grants as any code run, and writes only to the output folder.

"""The fixture corpus runner.

Each file of the corpus marks its cases with annotations in a comment. The
line after `ruleid: <tool>:<rule>` must give a finding of that rule from that
tool. The line after `ok: <tool>:<rule>` must give none. One comment can hold
several annotations, separated by commas, and several comment lines can stack
above one line. The form follows the `ruleid:` and `ok:` comments of
`opengrep test`, with the tool's name added, since three secret scanners share
the rule names `secret.*`.

The runner copies each language folder to the output folder and runs the code
track on the copy, with the pinned images. It then compares the findings with
the annotations. A finding on a line that no annotation names is unexpected,
so a case shows each rule that it sets off. A planted secret is the one
exception: it sets off the same provider's detector in each other scanner, and
rules that report any value with high entropy, or any name such as `password`.
In a file marked `corpus-allow: generic-secrets`, the report counts those
findings, and they fail nothing. The inventory names each rule that
a tool enables, and the report lists each rule with no defective case or no
clean case. `forepass tools upgrade` will run the same check with a candidate
tools.lock.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import tempfile
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import container, process, resources, tool_lock
from forepass.core.errors import ForePassError
from forepass.reports import escape
from forepass.runners import base
from forepass.tracks import code, corpus_generated, corpus_inventory, corpus_trufflehog

CORPUS_FOLDER = "corpus"
# The case sets: each case, or the cases of common providers only, for a shorter run. The default is each case.
SETS = ("full", "common")
DEFAULT_SET = "full"
EXEMPTIONS_NAME = "exemptions.toml"
REPORT_NAME = "corpus.md"
DATA_NAME = "corpus.json"

EXIT_PASSED = 0
EXIT_WRONG = 1
# The command could not start, such as with an unknown language folder.
EXIT_ERROR = 2
# A tool did not run, or a rule has no case, so the corpus did not prove each rule.
EXIT_INCOMPLETE = 3

# A file with this marker in its first lines runs only in the full set, such as the case of an uncommon provider.
_FULL_ONLY = re.compile(r"(?<![\w-])corpus-set:\s*full\b")
_MARKER_LINES = 20
# An annotation names the next line that holds none. One that starts with "file-" names the file itself, as line 0,
# for a finding with no line, such as a tool's ignore file. One that starts with "here-" names its own line, for a
# pattern that would start its match at an annotation above, since the rule's name holds the pattern's keyword. A rule
# never holds a quote, so JSON can carry one.
_ANNOTATION = re.compile(
    r"(?<![\w-])(file-|here-)?(ruleid|ok):\s*([\w-]+:[^\s,\"']+(?:\s*,\s*[\w-]+:[^\s,\"']+)*)"
)
_LARGEST_FILE = 1_000_000
# A planted secret sets off rules beyond its own: the same provider's detector in each other scanner, and the rules
# that report a secret of any provider, by its entropy or a name such as "password". Each of those rules has its own
# cases. In a file with the marker below, their findings on a line that no case names fail nothing, and the report
# counts them.
SECRET_TOOLS = frozenset({"detect-secrets", "gitleaks", "trufflehog"})
# The grants that a corpus run writes into the copy of a language folder. The .NET analyzers run only in a build, and
# a build of the corpus's own code needs no package from the network (#537).
_GRANTS = {
    "csharp": "# The corpus builds its own C# code with the network off (#298).\n[network]\ndotnet = \"offline\"\n",
}
GENERIC_SECRET_RULES = frozenset({("bandit", "bandit.B105")})
_ALLOW_GENERIC = re.compile(r"(?<![\w-])corpus-allow:\s*generic-secrets\b")


@dataclass(frozen=True, order=True)
class Case:
    """One annotation: a rule of a tool that must report a line, or must not.

    Attributes:
        path: The file, relative to the language folder, with forward slashes.
        line: The line that the annotation names, counted from 1.
        tool: The tool's name, as findings.sarif names its run.
        rule: The rule's identifier, as ForePass writes it, such as bandit.B602.
        defective: True for `ruleid:`, which needs a finding. False for `ok:`, which needs none.
    """

    path: str
    line: int
    tool: str
    rule: str
    defective: bool


@dataclass(frozen=True, order=True)
class Exemption:
    """A rule that a pinned tool enables but cannot report, so no defective case can prove it.

    Attributes:
        tool: The tool's name.
        rule: The rule's identifier.
        version: The tool version that the exemption covers. It holds only while tools.lock pins that version.
        reason: How the rule was tested, and why no case can prove it.
    """

    tool: str
    rule: str
    version: str
    reason: str


@dataclass(frozen=True, order=True)
class Hit:
    """One finding of findings.sarif: its tool, rule, file, and line."""

    tool: str
    rule: str
    path: str
    line: int


@dataclass
class LanguageOutcome:
    """The result of one language folder.

    Attributes:
        language: The folder's name, such as python.
        missed: Each defective case with no finding.
        false: Each finding that a clean case names.
        unexpected: Each finding on a line that no annotation of its rule names.
        tolerated: Each finding of a secret rule on a line of a planted secret that no annotation names.
        unchecked: Each case of a tool that did not run, or did not complete.
        gaps: For each tool, its enabled rules with no defective case, and those with no clean case.
        runners: The status of each tool that a case names.
        uninventoried: Each tool that ran or that a case names, whose rules no inventory lists yet.
        left_out: For each tool, the number of its rules whose cases the common set skipped.
        cases: The number of cases.
    """

    language: str
    missed: list[Case] = field(default_factory=list)
    false: list[Hit] = field(default_factory=list)
    unexpected: list[Hit] = field(default_factory=list)
    tolerated: list[Hit] = field(default_factory=list)
    unchecked: list[Case] = field(default_factory=list)
    gaps: dict[str, tuple[list[str], list[str]]] = field(default_factory=dict)
    runners: dict[str, str] = field(default_factory=dict)
    uninventoried: list[str] = field(default_factory=list)
    left_out: dict[str, int] = field(default_factory=dict)
    cases: int = 0


@dataclass
class CorpusOutcome:
    """The result of a corpus run: one outcome for each language, the exemptions, the report, and the exit status.

    Attributes:
        exempted: Each exemption that holds, since tools.lock pins its version.
        lapsed: Each exemption of another version, which no longer holds.
    """

    languages: list[LanguageOutcome] = field(default_factory=list)
    exempted: list[Exemption] = field(default_factory=list)
    lapsed: list[Exemption] = field(default_factory=list)
    report: str = ""
    written: list[str] = field(default_factory=list)
    exit_code: int = EXIT_PASSED


# Returns the rules that a tool enables for a language folder, in ForePass's form, or None when no inventory lists
# them yet.
Inventory = Callable[[str, str], "frozenset[str] | None"]


def corpus_root() -> Path:
    """Returns the corpus folder of the installation or the checkout."""
    return resources.root() / CORPUS_FOLDER


def read_cases(folder: Path) -> list[Case]:
    """Reads each annotation of each file under a language folder.

    Raises:
        ForePassError: If an annotation names no line, since the file ends after it.
    """
    cases: list[Case] = []
    for path in sorted(item for item in folder.rglob("*") if item.is_file() and not item.is_symlink()):
        if path.stat().st_size > _LARGEST_FILE:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        cases += read_cases_of_text(path.relative_to(folder).as_posix(), text)
    return cases


def read_cases_of_text(relative: str, text: str) -> list[Case]:
    """Reads each annotation of one file's text.

    Raises:
        ForePassError: If an annotation names no line, since the file ends after it.
    """
    cases: list[Case] = []
    pending: list[tuple[str, str, bool]] = []
    for number, line in enumerate(text.splitlines(), 1):
        found = list(_ANNOTATION.finditer(line))
        for match in found:
            for item in match.group(3).split(","):
                tool, rule = item.strip().split(":", 1)
                defective = match.group(2) == "ruleid"
                if match.group(1) == "file-":
                    cases.append(Case(relative, 0, tool, rule, defective))
                elif match.group(1) == "here-":
                    cases.append(Case(relative, number, tool, rule, defective))
                else:
                    pending.append((tool, rule, defective))
        if any(match.group(1) != "here-" for match in found):
            continue
        cases += [Case(relative, number, tool, rule, defective) for tool, rule, defective in pending]
        pending = []
    if pending:
        raise ForePassError(f"The corpus file {relative} ends after an annotation, so it names no line.")
    return cases


def generic_files(folder: Path) -> frozenset[str]:
    """Returns the path of each file under a folder that tolerates the generic secret rules."""
    return frozenset(path.relative_to(folder).as_posix() for path in _marked(folder, _ALLOW_GENERIC))


def _marked(folder: Path, marker: re.Pattern[str]) -> list[Path]:
    """Returns each file under a folder with the marker in its first lines."""
    found = []
    for path in sorted(item for item in folder.rglob("*") if item.is_file() and not item.is_symlink()):
        try:
            with path.open(encoding="utf-8") as handle:
                head = [next(handle, "") for _ in range(_MARKER_LINES)]
        except UnicodeDecodeError:
            continue
        if any(marker.search(line) for line in head):
            found.append(path)
    return found


def _full_only_cases(folder: Path) -> list[Case]:
    """Returns the cases of each file that runs only in the full set."""
    return [case for path in _marked(folder, _FULL_ONLY)
            for case in read_cases_of_text(path.relative_to(folder).as_posix(), path.read_text(encoding="utf-8"))]


def drop_full_only(folder: Path) -> list[str]:
    """Removes each file of a copied folder that runs only in the full set, and returns their paths."""
    dropped = []
    for path in _marked(folder, _FULL_ONLY):
        path.unlink()
        dropped.append(path.relative_to(folder).as_posix())
    return dropped


def read_hits(findings: Path) -> list[Hit]:
    """Reads each finding of a findings.sarif file as its tool, rule, file, and line."""
    log = json.loads(findings.read_text(encoding="utf-8"))
    hits = set()
    for run in log.get("runs", []):
        tool = str(run.get("tool", {}).get("driver", {}).get("name", ""))
        for result in run.get("results", []):
            location = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = str(location.get("artifactLocation", {}).get("uri", ""))
            line = location.get("region", {}).get("startLine")
            hits.add(Hit(tool, str(result.get("ruleId", "")), uri, int(line) if isinstance(line, int) else 0))
    return sorted(hits)


def read_exemptions(path: Path) -> list[Exemption]:
    """Reads the exemptions file of the corpus, or none when it does not exist.

    Raises:
        ForePassError: If an entry lacks a field or has one of the wrong type.
    """
    if not path.is_file():
        return []
    entries = tomllib.loads(path.read_text(encoding="utf-8")).get("exemption", [])
    exemptions = []
    for entry in entries if isinstance(entries, list) else []:
        values = {key: entry.get(key) if isinstance(entry, dict) else None
                  for key in ("tool", "rule", "version", "reason")}
        if not all(isinstance(value, str) and value.strip() for value in values.values()):
            raise ForePassError(f"Each exemption of {path.name} needs a tool, a rule, a version, and a reason.")
        exemptions.append(Exemption(**values))
    return exemptions


def holding(exemptions: Sequence[Exemption], lock: tool_lock.ToolLock) -> tuple[list[Exemption], list[Exemption]]:
    """Splits the exemptions into those that hold, since tools.lock pins their version, and those that lapsed."""
    held, lapsed = [], []
    for exemption in exemptions:
        try:
            version = lock.get(exemption.tool).version
        except ForePassError:
            version = None
        (held if version == exemption.version else lapsed).append(exemption)
    return held, lapsed


def compare(language: str, cases: Sequence[Case], hits: Sequence[Hit], runners: Mapping[str, str],
            inventory: Inventory, exempted: Sequence[Exemption] = (),
            generic: frozenset[str] = frozenset(),
            left_out: frozenset[tuple[str, str]] = frozenset()) -> LanguageOutcome:
    """Compares the findings of a language folder with its cases.

    Args:
        language: The folder's name.
        cases: The annotations of the folder.
        hits: The findings of the run.
        runners: The status of each runner that ran, such as RAN or FAILED, by its tool's name.
        inventory: The rules that each tool enables, or None when the inventory cannot list them.
        exempted: The exemptions that hold. A rule that one names needs no case.
        generic: The files where a generic secret rule may report a line that no case names.
        left_out: The tool and rule of each case that the common set skipped. Such a rule is no gap.
    """
    outcome = LanguageOutcome(language=language, cases=len(cases))
    named = {(case.tool, case.rule, case.path, case.line) for case in cases}
    found = {(hit.tool, hit.rule, hit.path, hit.line) for hit in hits}
    tools = sorted({case.tool for case in cases})
    outcome.runners = {tool: runners.get(tool, "NOT RUN") for tool in tools}
    complete = {tool for tool in tools if outcome.runners[tool] == base.RunnerStatus.RAN.name}
    for case in cases:
        if case.tool not in complete:
            outcome.unchecked.append(case)
        elif case.defective and (case.tool, case.rule, case.path, case.line) not in found:
            outcome.missed.append(case)
    clean = {(case.tool, case.rule, case.path, case.line) for case in cases if not case.defective}
    for hit in hits:
        key = (hit.tool, hit.rule, hit.path, hit.line)
        if key in clean:
            outcome.false.append(hit)
        elif key not in named:
            if hit.path in generic and (hit.tool in SECRET_TOOLS or (hit.tool, hit.rule) in GENERIC_SECRET_RULES):
                outcome.tolerated.append(hit)
            else:
                outcome.unexpected.append(hit)
    # A tool that ran on the folder needs cases too, so the report names its rules even when no case names it.
    ran = {tool for tool, status in runners.items() if status == base.RunnerStatus.RAN.name}
    for tool in sorted(set(tools) | ran):
        enabled = inventory(language, tool)
        if enabled is None:
            outcome.uninventoried.append(tool)
            continue
        excused = {exemption.rule for exemption in exempted if exemption.tool == tool}
        skipped = {rule for owner, rule in left_out if owner == tool} - excused
        if skipped:
            outcome.left_out[tool] = len(skipped)
        excused |= skipped
        proven = {case.rule for case in cases if case.tool == tool and case.defective} | excused
        cleared = {case.rule for case in cases if case.tool == tool and not case.defective} | excused
        outcome.gaps[tool] = (sorted(enabled - proven), sorted(enabled - cleared))
    return outcome


def run_corpus(
    *,
    out: str,
    languages: Sequence[str] = (),
    case_set: str = DEFAULT_SET,
    corpus: Path | None = None,
    lock: tool_lock.ToolLock | None = None,
    command_runner: process.CommandRunner | None = None,
    inventory: Inventory | None = None,
    clock: Callable[[], dt.datetime] | None = None,
    generate: Callable[[str, Path, str, Inventory], list[str]] = corpus_generated.write,
) -> CorpusOutcome:
    """Runs the corpus and writes corpus.md and corpus.json to the output folder.

    Args:
        out: The output folder. It holds a copy of each language folder and its run.
        languages: The language folders to run, or every folder of the corpus.
        case_set: "full" for each case, or "common" for the cases of common providers only.
        corpus: The corpus folder, or None for the one that ForePass ships.
        lock: The tools to test, or None for tools.lock. `forepass tools upgrade` passes a candidate.
        command_runner: The subprocess boundary, injected for tests.
        inventory: The rules that each tool enables, or None to read them from the pinned tools.
        clock: The clock of each run, injected for tests.
        generate: Writes the generated cases of a language into its copy, with the inventory, which reads the rules
            of gitleaks from its image. Injected for tests.

    Raises:
        ForePassError: If the case set or a language is unknown, or the output folder is not empty.
    """
    if case_set not in SETS:
        raise ForePassError(f"The case set must be one of {', '.join(SETS)}, not {case_set!r}.")
    root = corpus or corpus_root()
    known = sorted(item.name for item in root.iterdir() if item.is_dir())
    unknown = [name for name in languages if name not in known]
    if unknown:
        raise ForePassError(f"The corpus has no folder {', '.join(unknown)}. It has {', '.join(known)}.")
    out_dir = Path(out).resolve()
    if out_dir.exists() and any(out_dir.iterdir()):
        raise ForePassError(f"The output folder {out_dir} is not empty. Name a new folder for each corpus run.")
    out_dir.mkdir(parents=True, exist_ok=True)
    lock = lock or tool_lock.load(resources.tools_lock())
    guard = container.ImageGuard(command_runner or process.SubprocessRunner())
    inventory = inventory or corpus_inventory.for_lock(lock, guard, root / corpus_trufflehog.TABLE_NAME)
    outcome = CorpusOutcome()
    outcome.exempted, outcome.lapsed = holding(read_exemptions(root / EXEMPTIONS_NAME), lock)
    # The run reads no setting of the user, so each case sees ForePass's defaults. A target's forepass.toml could
    # grant a network, and TruffleHog would then check each generated value with its live service.
    defaults = out_dir / "global.toml"
    defaults.write_text("# The corpus runs with ForePass's defaults, so no setting of the user changes a case.\n",
                        encoding="utf-8")
    # A run into the path of a deleted output folder would make each copy again at the same path, and on macOS a
    # container can see such a folder as empty (#533). So the copies go into a folder with a new name.
    targets = Path(tempfile.mkdtemp(prefix="targets-", dir=out_dir))
    for language in languages or known:
        if (root / language / "forepass.toml").exists():
            raise ForePassError(f"The corpus folder {language} holds a forepass.toml. A corpus run uses the defaults.")
        copy = targets / language
        shutil.copytree(root / language, copy, symlinks=True)
        if language in _GRANTS:
            (copy / "forepass.toml").write_text(_GRANTS[language], encoding="utf-8")
        generate(language, copy, case_set, inventory)
        left_out: frozenset[tuple[str, str]] = frozenset()
        if case_set == "common":
            left_out = frozenset((case.tool, case.rule) for case in _full_only_cases(copy))
            drop_full_only(copy)
        cases = read_cases(copy)
        run = code.run_code_track(
            target=str(copy), output_root=str(out_dir / "runs" / language), force_success=True,
            command_runner=command_runner, lock=lock, clock=clock, global_config=str(defaults),
        )
        runners = {result.tool_id: result.status.name for result in run.results}
        hits = read_hits(run.layout.report_path("findings"))
        outcome.languages.append(
            compare(language, cases, hits, runners, inventory, outcome.exempted, generic_files(copy), left_out))
    outcome.exit_code = _exit_code(outcome.languages)
    outcome.report = render_report(outcome, case_set)
    for name, text in ((REPORT_NAME, outcome.report), (DATA_NAME, json.dumps(_data(outcome, case_set), indent=2))):
        path = out_dir / name
        path.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        outcome.written.append(str(path))
    return outcome


def _exit_code(languages: Iterable[LanguageOutcome]) -> int:
    """Returns 1 when a case failed, else 3 when a tool did not run, has no inventory, or has a rule with no case."""
    languages = list(languages)
    if any(item.missed or item.false or item.unexpected for item in languages):
        return EXIT_WRONG
    if any(item.unchecked or item.uninventoried or any(defective or clean for defective, clean in item.gaps.values())
           for item in languages):
        return EXIT_INCOMPLETE
    return EXIT_PASSED


def render_report(outcome: CorpusOutcome, case_set: str) -> str:
    """Returns corpus.md."""
    lines = ["# Fixture corpus", "", f"The run used the case set `{case_set}`.", ""]
    if outcome.exempted or outcome.lapsed:
        lines += ["## Exemptions", "",
                  "These rules need no case, since the pinned tool cannot report them. An exemption holds only for"
                  " its version.", ""]
        lines += [f"- {_rule(item)} in version {escape.text(item.version)}. {escape.text(item.reason)}"
                  for item in outcome.exempted]
        lines += [f"- {_rule(item)} in version {escape.text(item.version)}. tools.lock pins another version, so the"
                  " exemption no longer holds. Write a case for the rule, or test it again." for item in outcome.lapsed]
        lines.append("")
    for item in outcome.languages:
        lines += [f"## {item.language}", "", f"The folder holds {item.cases} case(s).", ""]
        lines += ["| Tool | Status |", "|---|---|"]
        lines += [f"| {escape.text(tool)} | {status} |" for tool, status in item.runners.items()]
        lines.append("")
        sections = (
            ("Defective cases with no finding", [_where(case) for case in item.missed]),
            ("Clean cases with a finding", [_where(hit) for hit in item.false]),
            ("Findings that no case names", [_where(hit) for hit in item.unexpected]),
            ("Cases of a tool that did not run", [_where(case) for case in item.unchecked]),
        )
        for title, entries in sections:
            lines += [f"### {title}", ""]
            lines += [f"- {entry}" for entry in entries] or ["None."]
            lines.append("")
        if item.tolerated:
            counts = Counter(f"{hit.tool}:{hit.rule}" for hit in item.tolerated)
            lines += ["### Other findings on planted secrets", "",
                      f"Secret rules reported {len(item.tolerated)} line(s) of planted secrets that no case names."
                      " They fail nothing, since a planted secret sets off rules beyond its own.", "",
                      "| Rule | Lines |", "|---|---|"]
            lines += [f"| {escape.code(rule)} | {count} |" for rule, count in sorted(counts.items())]
            lines.append("")
        lines += ["### Rules with no case", ""]
        if item.uninventoried:
            tools = ", ".join(escape.text(tool) for tool in item.uninventoried)
            lines += [f"No inventory lists the rules of these tools yet: {tools}.", ""]
        for tool, (defective, clean) in item.gaps.items():
            lines.append(f"- {escape.text(tool)}: {len(defective)} rule(s) with no defective case, and {len(clean)}"
                         " with no clean case.")
            if tool in item.left_out:
                lines.append(f"  - The common set skipped the cases of {item.left_out[tool]} rule(s) of uncommon"
                             " providers.")
            for label, rules in (("These rules have no defective case:", defective),
                                 ("These rules have no clean case:", clean)):
                if rules:
                    lines.append(f"  - {label}")
                    lines += [f"    - {escape.code(rule)}" for rule in rules]
        lines.append("")
    return "\n".join(lines)


def _rule(item: Exemption) -> str:
    return escape.code(f"{item.tool}:{item.rule}")


def _where(item: Case | Hit) -> str:
    """Returns a case or a finding as its tool and rule, and its file and line, each a code span (#524)."""
    return f"{escape.code(f'{item.tool}:{item.rule}')} at {escape.code(f'{item.path}:{item.line}')}"


def _data(outcome: CorpusOutcome, case_set: str) -> dict:
    """Returns corpus.json."""
    def case(item: Case) -> dict:
        return {"tool": item.tool, "rule": item.rule, "path": item.path, "line": item.line}

    def hit(item: Hit) -> dict:
        return {"tool": item.tool, "rule": item.rule, "path": item.path, "line": item.line}

    return {
        "case_set": case_set,
        "exit_code": outcome.exit_code,
        "exempted": [{"tool": item.tool, "rule": item.rule, "version": item.version, "reason": item.reason}
                     for item in outcome.exempted],
        "lapsed": [{"tool": item.tool, "rule": item.rule, "version": item.version} for item in outcome.lapsed],
        "languages": [
            {
                "language": item.language,
                "cases": item.cases,
                "runners": item.runners,
                "missed": [case(entry) for entry in item.missed],
                "false": [hit(entry) for entry in item.false],
                "unexpected": [hit(entry) for entry in item.unexpected],
                "tolerated": [hit(entry) for entry in item.tolerated],
                "unchecked": [case(entry) for entry in item.unchecked],
                "gaps": {tool: {"defective": gaps[0], "clean": gaps[1]} for tool, gaps in item.gaps.items()},
                "uninventoried": item.uninventoried,
                "left_out": item.left_out,
            }
            for item in outcome.languages
        ],
    }
