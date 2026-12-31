# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6395b0ec-91b3-4912-b759-60afef6e4428
# Created: 2026

# COMPONENT: ForePassReportLanguageTests
# PURPOSE: Lints the prose of example reports against instructions/LANGUAGE.md, as decision D28 asks (#294).
# RELATES: [[ForePassRunWriter]] [[ForePassDiffReport]] [[ForePassToolsCheck]] [[ForePassLanguageCheck]]
# FLOW: pytest -> example runs of the code track, forepass diff, and forepass tools check -> scripts/check_language.py
# SECURITY: Writes only under pytest's temporary folder. The runs use fake tools, and no container starts.

"""A prose lint of the text that ForePass writes.

Decision D28 says that all text ForePass writes follows LANGUAGE.md, and that a
fixture prose-lint test over example reports enforces it. The examples here
take many branches of each report: findings, exclusions, a suppression, a
setting with no effect, a skipped runner, a comparison, and each list of
`forepass tools check`. Text that a tool or the target wrote stays in code
spans, which the lint skips, so only ForePass's own prose is checked.
"""

import ast
import datetime as dt
import html.parser
import importlib.util
import json
import re
import shutil
from pathlib import Path

import pytest

from forepass.core import configuration, container, process
from forepass.reports import diff_command, escape, html_report, run_writer
from forepass.tracks import code, tools_check, tools_reviewed
from tool_outputs import RoutingRunner, full_lock

_ROOT = Path(__file__).resolve().parents[3]
_SPEC = importlib.util.spec_from_file_location("check_language", _ROOT / "scripts" / "check_language.py")
_LANGUAGE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_LANGUAGE)

_TRUFFLEHOG = (
    '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/app/settings.py","line":3}}},'
    '"DetectorName":"AWS","Verified":true,"Raw":"AKIA","Redacted":"AKIA****"}'
)
_GITLEAKS = json.dumps([{
    "RuleID": "generic-api-key", "Description": "A generic API key.", "File": "/scan/app/client.py",
    "StartLine": 7, "EndLine": 7, "StartColumn": 1, "EndColumn": 20, "Match": "key = REDACTED", "Secret": "REDACTED",
    "Fingerprint": "app/client.py:generic-api-key:7",
}])
_TARGET_FILES = {
    "app/settings.py": "DEBUG = False\n",
    "app/client.py": "import os\n",
    "scripts/deploy.sh": "#!/bin/sh\necho deploy\n",
    "Dockerfile": "FROM python:3.12-slim\n",
    "db/schema.sql": "CREATE TABLE t (id int);\n",
    "web/package.json": '{"name": "web", "version": "1.0.0"}\n',
    "templates/page.html.j2": "<p>{{ name }}</p>\n",
    "generated/out.py": "X = 1\n",
    "docs/guide.md": "# Guide\n",
}


def _problems(path: Path) -> list[str]:
    return _LANGUAGE.check(str(path), None)


class _Text(html.parser.HTMLParser):
    """Collects the text of an HTML report, one paragraph for each block and each cell."""

    _BLOCKS = {"p", "li", "h1", "h2", "h3", "h4", "dt", "dd", "caption", "summary"}
    # A cell becomes a Markdown cell, which LANGUAGE.md's paragraph limit does not cover.
    _CELLS = {"td", "th"}

    def __init__(self) -> None:
        super().__init__()
        self.blocks: list[str] = []
        self._code = 0
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in self._BLOCKS:
            self.blocks.append("")
        if tag in self._CELLS:
            self.blocks.append("| ")
        if tag == "code":
            self._code += 1
            self.blocks.append(self.blocks.pop() + " `" if self.blocks else "`")
        if tag in ("style", "script"):
            self._skip += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "code":
            self._code -= 1
            self.blocks[-1] += "` "
        if tag in self._CELLS:
            self.blocks[-1] += " |"
        if tag in ("style", "script"):
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if self._skip or not self.blocks:
            return
        # A code span keeps no backtick of its own, so the lint sees one code span.
        self.blocks[-1] += data.replace("`", "'") if self._code else data.replace("\n", " ")


def _html_as_markdown(path: Path, out: Path) -> Path:
    parser = _Text()
    parser.feed(path.read_text(encoding="utf-8"))
    out.write_text("\n\n".join(" ".join(block.split()) for block in parser.blocks if block.strip()) + "\n",
                   encoding="utf-8")
    return out


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> tuple[code.CodeRunOutcome, code.CodeRunOutcome, Path]:
    root = tmp_path_factory.mktemp("language")
    target = root / "target"
    for name, text in _TARGET_FILES.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text(text, encoding="utf-8")
    (target / "forepass.toml").write_text(
        'exclude_paths = ["generated"]\nbudget = 5\n\n[[suppressions]]\nrule = "secret.aws"\n'
        'tool = "trufflehog"\npaths = ["app/settings.py"]\n', encoding="utf-8",
    )
    outcomes = []
    for second, overrides in ((1, {"trufflehog": _TRUFFLEHOG, "gitleaks/gitleaks": _GITLEAKS}),
                              (2, {"trufflehog": ""})):
        outcomes.append(code.run_code_track(
            target=str(target), output_root=str(root / "out"), command_runner=RoutingRunner(overrides),
            lock=full_lock(),
            clock=lambda s=second: dt.datetime(2026, 12, 31, 12, 0, s, tzinfo=dt.timezone.utc),
        ))
    return outcomes[0], outcomes[1], root


@pytest.mark.parametrize("name", ["summary.md", "agent-brief.md", "diff.md", "not-tested.md"])
def test_each_report_of_a_run_follows_the_language_rules(runs: tuple, name: str) -> None:
    first, second, _ = runs
    # The first run has no baseline, so only the second writes diff.md.
    for outcome in (second,) if name == "diff.md" else (first, second):
        path = outcome.layout.run_dir / name
        assert path.is_file(), path
        assert _problems(path) == [], path.read_text(encoding="utf-8")


def test_the_html_report_follows_the_language_rules(runs: tuple, tmp_path: Path) -> None:
    first, second, _ = runs
    for number, outcome in enumerate((first, second)):
        text = _html_as_markdown(outcome.layout.run_dir / "report.html", tmp_path / f"report-{number}.md")
        assert _problems(text) == [], text.read_text(encoding="utf-8")


def test_forepass_diff_follows_the_language_rules(runs: tuple, tmp_path: Path) -> None:
    first, second, _ = runs
    outcome = diff_command.run_diff(previous=str(first.layout.run_dir), current=str(second.layout.run_dir),
                                    out=str(tmp_path / "diff"))
    path = outcome.out_dir / "diff.md"
    assert _problems(path) == [], path.read_text(encoding="utf-8")


def test_forepass_diff_with_its_notes_follows_the_language_rules(runs: tuple, tmp_path: Path) -> None:
    # A current run with no run.json gives each note of what the comparison cannot prove.
    first, second, _ = runs
    current = tmp_path / "current"
    shutil.copytree(second.layout.run_dir, current)
    (current / "run.json").unlink()
    outcome = diff_command.run_diff(previous=str(first.layout.run_dir), current=str(current),
                                    out=str(tmp_path / "diff"))
    path = outcome.out_dir / "diff.md"
    text = path.read_text(encoding="utf-8")
    assert "did not record its suppressed findings" in text
    assert _problems(path) == [], text


def test_the_report_of_forepass_tools_check_follows_the_language_rules(tmp_path: Path) -> None:
    detail = ("CVE-2026-1: A path traversal. Severity not given. From osv. It is fixed in 1.1. ForePass could not read"
              " CISA's catalog of exploited vulnerabilities.")
    advisory = tools_check.Item(kind="advisory", subject="example-lib 1.0", detail=detail, parts=("example-lib",),
                                ids=("GHSA-aaaa-bbbb-cccc", "CVE-2026-1"), fixed="1.1")
    watch = tools_check.Item(kind="repository-inactive", subject="example-tool", detail="No commit in 400 days.")
    review = tools_reviewed.Review(parts=("example-lib",), version="1.0", advisory="CVE-2026-1",
                                   reason="ForePass never calls the affected function.",
                                   reviewed=dt.date(2026, 12, 30), review_by=dt.date(2027, 1, 30))
    outcome = tools_check.Outcome(
        items=[advisory], listed=[watch], reviewed=[(advisory, review)],
        unchecked=[tools_check.Unchecked(subject="example-tool", source="osv", reason="OSV did not answer")],
        uncovered=[tools_check.Unchecked(subject="example image", source="nvd", reason="the record names no CPE")],
        checked={"osv": 3, "ghsa": 2},
    )
    outcome.report = tools_check._report(outcome, ("osv", "ghsa"), stopped=False)
    tools_check._finish(outcome, str(tmp_path / "out"))
    path = tmp_path / "out" / tools_check.REPORT_NAME
    assert _problems(path) == [], path.read_text(encoding="utf-8")


class _Answers:
    """Answers each command with the same output, such as the labels of an image."""

    def __init__(self, stdout: str) -> None:
        self.stdout = stdout

    def run(self, args: list[str], *, timeout: float | None = None) -> process.CommandResult:
        return process.CommandResult(exit_code=0, stdout=self.stdout, stderr="")


class _Missing:
    """Answers each command as if its image were not on the machine."""

    def run(self, args: list[str], *, timeout: float | None = None) -> process.CommandResult:
        raise container.ImageMissingError("The image of gitleaks is not on this machine, and a scan never pulls one.")


def _messages_lint(tmp_path: Path, messages: list[str]) -> list[str]:
    # Each message is a list item, as not-tested.md writes it, so a long message splits into paragraphs.
    path = tmp_path / "messages.md"
    lines = [line for message in messages for line in [*run_writer._item("tool", message), ""]]
    path.write_text("\n".join(lines), encoding="utf-8")
    return _problems(path)


def test_the_runner_messages_that_no_example_run_reaches_follow_the_language_rules(tmp_path: Path) -> None:
    # A runner's message lands in summary.md and not-tested.md. These branches need a real build, a real fuzz run,
    # or a broken git, so each message is built here as its runner builds it.
    from forepass.runners import scan_scope
    from forepass.runners.code_security import dependency_check, jazzer, java_build, pit

    built = java_build.JavaModule(folder="core", classes=tmp_path, classpath=(), sources=("src/main/java",))
    failed = java_build.JavaModule(folder="web", classes=None, classpath=(), sources=("src/main/java",),
                                   reason="javac reported an error")
    build = java_build._own_result("forepass/java-build:1", ["pom.xml"], [built, failed], [], tmp_path,
                                   ["release", "it"], dropped=2, gradle_builds=1)
    stopped = jazzer.TestRun(test=jazzer.FuzzTest(module="core", class_name="demo.ParserFuzzTest", method="parse"),
                             stopped_early="timeout")
    fuzz = jazzer._summary([stopped], [], 0, [], {}, {}, pit.Slice(), 60.0)
    stale = []
    for labels in ("null", '{"org.forepass.build-context": "' + "0" * 64 + '"}'):
        guard = container.ImageGuard(_Answers(labels))
        with pytest.raises(container.ImageStaleError) as raised:
            guard.check_build("docker", "forepass/pmd:7.30.0-jdk25")
        stale.append(str(raised.value))
    target = tmp_path / "target"
    target.mkdir()
    scope = scan_scope.resolve(target, config=configuration.Configuration(raw={"exclude_patterns": ["*.log"]}),
                               lock=full_lock(), command_runner=_Missing())
    assert "git could not run" in scope.message and "git could not run" in scope.pattern_message
    messages = [
        scope.message,
        scope.pattern_message,
        build.message,
        fuzz,
        dependency_check._summary(dependency_check.Prepared(), [], version="13.1.0"),
        *stale,
    ]
    assert _messages_lint(tmp_path, messages) == [], messages
    page = tmp_path / "messages.html"
    page.write_text("".join(f"<ul><li>{html_report._message(message)}</li></ul>" for message in messages),
                    encoding="utf-8")
    assert _problems(_html_as_markdown(page, tmp_path / "messages-html.md")) == [], messages


def test_a_long_message_splits_into_paragraphs_and_keeps_each_character() -> None:
    quote = chr(0x201D)
    message = f"One. Two. Three. Four. Five. Six said {quote}seven.{quote} Eight! Nine?"
    parts = escape.paragraphs(message)
    assert parts == ["One. Two. Three. Four. Five. Six said " + quote + "seven." + quote, "Eight! Nine?"]
    assert " ".join(parts) == message
    assert escape.paragraphs("A path such as a.b stays whole.") == ["A path such as a.b stays whole."]


# A string with one of these is a shell script, a regular expression, markup, or a list of media types, not prose.
_CODE = re.compile(r"[$<>\\^|=;+{}]|\(\?|^\s*-")


def _strings(tree: ast.AST) -> list[tuple[int, str]]:
    """Returns each string of a module but its docstrings, with "X" for each value of an f-string.

    Python joins adjacent literals into one string, so a message written over several lines is one string here.
    """
    docs = {
        id(node.body[0].value) for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)
    }
    inner = {id(part) for node in ast.walk(tree) if isinstance(node, ast.JoinedStr) for part in node.values}
    found = []
    for node in ast.walk(tree):
        if id(node) in inner:
            continue
        if isinstance(node, ast.JoinedStr):
            found.append((node.lineno, "".join(
                part.value if isinstance(part, ast.Constant) else "X" for part in node.values)))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            found.append((node.lineno, node.value))
    return found


def test_no_string_of_forepass_breaks_a_word_rule_or_holds_a_long_sentence() -> None:
    # The example runs reach only some branches. Each message, in any branch, is a string of the source, so this
    # scan covers the word rules of LANGUAGE.md for each one. A value counts as one word, so a sentence that is
    # long here is long in each message. A message that a runner builds from several strings needs a run.
    package = _ROOT / "src" / "tool" / "forepass"
    rules = (("a contraction", _LANGUAGE._CONTRACTION), ("an em dash", re.compile(chr(0x2014))),
             ("a Latin abbreviation", _LANGUAGE._LATIN))
    problems = []
    for path in sorted(package.rglob("*.py")):
        for line, text in _strings(ast.parse(path.read_text(encoding="utf-8"))):
            prose = _LANGUAGE._prose(text)
            where = f"{path.relative_to(_ROOT)}:{line}"
            problems += [f"{where}: {name}" for name, pattern in rules if pattern.search(prose)]
            if _PROSE_SEMICOLON.search(prose) and not _SHELL.search(text):
                problems.append(f"{where}: a semicolon: {text}")
            if not _CODE.search(text) and "\n" not in text.strip():
                for sentence in _LANGUAGE._SENTENCE_END.split(prose):
                    words = len(re.findall(r"[\w'-]+", sentence))
                    if words > _LANGUAGE.MAX_WORDS:
                        problems.append(f"{where}: a sentence of {words} words: {sentence}")
            for match in _LANGUAGE._PHRASAL.finditer(prose):
                verb = match.group(1).lower()
                if (_LANGUAGE._STEMS.get(verb, verb), match.group(2).lower()) in _LANGUAGE._PHRASAL_PAIRS:
                    problems.append(f"{where}: a phrasal verb: {match.group(0)}")
    assert problems == []


# A semicolon between words, as prose writes it. A shell script has one of the marks or words of _SHELL as well.
_PROSE_SEMICOLON = re.compile(r"; +[A-Za-z]")
_SHELL = re.compile(r"[$=&|<>{}\\]|\b(?:cd|set|mkdir|echo|exit|do|done|then|fi|true|tar|cp)\b")


# The joins that build a shell script, where a semicolon ends a command. Each other join writes prose.
_SCRIPT_JOINS = {("java_build.py", "_maven"), ("jazzer.py", "_replay")}


def test_no_message_joins_its_items_with_a_semicolon() -> None:
    # LANGUAGE.md allows no semicolon, and a list of items in a message is a set of sentences (prose.sentences).
    package = _ROOT / "src" / "tool" / "forepass"
    found = []
    for path in sorted(package.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(function):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"
                        and isinstance(node.func.value, ast.Constant) and ";" in str(node.func.value.value)
                        and (path.name, function.name) not in _SCRIPT_JOINS):
                    found.append(f"{path.relative_to(_ROOT)}:{node.lineno} in {function.name}")
    assert found == []


@pytest.mark.parametrize("text", ["turn a check off", "leave a path out", "turns the engine off", "set it up"])
def test_the_checker_finds_a_phrasal_verb_with_its_object_inside(text: str) -> None:
    assert _LANGUAGE._PHRASAL.search(text) is not None
