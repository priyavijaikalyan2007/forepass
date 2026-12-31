# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9e65e42e-8556-485e-ad30-ebfb60b1b52a
# Created: 2026

# COMPONENT: ForePassRunnerOutputTests
# PURPOSE: Checks each runner of the code track against output that it cannot read and a process that fails. An
#   unreadable or empty answer never counts as a clean check (#503), and no text of a failed tool reaches a file of
#   the run (#513). Rows 0004.1 and 0004.3 of review/README.md.
# RELATES: [[ForePassRunnerBase]] [[ForePassCodeTrack]]

import datetime as dt
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, container, output_layout, process
from forepass.runners import base
from forepass.runners.code_security import java_build
from forepass.runners.code_security.archunit import ArchUnitRunner
from forepass.runners.code_security.errorprone import ErrorProneRunner
from forepass.runners.code_security.infer import InferRunner
from forepass.runners.code_security.jdeps import JdepsRunner
from forepass.runners.code_security.pmd import PmdRunner
from forepass.runners.code_security.spotbugs import SpotBugsRunner
from forepass.tracks import code
from tool_outputs import built_labels, full_lock

# The runners that read the target's own files, or a report that the target holds, and start no tool. Each reason
# says why the cases do not apply.
_NO_TOOL = {
    "cloud-run": "reads Cloud Run service files itself",
    "dependabot-coverage": "reads the Dependabot file itself",
    "forepass": "reads suppression comments itself",
    "freemarker-template": "reads FreeMarker templates itself",
    "jacoco": "reads JaCoCo reports that the target holds",
    "java-properties": "reads properties files itself",
    "java-services": "reads services files and Java sources itself",
    "keycloak-version": "reads Maven files and Dockerfiles itself",
    "maven-build": "reads Maven files itself",
    "velocity-template": "reads Velocity templates itself",
}
# The runners that these cases do not reach without the network grants, with the reason. The cases with the grants
# reach java-build, dotnet, osv-scanner, and dependency-check. The test of the tools that read class files, at the end
# of this file, gives each of the others a compiled module. Each one's own tests cover a failed tool and its output.
_NOT_REACHED = {
    "archunit": "reads class files, so it needs a Java build",
    "errorprone": "runs inside javac, so it needs a Java build",
    "infer": "captures javac calls, so it needs a Java build",
    "java-build": "needs the network grant maven or gradle",
    "jdeps": "reads class files, so it needs a Java build",
    "spotbugs": "reads class files, so it needs a Java build",
    "dependency-check": "needs the network grant nvd",
    "dotnet": "needs a .NET project and the network grant dotnet",
    "osv-scanner": "needs the network grant osv",
}
# The runners whose tool writes nothing when it finds nothing, so empty output is a clean answer.
_EMPTY_IS_CLEAN = {"trufflehog": "writes one JSON line for each finding, and none when it finds none"}
_MARKER = "PRIVATE-MARKER-7731"


def _target(root: Path) -> Path:
    """Writes a target with input for each runner."""
    files = {
        "a.py": "import os\nos.system(input())\n",
        "b.js": "eval(x)\n",
        "c.sh": "#!/bin/sh\necho $1\n",
        "Dockerfile": "FROM scratch\n",
        "compose.yaml": "services:\n  web:\n    image: nginx\n",
        ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo\n",
        "order.txt": "q.sql\n",
        "q.sql": "CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN 1; END $$;\n",
        "templates/t.j2": "{{ x }}\n",
        "templates/t.njk": "{{ x }}\n",
        "templates/t.html": "{% if x %}<p>{{ x }}</p>{% endif %}\n",
        "templates/t.ftl": "${x}\n",
        "templates/t.vm": "$x\n",
        "pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>d</groupId><artifactId>a</artifactId>"
                   "<version>1</version></project>\n",
        "src/main/java/d/A.java": "package d;\npublic class A { }\n",
        "app/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>'
                          "</PropertyGroup></Project>\n",
        "package-lock.json": '{"name": "x", "lockfileVersion": 3, "packages": {}}\n',
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


class _Answer:
    """Answers each tool command with one fixed result, and the scope's git commands with nothing."""

    def __init__(self, exit_code: int, stdout: str, stderr: str = "") -> None:
        self.result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        if any("git " in arg or "ls-files" in arg for arg in args):
            return process.CommandResult(exit_code=0, stdout="", stderr="")
        if args and args[0] in ("docker", "podman") and len(args) > 1 and args[1] == "image":
            # An image inspection, such as plpgsql_check's, finds the image, built from its current folder (#520).
            if "{{json .Config.Labels}}" in args:
                return process.CommandResult(exit_code=0, stdout=built_labels(str(args[-1])), stderr="")
            return process.CommandResult(exit_code=0, stdout="sha256:" + "a" * 64, stderr="")
        return self.result


# The network grants that let the runners that need the network reach their tool.
_GRANTS = {"network": {"maven": "resolve", "dotnet": "restore", "osv": "download", "nvd": "download"}}


def _run(root: Path, answer: _Answer, granted: bool = False) -> code.CodeRunOutcome:
    raw: dict = {"sql_schema_order": "order.txt", "infer": True, **(_GRANTS if granted else {})}
    config = configuration.Configuration(raw=raw)
    return code.run_code_track(target=str(_target(root)), command_runner=answer, lock=full_lock(), config=config,
                               clock=lambda: dt.datetime(2026, 12, 29, 10, 0, 0, tzinfo=dt.timezone.utc))


@pytest.mark.parametrize("granted", [False, True])
@pytest.mark.parametrize(("label", "stdout"), [("a broken document", "{"), ("no output", "")])
def test_output_that_a_runner_cannot_read_is_never_a_clean_check(
    tmp_path: Path, label: str, stdout: str, granted: bool
) -> None:
    outcome = _run(tmp_path, _Answer(0, stdout), granted=granted)
    clean = [result.tool_id for result in outcome.results
             if result.tool_id not in _NO_TOOL and not base.incomplete(result)
             and not result.optional and not result.no_input
             and not (stdout == "" and result.tool_id in _EMPTY_IS_CLEAN)]
    assert clean == [], f"{label} counted as a clean check"
    assert outcome.exit_code == code.EXIT_INCOMPLETE


def test_no_text_of_a_failed_tool_reaches_a_file_of_the_run(tmp_path: Path) -> None:
    outcome = _run(tmp_path, _Answer(2, f"out {_MARKER}", f"err {_MARKER}"))
    # Each runner of the track either started its tool here or is exempt with a reason.
    reached = {result.tool_id for result in outcome.results if result.status is not base.RunnerStatus.SKIPPED}
    assert {result.tool_id for result in outcome.results} - reached - set(_NO_TOOL) - set(_NOT_REACHED) == set()
    assert reached & set(_NOT_REACHED) == set()
    _assert_no_marker(outcome)


def test_with_the_network_grants_no_text_of_a_failed_tool_reaches_a_file_either(tmp_path: Path) -> None:
    outcome = _run(tmp_path, _Answer(2, f"out {_MARKER}", f"err {_MARKER}"), granted=True)
    # Each runner that the grants turn on now runs, or skips for a reason that is no choice of the user's.
    reached = {result.tool_id for result in outcome.results if not (result.optional or result.no_input)}
    assert {"java-build", "dotnet", "osv-scanner", "dependency-check"} <= reached
    _assert_no_marker(outcome)


def _assert_no_marker(outcome: code.CodeRunOutcome) -> None:
    leaks = sorted(path.relative_to(outcome.layout.run_dir).as_posix() for path in outcome.layout.run_dir.rglob("*")
                   if path.is_file() and _MARKER in path.read_text(encoding="utf-8", errors="replace"))
    assert leaks == []
    assert all(_MARKER not in result.message for result in outcome.results)


# The forms in which a runner may read a tool's standard error: a fixed marker, a pattern that captures only a plain
# name or a path that the runner checks, or a pass-through of the whole result (#513). A new form needs a review.
_STDERR_FORMS = [
    re.compile(r"\b_?image_(is_)?missing\((result|fetched|resolve)\.stderr\)"),
    re.compile(r"\bbase\.image_missing\(result\.stderr\)"),
    re.compile(r'"no such image" in result\.stderr\.lower\(\) or "unable to find image" in result\.stderr\.lower\(\)'),
    re.compile(r"_NO_EMULATION_MARKER in result\.stderr\.lower\(\)"),
    re.compile(r"_NO_INDEX_MARKER in result\.stderr"),
    re.compile(r"_rejected_rules\(result\.stderr, extra\)"),
    re.compile(r"_failed_databases\((result|fetched)\.stderr\)"),
    re.compile(r"_(UNPARSED|ANALYSIS_FAILED)\.finditer\(result\.std(err|out \+ result\.stderr)\)"),
    re.compile(r"^for line in result\.stderr:$"),
    re.compile(r"\[line for line in result\.stderr if not _WARNING\.search\(line\) and line\.strip\(\)\]"),
    re.compile(r"process\.CommandResult\(\w+\.exit_code, \w+\.stdout, \w+\.stderr\)"),
    # The corpus reads one count of bytes from TruffleHog's log, and nothing of the text reaches a report.
    re.compile(r"^scanned = scanned_bytes\(result\.stderr\)$"),
]


def test_a_runner_reads_standard_error_only_in_a_reviewed_form() -> None:
    root = Path(__file__).resolve().parents[1] / "forepass"
    unreviewed = [
        f"{path.relative_to(root)}:{number}: {line.strip()}"
        for folder in ("runners", "tracks")
        for path in sorted((root / folder).rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if ".stderr" in line and not line.strip().startswith("#")
        and not any(form.search(line.strip()) for form in _STDERR_FORMS)
    ]
    assert unreviewed == []


class _BuiltStage:
    """Stands in for a Java build that compiled one module, so the tools that read class files start their tool."""

    def __init__(self, workdir: Path) -> None:
        classes = workdir / "src" / "a" / "target" / "classes"
        (classes / "p").mkdir(parents=True)
        (classes / "p" / "A.class").write_bytes(b"\xca\xfe\xba\xbe")
        source = workdir / "src" / "a" / "src" / "main" / "java" / "p" / "A.java"
        source.parent.mkdir(parents=True)
        source.write_text("package p;\nclass A {}\n", encoding="utf-8")
        record = ("-d", "/work/src/a/target/classes", "-source", "17", "-target", "17",
                  "/work/src/a/src/main/java/p/A.java")
        module = java_build.JavaModule(folder="a", classes=classes, sources=("a/src/main/java",), release="17",
                                       javac=(record,))
        self.build = java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="built",
                                          modules=(module,), workdir=workdir)

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self.build


_CLASS_FILE_RUNNERS = (ArchUnitRunner, ErrorProneRunner, InferRunner, JdepsRunner, PmdRunner, SpotBugsRunner)
_ARCHITECTURE = {"layers": ["web", "data"], "components": [{"name": "web", "java": ["p.web.."]},
                                                            {"name": "data", "java": ["p.data.."]}]}


@pytest.mark.parametrize("runner_class", _CLASS_FILE_RUNNERS, ids=lambda item: item.__name__)
def test_a_tool_that_reads_class_files_copies_none_of_its_text(tmp_path: Path, runner_class: type) -> None:
    # These runners need a Java build, so the track cases do not reach them. Each starts its tool here (#513).
    target = tmp_path / "target"
    (target / "a" / "src" / "main" / "java" / "p").mkdir(parents=True)
    (target / "a" / "src" / "main" / "java" / "p" / "A.java").write_text("package p;\nclass A {}\n", encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout)
    config = configuration.Configuration(raw={"architecture": _ARCHITECTURE, "infer": True})
    answer = _Answer(2, f"out {_MARKER}", f"err {_MARKER}")
    result = runner_class(full_lock(), config, answer, build=_BuiltStage(tmp_path / "work")).run(context)
    assert result.status is base.RunnerStatus.FAILED, result.message
    assert _MARKER not in result.message


@pytest.mark.parametrize("stdout", ["{", ""], ids=["broken", "empty"])
@pytest.mark.parametrize("runner_class", _CLASS_FILE_RUNNERS, ids=lambda item: item.__name__)
def test_a_tool_that_reads_class_files_and_writes_nothing_readable_did_not_check(
    tmp_path: Path, runner_class: type, stdout: str
) -> None:
    target = tmp_path / "target"
    (target / "a" / "src" / "main" / "java" / "p").mkdir(parents=True)
    (target / "a" / "src" / "main" / "java" / "p" / "A.java").write_text("package p;\nclass A {}\n", encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout)
    config = configuration.Configuration(raw={"architecture": _ARCHITECTURE, "infer": True})
    result = runner_class(full_lock(), config, _Answer(0, stdout), build=_BuiltStage(tmp_path / "work")).run(context)
    assert base.incomplete(result), result.message


class _NoImages(_Answer):
    """Answers as a machine where no image is, and records each command."""

    def __init__(self) -> None:
        super().__init__(0, "{")
        self.calls: list[list[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        if list(args[1:3]) == ["image", "inspect"]:
            return process.CommandResult(exit_code=1, stdout="", stderr="Error: No such image")
        return super().run(args, timeout=timeout)


_REPOSITORY = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("granted", [False, True])
def test_a_missing_image_starts_no_container_and_names_how_to_get_it(tmp_path: Path, granted: bool) -> None:
    # A scan never pulls an image, so a runner whose image is not on the machine does not run (#512).
    answer = _NoImages()
    outcome = _run(tmp_path, answer, granted=granted)
    assert [call for call in answer.calls if container.image_of(call)] == []
    stopped = [result for result in outcome.results
               if result.tool_id not in _NO_TOOL and not result.no_input and not result.optional]
    assert stopped, "no runner had input"
    if granted:
        # With the grants each runner that starts a tool has input, so none of them may call the missing image a
        # target with nothing to check, or a setting's choice.
        expected = {result.tool_id for result in outcome.results} - set(_NO_TOOL)
        assert {result.tool_id for result in stopped} == expected
    build = next(result for result in outcome.results if result.tool_id == "java-build")
    for result in stopped:
        assert base.incomplete(result), result.tool_id
        # A tool that reads the Java build points to it, and the build names the command that builds its image.
        names_how = " pull " in result.message or "build.sh" in result.message
        reads_the_build = "no Java build ran" in result.message and "build.sh" in build.message
        assert names_how or reads_the_build, (result.tool_id, result.message)
        for script in re.findall(r"containers/[\w.-]+/build\.sh", result.message):
            assert (_REPOSITORY / script).is_file(), (result.tool_id, script)
    assert outcome.exit_code == code.EXIT_INCOMPLETE
    # A runner that starts no tool still completes, such as the suppression comment check, which reads the build's
    # folders only to know where the Error Prone pass ran.
    own = [result.tool_id for result in outcome.results if result.tool_id in _NO_TOOL and base.incomplete(result)]
    assert own == []


@pytest.mark.parametrize(("stderr", "missing"), [
    ("Unable to find image 'forepass/x:1' locally", True),
    ("Error: No such image: forepass/x:1", True),
    ("Error: forepass/x:1: image not known", True),
    ("manifest unknown", True),
    ("Error: permission denied", False),
    ("", False),
])
def test_one_reading_tells_a_missing_image_from_any_other_failure(stderr: str, missing: bool) -> None:
    assert base.image_missing(stderr) is missing
