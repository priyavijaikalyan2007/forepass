# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 3376bee5-1bad-4825-bb56-645398a43ddd
# Created: 2026

# COMPONENT: ForePassScanScopeTests
# PURPOSE: Verifies the scan scope: exclude_paths, the ignored-file check, the masks, and the finding filter.
# RELATES: [[ForePassScanScope]] [[ForePassCodeTrack]] [[ForePassConfiguration]]
# FLOW: pytest -> scan_scope.resolve / ScanScope / runners / run_code_track -> scope applied

"""Tests for the scan scope.

The scope leaves out the prefixes of the setting `exclude_paths` and the files
that git ignores. Each container runner hides an excluded folder from its tool,
and the code track drops each finding in the scope's exclusions.
"""

import datetime as dt
import json
import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.core.errors import ForePassError
from forepass.runners import base, scan_scope, suppression_comments
from forepass.runners.code_security import bandit, dotnet, eslint, opengrep
from forepass.runners.scan_scope import ScanScope
from forepass.runners.secrets import detect_secrets, gitleaks, trufflehog
from forepass.tracks import code
from tool_outputs import RoutingRunner, full_lock

_REPO_ROOT = Path(__file__).resolve().parents[3]
_LOCK = tool_lock.load(_REPO_ROOT / "tools.lock")


class _Recorder:
    """A fake command runner that records each command and returns one output."""

    def __init__(self, stdout: str = "", stderr: str = "", exit_code: int = 0) -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self.calls: list[list[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        return self._result


def _config(**raw: object) -> configuration.Configuration:
    return configuration.Configuration(raw=raw)


# The setting exclude_paths.


def test_exclude_paths_are_target_relative_prefixes() -> None:
    config = _config(exclude_paths=["generated/", "./docs/old", "vendor.js"])
    assert config.exclude_paths() == ("generated", "docs/old", "vendor.js")


@pytest.mark.parametrize("entry", ["/etc", "../outside", "a/../../b", "", ".", "a//b", "C:\\temp"])
def test_an_exclude_path_outside_the_target_is_refused(entry: str) -> None:
    with pytest.raises(ForePassError, match="not a path inside the target"):
        _config(exclude_paths=[entry]).exclude_paths()


def test_a_glob_in_exclude_paths_is_refused() -> None:
    with pytest.raises(ForePassError, match="is a glob"):
        _config(exclude_paths=["*.gen.py"]).exclude_paths()


def test_scan_ignored_files_is_false_by_default_and_must_be_a_boolean() -> None:
    assert _config().scan_ignored_files() is False
    assert _config(scan_ignored_files=True).scan_ignored_files() is True
    with pytest.raises(ForePassError, match="true or false"):
        _config(scan_ignored_files="yes").scan_ignored_files()


def test_scan_ignored_files_may_not_be_set_in_a_folder_file() -> None:
    with pytest.raises(ForePassError):
        configuration.merge_layers([(configuration.Layer.FOLDER, {"scan_ignored_files": True})])


# The scope.


def test_a_prefix_covers_its_folder_and_never_a_sibling() -> None:
    scope = ScanScope(exclude_paths=("generated",), ignored_paths=(".env",))
    assert scope.excludes("generated/a.py")
    assert scope.excludes("generated")
    assert scope.excludes(".env")
    assert not scope.excludes("generated2/a.py")
    assert not scope.excludes("src/generated/a.py")
    assert not scope.excludes(".env.example")


def test_the_filter_drops_each_result_out_of_the_scope() -> None:
    def result(uri: str) -> dict:
        return {"ruleId": "r", "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]}

    log = {"runs": [{"tool": {}, "results": [result("generated/a.py"), result("src/a.py"), result(".env")]}]}
    filtered, dropped = ScanScope(exclude_paths=("generated",), ignored_paths=(".env",)).filter_sarif(log)
    assert dropped == 2
    assert [scan_scope.uri_of(item) for item in filtered["runs"][0]["results"]] == ["src/a.py"]


def test_an_empty_scope_keeps_the_log_as_it_is() -> None:
    log = {"runs": [{"results": [{"ruleId": "r"}]}]}
    assert ScanScope().filter_sarif(log) == (log, 0)


def test_masks_cover_real_folders_and_files_and_the_outermost_once(tmp_path: Path) -> None:
    for folder in ("generated/deep", "local", "a:b"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / "file.txt").write_text("x", encoding="utf-8")
    (tmp_path / "link").symlink_to(tmp_path / "local")
    (tmp_path / "local" / ".env").write_text("x", encoding="utf-8")
    empty, empty_file = tmp_path / "empty", tmp_path / "empty-file"
    scope = ScanScope(
        exclude_paths=("generated", "file.txt", "link", "missing", "a:b"),
        ignored_paths=("generated/deep", "local", "local/.env"),
    )
    mounts = scope.mask_mounts(tmp_path, "/scan", empty, empty_file)
    assert [(mount.target, mount.read_only, mount.source) for mount in mounts] == [
        ("/scan/file.txt", True, empty_file),
        ("/scan/generated", True, empty),
        ("/scan/local", True, empty),
    ]


# The ignored-file check.


def test_the_ignored_files_come_from_git_in_a_sandboxed_container(tmp_path: Path) -> None:
    recorder = _Recorder(stdout=".env\0local/\0sub/secret.txt\0")
    scope = scan_scope.resolve(tmp_path, config=_config(), lock=_LOCK, command_runner=recorder)
    assert scope.ignored_state == scan_scope.IGNORED_SKIPPED
    assert scope.ignored_paths == (".env", "local", "sub/secret.txt")
    assert "3 path(s) that git marks as ignored" in scope.message
    (argv,) = recorder.calls
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--entrypoint") + 1] == "sh"
    assert "--read-only" in argv
    assert f"{tmp_path.resolve()}:/scan:ro" in argv
    assert _LOCK.get("gitleaks").source in argv
    script = argv[-1]
    assert "core.fsmonitor=false" in script and "--exclude-standard" in script


def test_a_listed_path_that_leaves_the_target_is_ignored(tmp_path: Path) -> None:
    recorder = _Recorder(stdout="/etc/passwd\0../up\0ok.log\0")
    scope = scan_scope.resolve(tmp_path, config=_config(), lock=_LOCK, command_runner=recorder)
    assert scope.ignored_paths == ("ok.log",)


def test_a_folder_without_a_git_index_reads_the_gitignore_files(tmp_path: Path) -> None:
    recorder = _Recorder(stdout="a.log\0", stderr="forepass: no git index\n")
    scope = scan_scope.resolve(tmp_path, config=_config(), lock=_LOCK, command_runner=recorder)
    assert "1 path(s) that the .gitignore files mark as ignored" in scope.message


def test_the_setting_scans_the_ignored_files_without_running_git(tmp_path: Path) -> None:
    recorder = _Recorder()
    scope = scan_scope.resolve(tmp_path, config=_config(scan_ignored_files=True), lock=_LOCK, command_runner=recorder)
    assert recorder.calls == []
    assert scope.ignored_state == scan_scope.IGNORED_SCANNED
    assert scope.ignored_paths == ()


def test_a_git_failure_scans_the_ignored_files_and_says_why(tmp_path: Path) -> None:
    recorder = _Recorder(stderr="fatal: boom", exit_code=128)
    scope = scan_scope.resolve(tmp_path, config=_config(), lock=_LOCK, command_runner=recorder)
    assert scope.ignored_state == scan_scope.IGNORED_UNKNOWN
    assert scope.ignored_paths == ()
    assert "fatal: boom" not in scope.message and "exited with status 128" in scope.message


def test_without_the_git_image_the_ignored_files_are_scanned(tmp_path: Path) -> None:
    lock = tool_lock.loads('[tools.trufflehog]\nversion = "1"\ndigest = "d"\nlicense_class = "A"\nsource = "s"\n')
    scope = scan_scope.resolve(tmp_path, config=_config(), lock=lock, command_runner=_Recorder())
    assert scope.ignored_state == scan_scope.IGNORED_UNKNOWN


def _worktree(tmp_path: Path, gitdir_line: str) -> Path:
    # A main repository with one linked worktree, as git lays them out.
    linked = tmp_path / "main" / ".git" / "worktrees" / "wt"
    linked.mkdir(parents=True)
    (tmp_path / "main" / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (linked / "HEAD").write_text("ref: refs/heads/wt\n", encoding="utf-8")
    (linked / "commondir").write_text("../..\n", encoding="utf-8")
    worktree = tmp_path / "wt"
    worktree.mkdir()
    (worktree / ".git").write_text(gitdir_line + "\n", encoding="utf-8")
    return worktree


def test_a_worktree_mounts_its_common_git_folder_where_its_git_file_points(tmp_path: Path) -> None:
    common = tmp_path / "main" / ".git"
    worktree = _worktree(tmp_path, f"gitdir: {common}/worktrees/wt")
    recorder = _Recorder()
    scan_scope.resolve(worktree, config=_config(), lock=_LOCK, command_runner=recorder)
    (argv,) = recorder.calls
    assert f"{common.resolve()}:{common}:ro" in argv


def test_a_relative_git_file_mounts_beside_the_scan_mount(tmp_path: Path) -> None:
    worktree = _worktree(tmp_path, "gitdir: ../main/.git/worktrees/wt")
    recorder = _Recorder()
    scan_scope.resolve(worktree, config=_config(), lock=_LOCK, command_runner=recorder)
    (argv,) = recorder.calls
    assert f"{(tmp_path / 'main' / '.git').resolve()}:/main/.git:ro" in argv


@pytest.mark.parametrize("line", ["gitdir: /usr/lib/x", "gitdir: /nowhere/at/all", "not a git file"])
def test_a_git_file_that_names_no_usable_folder_mounts_nothing(tmp_path: Path, line: str) -> None:
    worktree = tmp_path / "wt"
    worktree.mkdir()
    (worktree / ".git").write_text(line + "\n", encoding="utf-8")
    recorder = _Recorder()
    scan_scope.resolve(worktree, config=_config(), lock=_LOCK, command_runner=recorder)
    (argv,) = recorder.calls
    assert [part for part in argv if part.endswith(":ro")] == [f"{worktree.resolve()}:/scan:ro"]


@pytest.mark.parametrize(
    ("path", "allowed"),
    [("/Users/me/repo/.git", True), ("/main/.git", True), ("/usr/lib", False), ("/scan/x", False),
     ("/etc", False), ("/", False), ("relative", False), ("/a:b", False)],
)
def test_a_system_path_is_never_a_mount_point(path: str, allowed: bool) -> None:
    assert scan_scope._mountable(path) is allowed


# The runners.


def _context(tmp_path: Path, scope: ScanScope) -> base.RunnerContext:
    target = tmp_path / "target"
    (target / "generated").mkdir(parents=True)
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    (target / "app.js").write_text("let x = 1;\n", encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, scope=scope)


_CONTAINER_RUNNERS = [
    trufflehog.TruffleHogRunner,
    gitleaks.GitleaksRunner,
    detect_secrets.DetectSecretsRunner,
    bandit.BanditRunner,
    eslint.EslintRunner,
    lambda **kwargs: opengrep.OpengrepRunner(**kwargs, rules_dir=_REPO_ROOT / "rules" / "opengrep"),
]


@pytest.mark.parametrize("make_runner", _CONTAINER_RUNNERS)
def test_each_container_runner_hides_an_excluded_folder_from_its_tool(tmp_path: Path, make_runner) -> None:
    recorder = _Recorder()
    context = _context(tmp_path, ScanScope(exclude_paths=("generated",)))
    make_runner(lock=_LOCK, config=_config(), command_runner=recorder).run(context)
    (argv,) = recorder.calls
    empty = context.layout.run_dir / "scan-inputs" / "empty"
    assert f"{empty}:/scan/generated:ro" in argv
    assert empty.is_dir() and not any(empty.iterdir())


@pytest.mark.parametrize("make_runner", _CONTAINER_RUNNERS)
def test_an_empty_scope_adds_no_mount(tmp_path: Path, make_runner) -> None:
    recorder = _Recorder()
    make_runner(lock=_LOCK, config=_config(), command_runner=recorder).run(_context(tmp_path, ScanScope()))
    (argv,) = recorder.calls
    assert not any(":/scan/" in part for part in argv)


def test_opengrep_uses_the_forepass_exclusions_instead_of_its_own(tmp_path: Path) -> None:
    recorder = _Recorder()
    runner = opengrep.OpengrepRunner(
        lock=_LOCK, config=_config(), command_runner=recorder, rules_dir=_REPO_ROOT / "rules" / "opengrep"
    )
    runner.run(_context(tmp_path, ScanScope()))
    (argv,) = recorder.calls
    assert "--x-ignore-semgrepignore-files" in argv
    assert "--exclude=node_modules/" in argv
    assert "--exclude=bin/" in argv
    assert "--exclude=*.min.js" in argv
    assert "--exclude=package-lock.json" in argv


def test_the_comment_finder_skips_a_path_out_of_the_scope(tmp_path: Path) -> None:
    context = _context(tmp_path, ScanScope(exclude_paths=("generated",), ignored_paths=("local.py",)))
    for name in ("generated/a.py", "local.py", "kept.py"):
        (context.target_path / name).write_text("x = 1  # nosec\n", encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(context)
    uris = {scan_scope.uri_of(item) for item in result.sarif["runs"][0]["results"]}
    assert uris == {"kept.py"}


def test_the_dotnet_runner_builds_no_project_out_of_the_scope(tmp_path: Path) -> None:
    for name in ("App/App.csproj", "generated/Gen.csproj"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("<Project />", encoding="utf-8")
    assert dotnet._discover_targets(tmp_path, ScanScope(exclude_paths=("generated",))) == ["App/App.csproj"]


# The code track.

_TRUFFLEHOG_LOCK = tool_lock.loads(
    '[tools.trufflehog]\nversion = "3.100.1"\ndigest = "sha256:9c7a"\n'
    'license_class = "A"\nsource = "ghcr.io/trufflesecurity/trufflehog@sha256:9c7a"\n'
)


def _secret_at(path: str) -> str:
    return (
        '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/' + path + '","line":1}}},'
        '"DetectorName":"AWS","Verified":true,"Raw":"AKIA","Redacted":"AKIA****"}'
    )


def _run(target: Path, stdout: str, minute: int, **raw: object) -> code.CodeRunOutcome:
    return code.run_code_track(
        target=str(target),
        command_runner=RoutingRunner({"trufflehog": stdout}),
        lock=full_lock(),
        config=_config(**raw),
        clock=lambda: dt.datetime(2026, 12, 16, 10, minute, 0, tzinfo=dt.timezone.utc),
    )


def test_the_track_drops_a_finding_in_an_excluded_path(tmp_path: Path) -> None:
    outcome = _run(tmp_path, _secret_at("generated/keys.py"), 0, exclude_paths=["generated/"])
    assert outcome.report.findings == []
    assert outcome.exit_code == 0
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["scope"]["exclude_paths"] == ["generated"]
    assert record["scope"]["findings_out_of_scope"] == 1
    summary = outcome.layout.report_path("summary").read_text(encoding="utf-8")
    assert "## Scan scope" in summary
    assert "`generated`" in summary
    assert "1 finding(s) out of the scope" in summary


def test_a_finding_in_a_newly_excluded_path_is_not_reported_as_fixed(tmp_path: Path) -> None:
    _run(tmp_path, _secret_at("generated/keys.py"), 0)
    second = _run(tmp_path, _secret_at("generated/keys.py"), 1, exclude_paths=["generated/"])
    assert second.report.fixed == []


# The ForePass patterns: the .forepassignore files and the setting exclude_patterns.


def test_exclude_patterns_are_gitignore_lines() -> None:
    config = _config(exclude_patterns=["*.template", " !keep.template ", "/configure.sh"])
    assert config.exclude_patterns() == ("*.template", "!keep.template", "/configure.sh")
    assert _config().exclude_patterns() == ()


@pytest.mark.parametrize("entry", ["", "  ", 3, "a\nb", "a\0b", "x" * 1025])
def test_an_exclude_pattern_that_is_not_one_line_is_refused(entry: object) -> None:
    with pytest.raises(ForePassError, match="exclude_patterns"):
        _config(exclude_patterns=[entry]).exclude_patterns()


def test_exclude_patterns_may_not_be_set_in_a_folder_file() -> None:
    with pytest.raises(ForePassError):
        configuration.merge_layers([(configuration.Layer.FOLDER, {"exclude_patterns": ["*.gen"]})])


def test_a_glob_in_exclude_paths_points_to_the_patterns() -> None:
    with pytest.raises(ForePassError, match=r"exclude_patterns or a \.forepassignore file"):
        _config(exclude_paths=["*.gen.py"]).exclude_paths()


def test_the_ignore_files_are_found_outside_the_default_exclusions(tmp_path: Path) -> None:
    for folder in ("a/b", "node_modules/x", "real"):
        (tmp_path / folder).mkdir(parents=True)
    for path in (".forepassignore", "a/b/.forepassignore", "node_modules/x/.forepassignore", "real/.forepassignore"):
        (tmp_path / path).write_text("*.gen\n", encoding="utf-8")
    (tmp_path / "linked").symlink_to(tmp_path / "real")
    (tmp_path / "a" / ".forepassignore").symlink_to(tmp_path / "real" / ".forepassignore")
    assert scan_scope.find_ignore_files(tmp_path) == (".forepassignore", "a/b/.forepassignore", "real/.forepassignore")


def test_no_pattern_and_no_ignore_file_runs_git_once(tmp_path: Path) -> None:
    recorder = _Recorder()
    scope = scan_scope.resolve(tmp_path, config=_config(), lock=_LOCK, command_runner=recorder)
    assert len(recorder.calls) == 1
    assert scope.pattern_paths == () and scope.pattern_message == ""


def test_the_patterns_are_matched_by_git_in_a_sandboxed_container(tmp_path: Path) -> None:
    (tmp_path / ".forepassignore").write_text("lib/\n", encoding="utf-8")
    recorder = _Recorder(stdout="lib/\0a.template\0../up\0")
    config = _config(exclude_patterns=["*.template", "-odd"], scan_ignored_files=True)
    scope = scan_scope.resolve(tmp_path, config=config, lock=_LOCK, command_runner=recorder)
    (argv,) = recorder.calls
    assert argv[argv.index("--network") + 1] == "none"
    assert "--read-only" in argv
    assert f"{tmp_path.resolve()}:/scan:ro" in argv
    assert argv[-3:] == ["all", "--exclude=*.template", "--exclude=-odd"]
    script = argv[argv.index("-c") + 1]
    assert "--exclude-per-directory=.forepassignore" in script and "--cached" in script
    # The match reads only the ForePass patterns, never the .gitignore files.
    assert 'ls-files -z --cached --others --ignored --directory "$E" "$@"' in script
    assert scope.ignore_files == (".forepassignore",)
    assert scope.exclude_patterns == ("*.template", "-odd")
    assert scope.pattern_paths == ("a.template", "lib")
    assert scope.excludes("lib/x.py") and scope.excludes("a.template")
    assert not scope.excludes("b.template")
    assert "The patterns excluded 2 path(s)." == scope.pattern_message


def test_a_git_failure_on_the_patterns_scans_the_paths_and_says_why(tmp_path: Path) -> None:
    recorder = _Recorder(stderr="fatal: boom", exit_code=128)
    scope = scan_scope.resolve(
        tmp_path, config=_config(exclude_patterns=["*.gen"], scan_ignored_files=True), lock=_LOCK,
        command_runner=recorder
    )
    assert scope.pattern_paths == ()
    assert "scanned the paths that the ForePass patterns name" in scope.pattern_message
    assert "fatal: boom" not in scope.pattern_message and "exited with status 128" in scope.pattern_message


def test_the_pattern_paths_are_masked_and_filtered(tmp_path: Path) -> None:
    (tmp_path / "lib").mkdir()
    scope = ScanScope(pattern_paths=("lib",))
    assert scope.has_exclusions()
    mounts = scope.mask_mounts(tmp_path, "/scan", tmp_path / "e", tmp_path / "f")
    assert [mount.target for mount in mounts] == ["/scan/lib"]
    location = {"physicalLocation": {"artifactLocation": {"uri": "lib/a.sh"}}}
    log = {"runs": [{"results": [{"ruleId": "r", "locations": [location]}]}]}
    assert scope.filter_sarif(log)[1] == 1


def test_a_folder_whose_files_all_match_is_folded_into_one_path() -> None:
    files = {"lib/a.py", "lib/sub/b.py", "mixed/a.template", "mixed/keep.py", "top.template", "src/x.py"}
    matched = {"lib/a.py", "lib/sub/b.py", "mixed/a.template", "top.template", "gone"}
    assert scan_scope.fold_folders(matched, files) == ("gone", "lib", "mixed/a.template", "top.template")


def test_the_scannable_files_after_the_marker_fold_the_matches(tmp_path: Path) -> None:
    (tmp_path / ".forepassignore").write_text("/lib/\n", encoding="utf-8")
    recorder = _Recorder(stdout="lib/a.py\0lib/b/c.py\0:: forepass: all files\0lib/a.py\0lib/b/c.py\0src/x.py\0")
    scope = scan_scope.resolve(tmp_path, config=_config(scan_ignored_files=True), lock=_LOCK, command_runner=recorder)
    assert scope.pattern_paths == ("lib",)
    (argv,) = recorder.calls
    assert argv[argv.index("sh", argv.index("-c")) + 1] == "all"


@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run git.")
def test_the_scope_reads_a_file_name_that_is_not_utf8_with_the_real_git(tmp_path: Path) -> None:
    # Linux allows any byte in a file's name. macOS does not, so the name lives only in the git index (#526).
    target = tmp_path / "t"
    target.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=target, check=True)
    blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=target, input=b"x", check=True,
                          capture_output=True).stdout.decode().strip()
    name = b"dir/a\xffb.txt"
    subprocess.run([b"git", b"update-index", b"--add", b"--cacheinfo", f"100644,{blob},".encode() + name],
                   cwd=target, check=True)
    config = configuration.Configuration(raw={"exclude_patterns": ["dir/"]})
    scope = scan_scope.resolve(target, config=config, lock=_LOCK, command_runner=process.SubprocessRunner())
    assert scope.pattern_paths == ("dir",), scope.pattern_paths
