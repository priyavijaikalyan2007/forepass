# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f97ea841-2b4c-4cb8-92cd-9a3ac248360d
# Created: 2026

# COMPONENT: ForePassRunRecordTests
# PURPOSE: Verifies run.json: its fields, its output hashes, and the target identity.
# RELATES: [[ForePassRunRecord]] [[ForePassRunWriter]]
# FLOW: pytest -> run_writer.write_run -> run.json on disk

"""Tests for the run record, run.json."""

import datetime as dt
import hashlib
import json
from pathlib import Path

import pytest

from forepass import __version__
from forepass.core import output_layout, sarif, tool_lock
from forepass.normalizer import core as normalizer
from forepass.reports import run_record, run_writer
from forepass.runners import base

_SECRET = "AKIAIOSFODNN7EXAMPLE"
_STARTED = dt.datetime(2026, 12, 16, 9, 30, 0, tzinfo=dt.timezone.utc)
_LOCK = tool_lock.loads(
    '[tools.trufflehog]\nversion = "3.100.1"\ndigest = "sha256:9c7a"\n'
    'license_class = "A"\nsource = "ghcr.io/trufflesecurity/trufflehog@sha256:9c7a"\n'
    '[tools.bandit]\nversion = "1.9.4"\ndigest = "self-built"\n'
    'license_class = "A"\nsource = "forepass/bandit:1.9.4"\n'
)


def _results() -> list[base.RunnerResult]:
    finding = sarif.Finding(
        rule_id="secret.aws", message=f"An AWS key {_SECRET}.", uri="a.py", start_line=1, level="error",
        fingerprint_key=_SECRET,
    )
    ran = base.RunnerResult(
        tool_id="trufflehog", status=base.RunnerStatus.RAN, sarif=sarif.build_log("trufflehog", [finding]),
        message="1 finding.",
    )
    skipped = base.RunnerResult(tool_id="bandit", status=base.RunnerStatus.SKIPPED, sarif=None, message="No image.")
    return [ran, skipped]


def _write(tmp_path: Path, target: Path) -> tuple[output_layout.OutputLayout, dict]:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-20261230T120000Z")
    results = _results()
    inputs = run_record.RunInputs(started_at=_STARTED, target_path=target, lock=_LOCK)
    run_writer.write_run(layout, normalizer.normalize(results), results, inputs=inputs)
    return layout, json.loads(layout.report_path("run").read_text(encoding="utf-8"))


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    return target


def test_run_json_records_the_time_version_and_run(tmp_path: Path) -> None:
    _, record = _write(tmp_path, _target(tmp_path))
    assert record["schema"] == "forepass-run/1"
    assert record["run_id"] == "run-20261230T120000Z"
    assert record["started_at"] == "2026-12-16T09:30:00Z"
    assert record["forepass_version"] == __version__


def test_run_json_records_each_pinned_tool(tmp_path: Path) -> None:
    _, record = _write(tmp_path, _target(tmp_path))
    tools = {tool["id"]: tool for tool in record["tools"]}
    assert tools["trufflehog"] == {
        "id": "trufflehog",
        "version": "3.100.1",
        "digest": "sha256:9c7a",
        "license_class": "A",
        "source": "ghcr.io/trufflesecurity/trufflehog@sha256:9c7a",
    }
    assert tools["bandit"]["digest"] == "self-built"


def test_run_json_records_empty_package_and_model_lists(tmp_path: Path) -> None:
    # No runner installs a package or uses a model yet, so both lists are empty.
    _, record = _write(tmp_path, _target(tmp_path))
    assert record["packages"] == []
    assert record["models"] == []


def test_run_json_records_the_status_of_each_runner(tmp_path: Path) -> None:
    _, record = _write(tmp_path, _target(tmp_path))
    assert record["runners"] == [
        {"tool": "trufflehog", "status": "RAN", "complete": True},
        {"tool": "bandit", "status": "SKIPPED", "complete": False},
    ]


def test_run_json_and_not_tested_name_the_files_that_a_runner_did_not_check(tmp_path: Path) -> None:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-20261230T120000Z")
    results = [
        base.RunnerResult(tool_id="ruff", status=base.RunnerStatus.RAN, sarif=None, message="Ruff ran.",
                          unchecked_paths=frozenset({"src/broken.py"})),
        base.RunnerResult(tool_id="maven", status=base.RunnerStatus.RAN, sarif=None, message="Maven ran.",
                          unchecked_units=frozenset({"/core"})),
        base.optional(base.RunnerResult(tool_id="infer", status=base.RunnerStatus.SKIPPED, sarif=None,
                                        message="Infer is off."), declined=True),
        base.optional(base.RunnerResult(tool_id="osv-scanner", status=base.RunnerStatus.SKIPPED, sarif=None,
                                        message="osv-scanner needs a grant.")),
        base.no_input(base.RunnerResult(tool_id="eslint", status=base.RunnerStatus.SKIPPED, sarif=None,
                                        message="No JavaScript.")),
    ]
    inputs = run_record.RunInputs(started_at=_STARTED, target_path=_target(tmp_path), lock=_LOCK)
    run_writer.write_run(layout, normalizer.normalize(results), results, inputs=inputs)
    record = json.loads(layout.report_path("run").read_text(encoding="utf-8"))
    assert record["runners"] == [
        {"tool": "ruff", "status": "RAN", "complete": False, "unchecked_paths": ["src/broken.py"]},
        {"tool": "maven", "status": "RAN", "complete": False, "unchecked_units": ["/core"]},
        {"tool": "infer", "status": "SKIPPED", "complete": True, "optional": True, "declined": True},
        {"tool": "osv-scanner", "status": "SKIPPED", "complete": True, "optional": True, "awaits_setting": True},
        {"tool": "eslint", "status": "SKIPPED", "complete": True, "no_input": True},
    ]
    text = layout.report_path("not_tested").read_text(encoding="utf-8")
    assert "Not checked, 1 file or folder(s): `src/broken.py`." in text
    assert "Not checked, 1 unit(s): `/core`." in text
    assert "## Checks that your settings disable\n\n- infer: Infer is off." in text
    # A check that waits for a setting has its own section, which names exit status 4, and is not under "disable".
    waiting = text.split("## Checks that wait for a setting", 1)[1].split("##", 1)[0]
    assert "status 4" in waiting and "- osv-scanner: osv-scanner needs a grant." in waiting
    assert "osv-scanner" not in text.split("## Checks that your settings disable", 1)[1].split("##", 1)[0]
    assert "## Checks with nothing to check\n\n- eslint: No JavaScript." in text
    # The summary's table says that ruff ran on part of the target, so a reader does not take it as clean.
    summary = layout.report_path("summary").read_text(encoding="utf-8")
    assert "| ruff | RAN | no | Ruff ran. |" in summary and "| infer | SKIPPED | off by your settings |" in summary
    assert "| osv-scanner | SKIPPED | waits for a setting |" in summary
    html = (layout.run_dir / "report.html").read_text(encoding="utf-8")
    waiting_html = html.split("<h2>Checks that wait for a setting</h2>", 1)[1].split("<h2>", 1)[0]
    assert "status 4" in waiting_html and "<code>osv-scanner</code>" in waiting_html
    assert "<code>infer</code>" in html.split("<h2>Checks that your settings disable</h2>", 1)[1]


def test_each_output_hash_matches_its_file(tmp_path: Path) -> None:
    layout, record = _write(tmp_path, _target(tmp_path))
    outputs = record["outputs"]
    for name in ("findings.sarif", "summary.md", "agent-brief.md", "not-tested.md", "diff.md", "report.html"):
        data = (layout.run_dir / name).read_bytes()
        assert outputs[name] == hashlib.sha256(data).hexdigest()
    # run.json cannot hash itself, so it is not in the list.
    assert "run.json" not in outputs


def test_run_json_holds_no_finding_text_or_secret(tmp_path: Path) -> None:
    layout, _ = _write(tmp_path, _target(tmp_path))
    text = layout.report_path("run").read_text(encoding="utf-8")
    assert _SECRET not in text
    assert "AWS key" not in text


def test_a_folder_without_git_records_the_path_only(tmp_path: Path) -> None:
    target = _target(tmp_path)
    _, record = _write(tmp_path, target)
    assert record["target"] == {
        "path": str(target.resolve()), "git": None, "identity": {"kind": "folder", "path": str(target.resolve())},
    }


def _git_dir(target: Path, head: str) -> Path:
    git = target / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text(head, encoding="utf-8")
    return git


def test_a_repository_on_a_branch_records_the_branch_and_commit(tmp_path: Path) -> None:
    target = _target(tmp_path)
    git = _git_dir(target, "ref: refs/heads/main\n")
    (git / "refs" / "heads" / "main").write_text("a" * 40 + "\n", encoding="utf-8")
    # With no origin remote, the identity is the folder.
    assert run_record.target_identity(target) == {
        "path": str(target.resolve()),
        "git": {"commit": "a" * 40, "branch": "main"},
        "identity": {"kind": "folder", "path": str(target.resolve())},
    }


def _origin(git: Path, url: str) -> None:
    (git / "config").write_text(
        f'[core]\n\tbare = false\n[remote "upstream"]\n\turl = https://example.org/other/app.git\n'
        f'[remote "origin"]\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n',
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    "url",
    [
        "git@example.com:team/app.git",
        "ssh://git@example.com:2222/team/app.git",
        "https://example.com/team/app",
        "https://user:tok-123secret@EXAMPLE.com/team/app.git/",
        "git+ssh://example.com/team/app.git",
    ],
)
def test_each_form_of_one_origin_remote_gives_one_identity(tmp_path: Path, url: str) -> None:
    repo = tmp_path / "clone"
    (repo / "services" / "api").mkdir(parents=True)
    _origin(_git_dir(repo, "ref: refs/heads/main\n"), url)
    target = run_record.target_identity(repo / "services" / "api")
    # A target in a subfolder finds the repository above it, and names its path in the repository.
    assert target["identity"] == {"kind": "git", "remote": "example.com/team/app", "path": "services/api"}
    assert target["git"] == {"commit": None, "branch": "main"}
    assert "tok-123secret" not in json.dumps(target)


@pytest.mark.parametrize("url", ["/srv/git/app.git", "file:///srv/git/app.git", "../app", "https://example.com/"])
def test_an_origin_with_no_host_or_no_path_gives_a_folder_identity(tmp_path: Path, url: str) -> None:
    _origin(_git_dir(tmp_path / "repo", "ref: refs/heads/main\n"), url)
    assert run_record.target_identity(tmp_path / "repo")["identity"]["kind"] == "folder"


def test_a_run_before_the_identity_matches_only_its_own_folder(tmp_path: Path) -> None:
    folder = run_record.target_identity(tmp_path)
    assert run_record.same_target({"path": str(tmp_path.resolve()), "git": None}, folder)
    assert not run_record.same_target({"path": str(tmp_path.resolve() / "other"), "git": None}, folder)
    # A repository keeps its history across the upgrade: an old record of the same folder matches a Git identity.
    git = {"path": "/x", "git": None, "identity": {"kind": "git", "remote": "example.com/a", "path": "."}}
    assert run_record.same_target({"path": "/x", "git": None}, git)
    assert not run_record.same_target({"path": "/y", "git": None}, git)
    # A new record of the folder kind never matches a Git identity, or the reverse.
    assert not run_record.same_target({"path": "/x", "git": None, "identity": {"kind": "folder", "path": "/x"}}, git)
    assert not run_record.same_target("not a mapping", folder)


def test_a_branch_in_packed_refs_is_found(tmp_path: Path) -> None:
    target = _target(tmp_path)
    git = _git_dir(target, "ref: refs/heads/feature/x\n")
    (git / "packed-refs").write_text(
        "# pack-refs with: peeled fully-peeled sorted\n" + "b" * 40 + " refs/heads/feature/x\n", encoding="utf-8"
    )
    assert run_record.target_identity(target)["git"] == {"commit": "b" * 40, "branch": "feature/x"}


def test_a_detached_head_records_the_commit_without_a_branch(tmp_path: Path) -> None:
    target = _target(tmp_path)
    _git_dir(target, "c" * 40 + "\n")
    assert run_record.target_identity(target)["git"] == {"commit": "c" * 40, "branch": None}


def test_a_worktree_git_file_is_followed(tmp_path: Path) -> None:
    # A Git worktree has a .git file that names its private Git folder.
    target = _target(tmp_path)
    common = tmp_path / "main-repo" / ".git"
    private = common / "worktrees" / "wt"
    private.mkdir(parents=True)
    (common / "refs" / "heads").mkdir(parents=True)
    (private / "HEAD").write_text("ref: refs/heads/topic\n", encoding="utf-8")
    (private / "commondir").write_text("../..\n", encoding="utf-8")
    (common / "refs" / "heads" / "topic").write_text("d" * 40 + "\n", encoding="utf-8")
    (target / ".git").write_text(f"gitdir: {private}\n", encoding="utf-8")
    assert run_record.target_identity(target)["git"] == {"commit": "d" * 40, "branch": "topic"}


def test_an_unborn_branch_records_no_commit(tmp_path: Path) -> None:
    # A new repository names a branch that has no commit yet.
    target = _target(tmp_path)
    _git_dir(target, "ref: refs/heads/main\n")
    assert run_record.target_identity(target)["git"] == {"commit": None, "branch": "main"}
