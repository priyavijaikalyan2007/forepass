# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 322c942b-4bc7-4b0d-b81a-12527ce508d5
# Created: 2026

# COMPONENT: ForePassCodeSliceTests
# PURPOSE: Verifies a code run on a slice of a target: the scope, the setting, each kind of runner, and the track.
# RELATES: [[ForePassScanScope]] [[ForePassCodeTrack]] [[ForePassConfiguration]] [[ForePassJavaBuild]]
# FLOW: pytest -> ScanScope(slice_paths) / runners / run_code_track(paths) -> only the slice is read and reported

"""Tests for a code run on a slice of a target (#469).

A slice is a set of folders and files. Each other path is out of the scope,
except a folder that holds part of the slice. A runner that mounts the target
hides each path outside the slice. A runner that walks the files reads only the
slice. The track drops each finding outside the slice, and keeps the runs of
each slice apart.
"""

import datetime as dt
import json
from collections.abc import Sequence
from pathlib import Path

import pytest
from tool_outputs import image_answer

from forepass import cli
from forepass.core import configuration, output_layout, process, tool_lock
from forepass.core.errors import ForePassError
from forepass.reports import diff_command
from forepass.runners import base, suppression_comments
from forepass.runners.code_security import bandit, dependabot_coverage, eslint, opengrep, ruff
from forepass.runners.scan_scope import ScanScope
from forepass.runners.secrets import detect_secrets, gitleaks, trufflehog
from forepass.tracks import code

_REPO_ROOT = Path(__file__).resolve().parents[3]
_LOCK = tool_lock.load(_REPO_ROOT / "tools.lock")
_SLICE = ScanScope(slice_paths=("services/billing",))


class _Recorder:
    """A fake command runner that records each command and returns one output."""

    def __init__(self, stdout: str = "") -> None:
        self._result = process.CommandResult(exit_code=0, stdout=stdout, stderr="")
        self.calls: list[list[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        return image_answer(args) or self._result


def _target(root: Path) -> Path:
    target = root / "target"
    for name in (
        "README.md",
        ".github/dependabot.yml",
        "services/billing/app.py",
        "services/billing/sub/deep.py",
        "services/billing-old/app.py",
        "services/users/app.py",
        "web/app.js",
    ):
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_text("x = 1\n", encoding="utf-8")
    return target


# The scope.


def test_a_slice_leaves_out_each_path_but_its_own_and_the_folders_that_hold_it() -> None:
    assert not _SLICE.excludes("services/billing")
    assert not _SLICE.excludes("services/billing/sub/deep.py")
    # A folder that holds part of the slice stays, so a walk reaches the slice.
    assert not _SLICE.excludes("services") and not _SLICE.excludes("") and not _SLICE.excludes(".")
    # A sibling with the same start is no part of the slice.
    for path in ("services/billing-old/app.py", "services/users", "README.md", "web/app.js"):
        assert _SLICE.excludes(path) and _SLICE.outside_slice(path)
    assert _SLICE.has_exclusions() and not ScanScope().has_exclusions()
    assert not _SLICE.without_slice().excludes("web/app.js")


def test_the_masks_hide_each_path_beside_the_slice_and_nothing_in_it(tmp_path: Path) -> None:
    target = _target(tmp_path)
    mounts = _SLICE.mask_mounts(target, "/scan", tmp_path / "empty", tmp_path / "empty-file")
    masked = sorted(mount.target for mount in mounts)
    assert masked == [
        "/scan/.github",
        "/scan/README.md",
        "/scan/services/billing-old",
        "/scan/services/users",
        "/scan/web",
    ]


def test_the_filter_drops_each_finding_outside_the_slice() -> None:
    def result(uri: str) -> dict:
        return {"locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]}

    log = {"runs": [{"results": [result("services/billing/app.py"), result("web/app.js")]}]}
    kept, dropped = _SLICE.filter_sarif(log)
    assert dropped == 1 and kept["runs"][0]["results"] == [result("services/billing/app.py")]


# The setting.


def test_the_paths_setting_gives_sorted_relative_prefixes() -> None:
    config = configuration.Configuration(raw={"paths": ["./web/", "services/billing", "web"]})
    assert config.paths() == ("services/billing", "web")
    assert configuration.Configuration(raw={}).paths() == ()
    assert "paths" not in configuration.Configuration(raw={"paths": ["web"]}).unread_settings()


@pytest.mark.parametrize("entry", ["/etc", "../outside", ".", "a/*.py", 3])
def test_a_slice_path_that_is_not_a_path_in_the_target_is_refused(entry: object) -> None:
    with pytest.raises(ForePassError, match="paths"):
        configuration.Configuration(raw={"paths": [entry]}).paths()


def test_the_command_line_takes_each_path() -> None:
    args = cli.build_parser().parse_args(["code", "t", "--path", "a", "--path", "b/c"])
    assert args.path == ["a", "b/c"]


# Each kind of runner.


def _context(target: Path, tmp_path: Path) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, scope=_SLICE)


@pytest.mark.parametrize("make_runner", [
    trufflehog.TruffleHogRunner,
    gitleaks.GitleaksRunner,
    detect_secrets.DetectSecretsRunner,
    bandit.BanditRunner,
    eslint.EslintRunner,
    lambda **kwargs: opengrep.OpengrepRunner(**kwargs, rules_dir=_REPO_ROOT / "rules" / "opengrep"),
])
def test_a_runner_that_mounts_the_target_hides_each_path_outside_the_slice(tmp_path: Path, make_runner) -> None:
    recorder = _Recorder()
    context = _context(_target(tmp_path), tmp_path)
    make_runner(lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=recorder).run(context)
    mounts = [part for call in recorder.calls for part in call if ":/scan/" in part]
    assert any(part.endswith(":/scan/services/users:ro") for part in mounts)
    assert any(part.endswith(":/scan/web:ro") for part in mounts)
    assert not any("/scan/services/billing:" in part or "/scan/services/billing/" in part for part in mounts)


def test_a_runner_that_walks_the_files_reads_only_the_slice(tmp_path: Path) -> None:
    target = _target(tmp_path)
    for path in target.rglob("*.py"):
        path.write_text("x = 1  # nosec\n", encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(_context(target, tmp_path))
    uris = {item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for item in result.sarif["runs"][0]["results"]}
    assert uris == {"services/billing/app.py", "services/billing/sub/deep.py"}


def test_a_runner_that_reads_a_repository_file_still_reads_it_and_checks_only_the_slice(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / ".github" / "dependabot.yml").write_text(
        'version: 2\nupdates:\n  - package-ecosystem: "pip"\n    directory: "/"\n', encoding="utf-8"
    )
    for folder in ("services/billing", "services/users"):
        (target / folder / "requirements.txt").write_text("requests==2.0\n", encoding="utf-8")
    result = dependabot_coverage.DependabotCoverageRunner().run(_context(target, tmp_path))
    # The Dependabot file describes the whole repository, so the runner reads it. It checks only the slice's
    # manifests, so the unwatched manifest outside the slice gives no finding.
    assert "read .github/dependabot.yml and 1 manifest(s)" in result.message
    uris = [item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for item in result.sarif["runs"][0]["results"]]
    assert uris == ["services/billing/requirements.txt"]


# The track.

_TRUFFLEHOG_LOCK = tool_lock.loads(
    '[tools.trufflehog]\nversion = "3.100.1"\ndigest = "sha256:9c7a"\n'
    'license_class = "A"\nsource = "ghcr.io/trufflesecurity/trufflehog@sha256:9c7a"\n'
)


def _secrets(*paths: str) -> str:
    return "\n".join(
        '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/' + path + '","line":1}}},'
        '"DetectorName":"AWS","Verified":true,"Raw":"AKIA' + path + '","Redacted":"AKIA****"}'
        for path in paths
    )


def _run(target: Path, stdout: str, minute: int, option: Sequence[str] = (), **raw: object) -> code.CodeRunOutcome:
    return code.run_code_track(
        target=str(target),
        output_root=str(target.parent / "out"),
        command_runner=_Recorder(stdout=stdout),
        lock=_TRUFFLEHOG_LOCK,
        config=configuration.Configuration(raw=raw),
        clock=lambda: dt.datetime(2026, 12, 27, 10, minute, 0, tzinfo=dt.timezone.utc),
        paths=option,
    )


def test_a_slice_run_keeps_its_own_runs_and_reports_only_the_slice(tmp_path: Path) -> None:
    target = _target(tmp_path)
    both = _secrets("services/billing/app.py", "web/app.js")
    whole = _run(target, both, 0)
    assert whole.layout.run_dir.parent == tmp_path / "out"
    first = _run(target, both, 1, option=["services/billing/"])
    assert first.layout.run_dir.parent == tmp_path / "out" / "code" / code.slice_key(["services/billing"])
    assert [finding.uri for finding in first.report.findings] == ["services/billing/app.py"]
    # The slice's first run compares with no run, since the whole target's run is apart.
    assert [finding.state.name for finding in first.report.findings] == ["NEW"]
    record = json.loads(first.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["slice"] == {"paths": ["services/billing"]}
    assert record["scope"]["findings_outside_slice"] == 1 and record["scope"]["findings_out_of_scope"] == 0
    summary = first.layout.report_path("summary").read_text(encoding="utf-8")
    assert "covered a slice, with the command forepass code: the path(s) `services/billing`" in summary
    assert "1 finding(s) outside the slice" in summary
    # The next run of the slice compares with the last run of the same slice.
    second = _run(target, _secrets("web/app.js"), 2, option=["services/billing"])
    assert second.report.fixed and not second.report.findings
    # The whole target's next run still compares with its own last run.
    again = _run(target, both, 3)
    assert {finding.state.name for finding in again.report.findings} == {"EXISTING"}
    assert "covered the whole target" in again.layout.report_path("summary").read_text(encoding="utf-8")


def test_the_option_replaces_the_setting(tmp_path: Path) -> None:
    target = _target(tmp_path)
    outcome = _run(target, _secrets("web/app.js", "services/users/app.py"), 0, option=["web"],
                   paths=["services/users"])
    assert [finding.uri for finding in outcome.report.findings] == ["web/app.js"]
    setting = _run(target, _secrets("web/app.js", "services/users/app.py"), 1, paths=["services/users"])
    assert [finding.uri for finding in setting.report.findings] == ["services/users/app.py"]


def test_a_slice_path_that_is_missing_or_out_of_the_scope_is_refused(tmp_path: Path) -> None:
    target = _target(tmp_path)
    with pytest.raises(ForePassError, match="not a folder or a file in the target"):
        _run(target, "", 0, option=["nowhere"])
    with pytest.raises(ForePassError, match="out of the scan scope"):
        _run(target, "", 0, option=["web"], exclude_paths=["web"])
    assert not (tmp_path / "out").exists() or not any((tmp_path / "out").rglob("run.json"))


def test_a_slice_run_against_a_whole_run_reports_nothing_outside_it_as_fixed(tmp_path: Path) -> None:
    target = _target(tmp_path)
    whole = _run(target, _secrets("services/billing/app.py", "web/app.js"), 0)
    sliced = code.run_code_track(
        target=str(target),
        output_root=str(tmp_path / "out"),
        baseline=str(whole.layout.run_dir),
        command_runner=_Recorder(stdout=_secrets("services/billing/app.py", "web/app.js")),
        lock=_TRUFFLEHOG_LOCK,
        config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 27, 10, 1, 0, tzinfo=dt.timezone.utc),
        paths=["services/billing"],
    )
    assert sliced.report.fixed == [] and sliced.report.unchecked == []
    assert [finding.state.name for finding in sliced.report.findings] == ["EXISTING"]


def test_an_accepted_risk_outside_the_slice_is_explained(tmp_path: Path) -> None:
    target = _target(tmp_path)
    whole = _run(target, _secrets("web/app.js"), 0)
    (fingerprint,) = [finding.fingerprint for finding in whole.report.findings]
    (target / "forepass-risks.toml").write_text(
        f'[[risk]]\nfingerprint = "{fingerprint}"\nreason = "A test key."\nreview_date = 2099-01-01\n',
        encoding="utf-8",
    )
    sliced = _run(target, _secrets("web/app.js"), 1, option=["services/billing"])
    assert [entry.fingerprint for entry in sliced.report.unmatched_risks] == [fingerprint]
    summary = sliced.layout.report_path("summary").read_text(encoding="utf-8")
    assert "An entry for a finding outside that part matches nothing here" in summary
    again = _run(target, _secrets("web/app.js"), 2)
    assert again.report.unmatched_risks == []


def test_a_diff_of_a_whole_run_and_a_slice_compares_only_the_slice(tmp_path: Path) -> None:
    target = _target(tmp_path)
    whole = _run(target, _secrets("services/billing/app.py", "web/app.js"), 0)
    sliced = _run(target, _secrets("services/billing/app.py", "web/app.js"), 1, option=["services/billing"])
    for previous, current in ((whole, sliced), (sliced, whole)):
        outcome = diff_command.run_diff(previous=str(previous.layout.run_dir), current=str(current.layout.run_dir),
                                        out=str(tmp_path / f"diff-{previous.layout.run_id}"))
        assert outcome.counts() == {"new": 0, "unchanged": 1, "updated": 0, "fixed": 0}
        assert "Outside a slice: 1 finding(s)" in (outcome.out_dir / "diff.md").read_text(encoding="utf-8")


def test_the_path_dot_gives_a_whole_run_when_the_setting_names_a_slice(tmp_path: Path) -> None:
    target = _target(tmp_path)
    outcome = _run(target, _secrets("web/app.js", "services/users/app.py"), 0, option=["."],
                   paths=["services/users"])
    assert outcome.layout.run_dir.parent == tmp_path / "out"
    assert sorted(finding.uri for finding in outcome.report.findings) == ["services/users/app.py", "web/app.js"]


def test_paths_past_the_cap_of_masks_are_counted_and_their_findings_still_dropped(tmp_path: Path) -> None:
    target = tmp_path / "wide"
    for index in range(300):
        (target / "packages" / f"p{index:03d}").mkdir(parents=True)
        (target / "packages" / f"p{index:03d}" / "a.py").write_text("x = 1\n", encoding="utf-8")
    scope = ScanScope(slice_paths=("packages/p000",))
    assert len(scope.mask_mounts(target, "/scan", tmp_path / "e", tmp_path / "f")) == 256
    assert scope.unmasked(target) == 299 - 256
    assert ScanScope(slice_paths=("packages",)).unmasked(target) == 0
    outcome = _run(target, _secrets("packages/p000/a.py", "packages/p299/a.py"), 0, option=["packages/p000"])
    assert [finding.uri for finding in outcome.report.findings] == ["packages/p000/a.py"]
    record = json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))
    assert record["scope"]["unmasked_paths"] == 43
    assert "43 path(s) out of the scope were past the most" in outcome.layout.report_path("summary").read_text(
        encoding="utf-8")


def test_a_settings_file_above_the_slice_stays_in(tmp_path: Path) -> None:
    assert not _SLICE.hides_setting("pyproject.toml") and not _SLICE.hides_setting("services/ruff.toml")
    assert _SLICE.hides_setting("services/users/ruff.toml") and _SLICE.hides_setting("web/pyproject.toml")
    assert not _SLICE.hides_setting("services/billing/sub/ruff.toml")
    assert ScanScope(exclude_paths=("pyproject.toml",), slice_paths=("a",)).hides_setting("pyproject.toml")


def test_ruff_reads_the_root_config_on_a_slice_once(tmp_path: Path) -> None:
    target = _target(tmp_path)
    (target / "pyproject.toml").write_text('[tool.ruff]\ntarget-version = "py39"\n', encoding="utf-8")
    (target / "services" / "users" / "ruff.toml").write_text('target-version = "py38"\n', encoding="utf-8")
    recorder = _Recorder()
    ruff.RuffRunner(lock=_LOCK, config=configuration.Configuration(raw={}), command_runner=recorder).run(
        _context(target, tmp_path))
    (argv,) = recorder.calls
    targets = [part.split(":")[1] for part in argv if ":/scan/" in part]
    # The root config reaches Ruff as ForePass's copy, with no mask at the same place. The sibling's config does not.
    assert targets.count("/scan/pyproject.toml") == 1
    (root,) = [part for part in argv if ":/scan/pyproject.toml" in part]
    assert "/scratch/ruff/" in root and "empty" not in root
    assert "/scan/services/users/ruff.toml" not in targets and "/scan/services/users" in targets
