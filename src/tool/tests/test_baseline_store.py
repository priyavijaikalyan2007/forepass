# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: f4c59e9e-fa9d-4cd7-be62-06ed78c7328d
# Created: 2026

# COMPONENT: ForePassBaselineStoreTests
# PURPOSE: Checks each kind of baseline location, the order of --baseline, baseline_store, and the history, and that a
#          pre-signed address's query reaches no output (#527).
# RELATES: [[ForePassBaselineStore]] [[ForePassBaselineLocation]] [[ForePassCodeTrack]]
# FLOW: pytest -> a fake git container and a fake fetcher -> run_code_track -> run.json and each file of the run
# SECURITY: Writes only under pytest's temporary folder. The image test runs git offline. The network test reads one
#           file of this public repository.

"""Tests of the baseline store: a local path, a Git ref, and an HTTPS address."""

import base64
import datetime as dt
import json
import os
import subprocess
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from forepass.core import baseline_location, configuration, http_fetch, process
from forepass.core.errors import ForePassError
from forepass.normalizer.comparison import fingerprint_of as code_fingerprint
from forepass.tracks import baseline_store, code
from tool_outputs import RoutingRunner, full_lock

_REPO = Path(__file__).resolve().parents[3]
_FIXTURE = Path(__file__).parent / "data" / "baseline-findings.sarif"
# A pre-signed address. The query stands for the signature that must reach no output.
_SIGNATURE = "X-Amz-Signature=0123456789abcdef"
_ADDRESS = f"https://store.example/runs/latest/findings.sarif?{_SIGNATURE}"
_HIGH = (
    '{"SourceMetadata":{"Data":{"Filesystem":{"file":"/scan/a.py","line":1}}},'
    '"DetectorName":"AWS","Verified":true,"Raw":"AKIA","Redacted":"AKIA****"}'
)


class _Git(RoutingRunner):
    """Answers the git container of the baseline store from a table of "<ref>:<path>" to bytes or an exit code."""

    def __init__(self, files: Mapping[str, bytes | int], *, cut: bool = False) -> None:
        super().__init__({"trufflehog": _HIGH})
        self.files = dict(files)
        self.cut = cut
        self.reads: list[Sequence[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        if baseline_store._READ_SCRIPT in args:
            self.reads.append(args)
            answer = self.files.get(args[-1], 3)
            if isinstance(answer, int):
                return process.CommandResult(exit_code=answer, stdout="", stderr="")
            size = len(answer) + (1 if self.cut else 0)
            return process.CommandResult(0, f"{size}\n{base64.b64encode(answer).decode()}\n", "")
        return super().run(args, timeout=timeout)


class _Fetcher:
    def __init__(self, answer: bytes | Exception) -> None:
        self.answer = answer
        self.urls: list[str] = []

    def get(self, url: str, **kwargs: object) -> bytes:
        self.urls.append(url)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _scan(tmp_path: Path, second: int, *, baseline: str | None = None, raw: dict | None = None,
          runner: process.CommandRunner | None = None, fetcher: http_fetch.Fetch | None = None) -> code.CodeRunOutcome:
    target = tmp_path / "t"
    target.mkdir(exist_ok=True)
    return code.run_code_track(
        target=str(target), output_root=str(tmp_path / "out"), baseline=baseline,
        command_runner=runner or RoutingRunner({"trufflehog": _HIGH}), lock=full_lock(),
        config=configuration.Configuration(raw=raw or {}), baseline_fetcher=fetcher,
        clock=lambda: dt.datetime(2026, 12, 30, 12, 0, second, tzinfo=dt.timezone.utc),
    )


def _context(tmp_path: Path, runner: process.CommandRunner) -> baseline_store.Context:
    target = tmp_path / "t"
    target.mkdir(exist_ok=True)
    return baseline_store.Context(target, configuration.Configuration(raw={}), full_lock(), runner)


def _chosen(outcome: code.CodeRunOutcome) -> dict:
    return json.loads(outcome.layout.report_path("run").read_text(encoding="utf-8"))["baseline"]


def _fixture() -> bytes:
    return _FIXTURE.read_bytes()


# ---- Locations ----
@pytest.mark.parametrize(("value", "kind", "shown"), [
    ("run-20261229T100000Z", baseline_location.LOCAL, "run-20261229T100000Z"),
    ("git:forepass-history:runs/latest/", baseline_location.GIT, "git:forepass-history:runs/latest"),
    ("git:HEAD~1:", baseline_location.GIT, "git:HEAD~1:"),
    (_ADDRESS, baseline_location.HTTPS, "https://store.example/runs/latest/findings.sarif"),
    ("HTTPS://store.example:8443/f.sarif#x", baseline_location.HTTPS, "https://store.example:8443/f.sarif"),
])
def test_each_location_parses_and_shows_no_query(value: str, kind: str, shown: str) -> None:
    location = baseline_location.parse(value)
    assert location.kind == kind and location.shown == shown


@pytest.mark.parametrize("value", [
    "", "git:-x:a", "git:main", "git:main:../a", "git:main:a//b", "git:a..b:x", "git:main.lock:x", "git:main:a\\b",
    "http://store.example/f.sarif", "https://user:pass@store.example/f.sarif", "https://store.example/",
    "https://store.example/a b", "https://store.example:99999/f", "s3://bucket/key", "gs://bucket/object",
])
def test_a_location_that_forepass_cannot_use_stops_with_an_error_that_never_repeats_it(value: str) -> None:
    with pytest.raises(ForePassError) as raised:
        baseline_location.parse(value)
    if value:
        assert value not in str(raised.value)


def test_the_setting_is_checked_when_it_loads_and_is_no_longer_unread(tmp_path: Path) -> None:
    (tmp_path / "forepass.toml").write_text('baseline_store = "git:-x:a"\n', encoding="utf-8")
    with pytest.raises(ForePassError, match="The setting baseline_store names a git location"):
        configuration.load(tmp_path)
    assert "baseline_store" not in configuration.Configuration(raw={"baseline_store": "x"}).unread_settings()


# ---- The order of the sources ----
def test_the_option_comes_first_then_the_setting_then_the_history(tmp_path: Path) -> None:
    first = _scan(tmp_path, 1)
    second = _scan(tmp_path, 2)
    assert _chosen(second) == {"how": "automatic", "run_id": first.layout.run_id}
    stored = str(first.layout.run_dir / "findings.sarif")
    third = _scan(tmp_path, 3, raw={"baseline_store": stored})
    assert _chosen(third) == {"how": "store", "path": stored}
    option = str(second.layout.run_dir / "findings.sarif")
    fourth = _scan(tmp_path, 4, baseline=option, raw={"baseline_store": stored})
    assert _chosen(fourth) == {"how": "explicit", "path": option}


def test_a_store_that_forepass_cannot_read_stops_the_run_before_it_writes(tmp_path: Path) -> None:
    with pytest.raises(ForePassError, match="names no run of the output folder"):
        _scan(tmp_path, 1, raw={"baseline_store": str(tmp_path / "missing.sarif")})
    assert not (tmp_path / "out").exists() or not any((tmp_path / "out").rglob("run-*"))


def test_a_java_test_track_takes_the_option_then_the_setting(tmp_path: Path) -> None:
    from forepass.runners import base
    from forepass.runners.code_security import pit
    from forepass.tracks import java_tests

    class _Quiet:
        name = "mutate"
        tool_id = "pit"

        def run(self, context: base.RunnerContext) -> base.RunnerResult:
            return base.RunnerResult(tool_id="pit", status=base.RunnerStatus.RAN, sarif=json.loads(_fixture()))

    target = tmp_path / "t"
    target.mkdir()
    runner = _Git({"main:keep/old.sarif": _fixture()})

    def run(second: int, baseline: str | None, raw: dict) -> dict:
        outcome = java_tests.run_java_test_track(
            track="mutate", target=str(target), output_root=str(tmp_path / "out"), baseline=baseline,
            make_runner=lambda *_args: _Quiet(), resolve_slice=lambda _config: pit.Slice(), command_runner=runner,
            lock=full_lock(), config=configuration.Configuration(raw=raw),
            clock=lambda: dt.datetime(2026, 12, 30, 12, 0, second, tzinfo=dt.timezone.utc))
        return _chosen(outcome)

    store = {"baseline_store": "git:main:keep/old.sarif"}
    assert run(1, None, store) == {"how": "store", "location": "git:main:keep/old.sarif"}
    option = str(_FIXTURE)
    assert run(2, option, store) == {"how": "explicit", "path": option}
    assert run(3, None, {})["how"] == "automatic"


# ---- A Git ref ----
def test_a_run_folder_in_a_git_ref_gives_its_findings_record_and_carried_findings(tmp_path: Path) -> None:
    fixture = json.loads(_fixture())
    carried = json.loads(_fixture())
    carried["runs"][0]["results"][0]["partialFingerprints"]["forepass/v1"] = "c" * 64
    record = {"suppressed": [], "scope": {"excluded": []}, "suppression_entries": []}
    runner = _Git({
        "history:runs/latest/findings.sarif": json.dumps(fixture).encode(),
        "history:runs/latest/unchecked.sarif": json.dumps(carried).encode(),
        "history:runs/latest/run.json": json.dumps(record).encode(),
    })
    outcome = _scan(tmp_path, 1, baseline="git:history:runs/latest", runner=runner)
    assert _chosen(outcome) == {"how": "explicit", "location": "git:history:runs/latest"}
    # The finding of the fixture is the run's own finding, so it is not new, and the run passes.
    assert outcome.exit_code == 0
    # The run.json of the ref and its carried finding reach the comparison.
    location = baseline_location.parse("git:history:runs/latest")
    read = baseline_store.read(location, "explicit", _context(tmp_path, runner))
    assert read.view.suppressed == frozenset() and read.view.excluded == ()
    assert [code_fingerprint(result) for _, result in read.view.carried] == ["c" * 64]
    # git runs offline, on a read-only mount of the target, and the object is its own argument.
    for args in runner.reads:
        assert "--network" in args and args[args.index("--network") + 1] == "none"
        assert f"{(tmp_path / 't').resolve()}:/scan:ro" in args
        assert args[-1].startswith("history:runs/latest/") and args[-2] == "sh"


def test_a_run_json_in_a_git_ref_that_forepass_cannot_read_is_a_limit(tmp_path: Path) -> None:
    runner = _Git({"main:r/findings.sarif": _fixture(), "main:r/run.json": b"[" * 300})
    read = baseline_store.read(baseline_location.parse("git:main:r"), "explicit", _context(tmp_path, runner))
    # With no record, the comparison names the limit, as for a local run.
    assert read.view.suppressed is None and read.view.excluded is None and read.view.carried == []
    assert _scan(tmp_path, 1, baseline="git:main:r", runner=runner).exit_code == 0


def test_a_findings_file_in_a_git_ref_is_read_alone(tmp_path: Path) -> None:
    runner = _Git({"main:keep/old.sarif": _fixture()})
    outcome = _scan(tmp_path, 1, raw={"baseline_store": "git:main:keep/old.sarif"}, runner=runner)
    assert _chosen(outcome) == {"how": "store", "location": "git:main:keep/old.sarif"}
    assert [args[-1] for args in runner.reads] == ["main:keep/old.sarif"]


@pytest.mark.parametrize(("answer", "message"), [
    (3, "ForePass fetches no ref, so fetch it first"),
    (4, "larger than 512 MiB"),
    (5, "It is a folder"),
    (9, "git exited with status 9"),
    (b"not json", "is not JSON. So ForePass cannot compare with it. Name another baseline"),
    (b'{"runs": ["x"]}', "has no list of runs"),
])
def test_a_git_baseline_that_forepass_cannot_use_stops_the_run(
    tmp_path: Path, answer: bytes | int, message: str
) -> None:
    runner = _Git({"main:runs/latest/findings.sarif": answer})
    with pytest.raises(ForePassError, match=message):
        _scan(tmp_path, 1, baseline="git:main:runs/latest", runner=runner)


def test_a_git_read_that_stops_part_of_the_way_stops_the_run(tmp_path: Path) -> None:
    runner = _Git({"main:f.sarif": _fixture()}, cut=True)
    with pytest.raises(ForePassError, match="git stopped part of the way"):
        _scan(tmp_path, 1, baseline="git:main:f.sarif", runner=runner)


# ---- An HTTPS address ----
def test_an_https_baseline_needs_its_grant(tmp_path: Path) -> None:
    fetcher = _Fetcher(_fixture())
    with pytest.raises(ForePassError, match='baseline = "https" under \\[network\\]') as raised:
        _scan(tmp_path, 1, baseline=_ADDRESS, fetcher=fetcher)
    assert _SIGNATURE not in str(raised.value) and fetcher.urls == []


def test_an_https_baseline_is_read_and_its_query_reaches_no_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fetcher = _Fetcher(_fixture())
    raw = {"network": {"baseline": "https"}}
    outcome = _scan(tmp_path, 1, baseline=_ADDRESS, raw=raw, fetcher=fetcher)
    assert fetcher.urls == [_ADDRESS]
    assert _chosen(outcome) == {"how": "explicit", "location": "https://store.example/runs/latest/findings.sarif"}
    assert outcome.exit_code == 0
    from forepass import cli

    cli._print_code_outcome(outcome)
    shown = capsys.readouterr()
    for path in outcome.layout.run_dir.rglob("*"):
        if path.is_file():
            assert _SIGNATURE.encode() not in path.read_bytes(), path.name
    assert _SIGNATURE not in shown.out + shown.err


@pytest.mark.parametrize(("answer", "message"), [
    (http_fetch.FetchError("store.example answered HTTP 403 for /runs/latest/findings.sarif.", 403), "HTTP 403"),
    (b'{"runs": [{"tool": "x"}]}', "has a run with no valid tool name"),
])
def test_an_https_baseline_that_forepass_cannot_use_stops_the_run(
    tmp_path: Path, answer: bytes | Exception, message: str
) -> None:
    with pytest.raises(ForePassError, match=message) as raised:
        _scan(tmp_path, 1, baseline=_ADDRESS, raw={"network": {"baseline": "https"}}, fetcher=_Fetcher(answer))
    assert _SIGNATURE not in str(raised.value)


def test_forepass_own_fetcher_reaches_only_the_host_of_the_address(tmp_path: Path) -> None:
    location = baseline_location.parse(_ADDRESS)
    assert location.host == "store.example"
    client = http_fetch.Fetcher(hosts=frozenset({location.host}))
    with pytest.raises(http_fetch.FetchError, match="ForePass may not fetch https://other.example"):
        client.get("https://other.example/x")


class _Opener:
    """Stands for urllib's opener, and fails as the network can, quoting the whole address where it may."""

    def __init__(self, failure: Exception) -> None:
        self.failure = failure

    def open(self, request: urllib.request.Request, timeout: float) -> object:
        raise self.failure


@pytest.mark.parametrize("failure", [
    urllib.error.HTTPError(_ADDRESS, 403, f"Forbidden {_ADDRESS}", {}, None),
    urllib.error.URLError(f"no route to {_ADDRESS}"),
    TimeoutError(f"timed out reading {_ADDRESS}"),
    ValueError(f"bad address {_SIGNATURE}"),
    http_fetch.FetchError(f"store.example redirected to another host, ?{_SIGNATURE}, so ForePass stopped."),
])
def test_no_failure_of_forepass_own_fetcher_shows_the_query(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    monkeypatch.setattr(http_fetch.urllib.request, "build_opener", lambda *handlers: _Opener(failure))
    with pytest.raises(ForePassError, match="ForePass could not read the baseline https://store.example/") as raised:
        _scan(tmp_path, 1, baseline=_ADDRESS, raw={"network": {"baseline": "https"}})
    assert _SIGNATURE not in str(raised.value) and "0123456789abcdef" not in str(raised.value)


# ---- Real git and a real address ----
@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run git.")
def test_a_real_git_ref_gives_the_baseline(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=target, check=True)
    (target / "runs" / "latest").mkdir(parents=True)
    (target / "runs" / "latest" / "findings.sarif").write_bytes(_fixture())
    subprocess.run(["git", "add", "runs"], cwd=target, check=True)
    subprocess.run([*git, "commit", "-q", "-m", "history"], cwd=target, check=True)
    subprocess.run(["git", "branch", "-q", "history"], cwd=target, check=True)
    subprocess.run(["git", "rm", "-q", "-r", "runs"], cwd=target, check=True)
    subprocess.run([*git, "commit", "-q", "-m", "clean"], cwd=target, check=True)
    lock = full_lock()
    outcome = code.run_code_track(
        target=str(target), output_root=str(tmp_path / "out"), baseline="git:history:runs/latest",
        command_runner=_RealGit({"trufflehog": _HIGH}), lock=lock, config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 30, 12, 0, 1, tzinfo=dt.timezone.utc),
    )
    assert _chosen(outcome) == {"how": "explicit", "location": "git:history:runs/latest"} and outcome.exit_code == 0
    # An empty path names the root of the ref, so its findings.sarif is at the root.
    subprocess.run(["git", "checkout", "-q", "--orphan", "root"], cwd=target, check=True)
    (target / "findings.sarif").write_bytes(_fixture())
    subprocess.run(["git", "add", "findings.sarif"], cwd=target, check=True)
    subprocess.run([*git, "commit", "-q", "-m", "root"], cwd=target, check=True)
    subprocess.run(["git", "checkout", "-q", "main"], cwd=target, check=True)
    root = code.run_code_track(
        target=str(target), output_root=str(tmp_path / "out"), baseline="git:root:",
        command_runner=_RealGit({"trufflehog": _HIGH}), lock=lock, config=configuration.Configuration(raw={}),
        clock=lambda: dt.datetime(2026, 12, 30, 12, 0, 3, tzinfo=dt.timezone.utc),
    )
    assert _chosen(root) == {"how": "explicit", "location": "git:root:"} and root.exit_code == 0
    with pytest.raises(ForePassError, match="fetch it first"):
        code.run_code_track(
            target=str(target), output_root=str(tmp_path / "out"), baseline="git:no-such-ref:runs/latest",
            command_runner=_RealGit({"trufflehog": _HIGH}), lock=lock, config=configuration.Configuration(raw={}),
            clock=lambda: dt.datetime(2026, 12, 30, 12, 0, 2, tzinfo=dt.timezone.utc),
        )


class _RealGit(RoutingRunner):
    """Runs the baseline store's git container for real, and answers every other command as RoutingRunner does."""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        if baseline_store._READ_SCRIPT in args:
            return process.SubprocessRunner().run(args, timeout=timeout)
        return super().run(args, timeout=timeout)


@pytest.mark.skipif(
    os.environ.get("FOREPASS_NETWORK_TESTS") != "1", reason="Set FOREPASS_NETWORK_TESTS=1 to read the network."
)
def test_a_real_https_address_gives_the_baseline(tmp_path: Path) -> None:
    # The fixture at its last pushed commit, in this public repository.
    relative = _FIXTURE.relative_to(_REPO).as_posix()
    commit = subprocess.run(["git", "log", "-1", "--format=%H", "origin/main", "--", relative], cwd=_REPO,
                            capture_output=True, text=True).stdout.strip()
    if not commit:
        pytest.skip("The fixture is not pushed yet.")
    address = f"https://raw.githubusercontent.com/priyavijaikalyan2007/forepass/{commit}/{relative}"
    outcome = _scan(tmp_path, 1, baseline=address, raw={"network": {"baseline": "https"}})
    assert _chosen(outcome)["location"] == address and outcome.exit_code == 0
