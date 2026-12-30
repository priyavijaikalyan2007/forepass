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
import re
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
    """Answers the git and bucket containers of the baseline store from a table of each object to bytes or an exit.

    A git object is "<ref>:<path>", and a bucket object is "s3://<bucket>/<path>" or "gs://<bucket>/<path>".
    """

    def __init__(self, files: Mapping[str, bytes | int], *, cut: bool = False) -> None:
        super().__init__({"trufflehog": _HIGH})
        self.files = dict(files)
        self.cut = cut
        self.reads: list[Sequence[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        scripts = (baseline_store._READ_SCRIPT, baseline_store._S3_SCRIPT, baseline_store._GCS_SCRIPT)
        if any(script in args for script in scripts):
            self.reads.append(args)
            key = f"s3://{args[-2]}/{args[-1]}" if baseline_store._S3_SCRIPT in args else args[-1]
            answer = self.files.get(key, 3)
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


def _context(tmp_path: Path, runner: process.CommandRunner, raw: dict | None = None,
             environ: Mapping[str, str] | None = None) -> baseline_store.Context:
    target = tmp_path / "t"
    target.mkdir(exist_ok=True)
    (tmp_path / "home").mkdir(exist_ok=True)
    return baseline_store.Context(target, configuration.Configuration(raw=raw or {}), full_lock(), runner,
                                  home=tmp_path / "home", environ=environ or {})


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
    ("s3://example-forepass/runs/latest/", baseline_location.S3, "s3://example-forepass/runs/latest"),
    ("gs://example_forepass.example/keep/old.sarif", baseline_location.GCS,
     "gs://example_forepass.example/keep/old.sarif"),
    ("s3://example-forepass", baseline_location.S3, "s3://example-forepass/"),
])
def test_each_location_parses_and_shows_no_query(value: str, kind: str, shown: str) -> None:
    location = baseline_location.parse(value)
    assert location.kind == kind and location.shown == shown


@pytest.mark.parametrize("value", [
    "", "git:-x:a", "git:main", "git:main:../a", "git:main:a//b", "git:a..b:x", "git:main.lock:x", "git:main:a\\b",
    "http://store.example/f.sarif", "https://user:pass@store.example/f.sarif", "https://store.example/",
    "https://store.example/a b", "https://store.example:99999/f", "s3://ab/key", "s3://Bucket/key",
    "s3://a..b/key", "s3://bucket/a*b", "gs://bucket/a[0]", "gs://bucket/a?b", "s3://bucket/a#b", "s3://bucket/../a",
    "gs://bucket/a//b", "gs://bucket/a\\b", "S3://bucket/key", "gs://-bucket/key",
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


# ---- A bucket ----
_S3 = {"network": {"baseline": "s3"}}
_GCS = {"network": {"baseline": "gcs"}}


@pytest.mark.parametrize(("value", "raw", "grant"), [
    ("s3://example-forepass/f.sarif", {}, '"s3"'),
    ("s3://example-forepass/f.sarif", {"network": {"baseline": "https"}}, '"s3"'),
    ("gs://example-forepass/f.sarif", _S3, '"gcs"'),
])
def test_a_bucket_needs_its_own_grant(tmp_path: Path, value: str, raw: dict, grant: str) -> None:
    runner = _Git({})
    with pytest.raises(ForePassError, match=f"baseline = {grant} under"):
        baseline_store.read(baseline_location.parse(value), "explicit", _context(tmp_path, runner, raw))
    assert runner.reads == []


@pytest.mark.parametrize(("value", "raw"), [("s3://example-forepass/runs/latest", _S3),
                                            ("gs://example-forepass/runs/latest", _GCS)])
def test_a_run_folder_in_a_bucket_gives_its_findings_record_and_carried_findings(
    tmp_path: Path, value: str, raw: dict
) -> None:
    carried = json.loads(_fixture())
    carried["runs"][0]["results"][0]["partialFingerprints"]["forepass/v1"] = "c" * 64
    record = {"suppressed": [], "scope": {"excluded": []}, "suppression_entries": []}
    runner = _Git({
        f"{value}/findings.sarif": _fixture(), f"{value}/unchecked.sarif": json.dumps(carried).encode(),
        f"{value}/run.json": json.dumps(record).encode(),
    })
    read = baseline_store.read(baseline_location.parse(value), "store", _context(tmp_path, runner, raw))
    assert read.record == {"how": "store", "location": value}
    assert read.view.suppressed == frozenset() and read.view.excluded == ()
    assert [code_fingerprint(result) for _, result in read.view.carried] == ["c" * 64]


@pytest.mark.parametrize(("value", "raw"), [("s3://example-forepass/runs/latest", _S3),
                                            ("gs://example-forepass/keep/old.sarif", _GCS)])
def test_a_whole_run_takes_a_bucket_baseline_from_the_option_or_the_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str, raw: dict
) -> None:
    # A whole run builds its own context, from the real home and environment, so both are the test's own here.
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    name = value if value.endswith(".sarif") else f"{value}/findings.sarif"
    runner = _Git({name: _fixture()})
    option = _scan(tmp_path, 1, baseline=value, raw=raw, runner=runner)
    assert _chosen(option) == {"how": "explicit", "location": value} and option.exit_code == 0
    stored = _scan(tmp_path, 2, raw={**raw, "baseline_store": value}, runner=runner)
    assert _chosen(stored) == {"how": "store", "location": value} and stored.exit_code == 0


def test_a_java_test_track_takes_a_bucket_baseline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from forepass.runners import base
    from forepass.runners.code_security import pit
    from forepass.tracks import java_tests

    class _Quiet:
        name = "mutate"
        tool_id = "pit"

        def run(self, context: base.RunnerContext) -> base.RunnerResult:
            return base.RunnerResult(tool_id="pit", status=base.RunnerStatus.RAN, sarif=json.loads(_fixture()))

    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "t").mkdir()
    outcome = java_tests.run_java_test_track(
        track="mutate", target=str(tmp_path / "t"), output_root=str(tmp_path / "out"),
        make_runner=lambda *_args: _Quiet(), resolve_slice=lambda _config: pit.Slice(),
        command_runner=_Git({"s3://example-forepass/f.sarif": _fixture()}), lock=full_lock(),
        config=configuration.Configuration(raw={**_S3, "baseline_store": "s3://example-forepass/f.sarif"}),
        clock=lambda: dt.datetime(2026, 12, 30, 12, 0, 1, tzinfo=dt.timezone.utc))
    assert _chosen(outcome) == {"how": "store", "location": "s3://example-forepass/f.sarif"}


def test_a_run_with_no_bucket_baseline_never_needs_a_cloud_image(tmp_path: Path) -> None:
    class _Watching(RoutingRunner):
        def __init__(self) -> None:
            super().__init__({"trufflehog": _HIGH})
            self.seen: list[Sequence[str]] = []

        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            self.seen.append(args)
            return super().run(args, timeout=timeout)

    runner = _Watching()
    for second in (1, 2):
        _scan(tmp_path, second, runner=runner)
    lock = full_lock()
    images = {lock.get(tool).source for tool in (baseline_store.AWS_TOOL_ID, baseline_store.GOOGLE_TOOL_ID)}
    assert runner.seen and not any(image in args for args in runner.seen for image in images)


def test_an_optional_file_that_a_bucket_lacks_is_left_out(tmp_path: Path) -> None:
    runner = _Git({"gs://example-forepass/r/findings.sarif": _fixture()})
    read = baseline_store.read(baseline_location.parse("gs://example-forepass/r"), "store",
                               _context(tmp_path, runner, _GCS))
    assert read.view.carried == [] and read.view.suppressed is None and len(runner.reads) == 3


@pytest.mark.parametrize(("answer", "message"), [
    (3, "The bucket holds no such file"),
    (4, "larger than 512 MiB"),
    (6, "s3:GetObject on the files, and s3:ListBucket"),
    (7, "passes AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_PROFILE, AWS_REGION by name"),
    (2, "The AWS command-line tool exited with status 2"),
    (b"[", "is not JSON"),
])
def test_an_s3_read_that_forepass_cannot_use_stops_the_run(tmp_path: Path, answer: bytes | int, message: str) -> None:
    runner = _Git({"s3://example-forepass/f.sarif": answer})
    with pytest.raises(ForePassError, match=message):
        baseline_store.read(baseline_location.parse("s3://example-forepass/f.sarif"), "explicit",
                            _context(tmp_path, runner, _S3))


@pytest.mark.parametrize(("answer", "message"), [
    (6, "storage.objects.get on the files, and storage.objects.list"),
    (7, "mounts ~/.config/gcloud read-only, and the key file that GOOGLE_APPLICATION_CREDENTIALS names"),
    (6.5, "The Google Cloud command-line tool stopped part of the way"),
])
def test_a_gcs_read_that_forepass_cannot_use_stops_the_run(tmp_path: Path, answer: float, message: str) -> None:
    files = {"gs://example-forepass/f.sarif": _fixture() if answer == 6.5 else int(answer)}
    runner = _Git(files, cut=answer == 6.5)
    with pytest.raises(ForePassError, match=message):
        baseline_store.read(baseline_location.parse("gs://example-forepass/f.sarif"), "explicit",
                            _context(tmp_path, runner, _GCS))


def test_the_aws_tool_gets_the_credentials_folder_read_only_and_the_variables_by_name(tmp_path: Path) -> None:
    runner = _Git({"s3://example-forepass/f.sarif": _fixture()})
    context = _context(tmp_path, runner, _S3)
    (tmp_path / "home" / ".aws").mkdir()
    baseline_store.read(baseline_location.parse("s3://example-forepass/f.sarif"), "explicit", context)
    (args,) = runner.reads
    assert f"{(tmp_path / 'home' / '.aws').resolve()}:/creds/aws:ro" in args
    for name in baseline_store.AWS_VARIABLES:
        assert args[args.index(name) - 1] == "-e"
    # No value reaches the command line, and the tool reaches the cloud through the runtime's own network.
    assert not any(arg.startswith("AWS_") and "=" in arg for arg in args) and "--network" not in args
    assert args[-3:] == ["sh", "example-forepass", "f.sarif"]
    assert "HOME=/tmp" in args and "--user" in args


def test_with_no_credentials_folder_the_aws_tool_gets_no_mount(tmp_path: Path) -> None:
    runner = _Git({"s3://example-forepass/f.sarif": _fixture()})
    baseline_store.read(baseline_location.parse("s3://example-forepass/f.sarif"), "explicit",
                        _context(tmp_path, runner, _S3))
    assert not any(":/creds" in arg for arg in runner.reads[0])


def test_the_google_tool_gets_its_folder_and_the_key_file_read_only(tmp_path: Path) -> None:
    runner = _Git({"gs://example-forepass/f.sarif": _fixture()})
    key = tmp_path / "key.json"
    key.write_text("{}", encoding="utf-8")
    context = _context(tmp_path, runner, _GCS, {"GOOGLE_APPLICATION_CREDENTIALS": str(key)})
    (tmp_path / "home" / ".config" / "gcloud").mkdir(parents=True)
    baseline_store.read(baseline_location.parse("gs://example-forepass/f.sarif"), "explicit", context)
    (args,) = runner.reads
    assert f"{(tmp_path / 'home' / '.config' / 'gcloud').resolve()}:/creds/gcloud:ro" in args
    assert f"{key.resolve()}:/creds/key.json:ro" in args
    assert "CLOUDSDK_CORE_DISABLE_PROMPTS=1" in args and "CLOUDSDK_CORE_DISABLE_FILE_LOGGING=1" in args
    assert args[-1] == "gs://example-forepass/f.sarif" and "--network" not in args


def test_a_key_variable_that_names_no_file_stops_the_run_and_never_shows_the_path(tmp_path: Path) -> None:
    runner = _Git({})
    missing = str(tmp_path / "secret-folder" / "key.json")
    context = _context(tmp_path, runner, _GCS, {"GOOGLE_APPLICATION_CREDENTIALS": missing})
    with pytest.raises(ForePassError, match="GOOGLE_APPLICATION_CREDENTIALS names no file") as raised:
        baseline_store.read(baseline_location.parse("gs://example-forepass/f.sarif"), "explicit", context)
    assert "secret-folder" not in str(raised.value) and runner.reads == []


def test_each_bucket_script_keeps_the_tool_s_error_text_in_the_container() -> None:
    for script in (baseline_store._S3_SCRIPT, baseline_store._GCS_SCRIPT):
        # Each call of the tool sends its error text to a file of the container, which no output reads.
        calls = re.findall(r"\b(?:aws|gcloud) (?:s3api|s3|storage|auth)\b[^;|]*", script)
        assert len(calls) == 2 + (script is baseline_store._GCS_SCRIPT)
        assert all("2>$E" in call for call in calls), calls
        assert "cat $E" not in script and ">&2" not in script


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


_REAL_CLOUD = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1" or os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
    reason="Set FOREPASS_IMAGE_TESTS=1 and FOREPASS_NETWORK_TESTS=1 to run the cloud tools.",
)


def _real_read(tmp_path: Path, value: str, raw: dict, home: Path, environ: Mapping[str, str] | None = None) -> str:
    (tmp_path / "t").mkdir(exist_ok=True)
    context = baseline_store.Context(tmp_path / "t", configuration.Configuration(raw=raw), full_lock(),
                                     process.SubprocessRunner(), home=home, environ=environ or {})
    with pytest.raises(ForePassError) as raised:
        baseline_store.read(baseline_location.parse(value), "explicit", context)
    return str(raised.value)


@_REAL_CLOUD
def test_the_real_aws_tool_tells_no_credentials_from_a_refused_read(tmp_path: Path) -> None:
    # A public bucket of the AWS Open Data program, read with no credentials and then with made-up ones.
    value = "s3://noaa-ghcn-pds/forepass/findings.sarif"
    (tmp_path / "empty").mkdir()
    assert "The AWS tool found no credentials" in _real_read(tmp_path, value, _S3, tmp_path / "empty")
    folder = tmp_path / "home" / ".aws"
    folder.mkdir(parents=True)
    (folder / "credentials").write_text(
        "[default]\naws_access_key_id = AKIAEXAMPLEEXAMPLE00\n"
        "aws_secret_access_key = exampleexampleexampleexampleexample00000\n", encoding="utf-8",
    )
    before = sorted(path.name for path in folder.rglob("*"))
    assert "S3 refused the read" in _real_read(tmp_path, value, _S3, tmp_path / "home")
    # The folder is mounted read-only and copied, so the tool's caches never reach the user's files.
    assert sorted(path.name for path in folder.rglob("*")) == before


@_REAL_CLOUD
def test_the_real_google_tool_reads_a_copy_of_its_folder_and_a_key_file(tmp_path: Path) -> None:
    value = "gs://gcp-public-data-landsat/forepass/findings.sarif"
    folder = tmp_path / "home" / ".config" / "gcloud"
    (folder / "configurations").mkdir(parents=True)
    (folder / "configurations" / "config_default").write_text("[core]\n", encoding="utf-8")
    (folder / "logs").mkdir()
    before = sorted(path.name for path in folder.rglob("*"))
    assert "The Google Cloud tool found no credentials" in _real_read(tmp_path, value, _GCS, tmp_path / "home")
    assert sorted(path.name for path in folder.rglob("*")) == before
    key = tmp_path / "key.json"
    key.write_text('{"type": "service_account", "private_key": "x", "client_email": "a@example.com",'
                   ' "token_uri": "https://oauth2.googleapis.com/token"}', encoding="utf-8")
    environ = {"GOOGLE_APPLICATION_CREDENTIALS": str(key)}
    assert "The Google Cloud tool found no credentials" in _real_read(tmp_path, value, _GCS, tmp_path / "home",
                                                                      environ)


# A stand-in for each cloud tool, which answers as the real tool did in a probe on 30 December 2026: the same error
# text on standard error and the same exit status. The script of the baseline store then runs in the tool's own image.
_STUBS = {
    "aws": """#!/bin/sh
case "$CASE" in
404) echo "aws: [ERROR]: An error occurred (404) when calling the HeadObject operation: Not Found" >&2; exit 254;;
403) echo "aws: [ERROR]: An error occurred (403) when calling the HeadObject operation: Forbidden" >&2; exit 254;;
400) echo "aws: [ERROR]: An error occurred (400) when calling the HeadObject operation: Bad Request" >&2; exit 254;;
none) echo 'aws: [ERROR]: Unable to locate credentials. You can configure credentials by running "aws login".' >&2
  exit 253;;
other) echo "Could not connect to the endpoint URL" >&2; exit 255;;
big) echo 536870913;;
text) echo None;;
home) [ -f "$HOME/.aws/credentials" ] && mkdir -p "$HOME/.aws/cli/cache" || exit 253
  if [ "$1" = s3api ]; then echo 5; else printf hello; fi;;
short) if [ "$1" = s3api ]; then echo 5; else printf hel; fi;;
esac
""",
    "gcloud": """#!/bin/sh
case "$CASE" in
404) echo "ERROR: (gcloud.storage.objects.describe) gs://b/k not found: 404." >&2; exit 1;;
403) echo "ERROR: (gcloud.storage.objects.describe) HTTPError 403: a@example.com does not have storage.objects.get" \
  "access to the Google Cloud Storage object." >&2; exit 1;;
none) echo "ERROR: (gcloud.storage.objects.describe) You do not currently have an active account selected." >&2
  exit 1;;
other) echo "ERROR: gcloud crashed (ConnectionError)" >&2; exit 1;;
big) echo 536870913;;
text) echo None;;
home) [ -f "$CLOUDSDK_CONFIG/configurations/config_default" ] && [ ! -e "$CLOUDSDK_CONFIG/logs" ] \
  && mkdir -p "$CLOUDSDK_CONFIG/cache" || exit 1
  if [ "$2" = objects ]; then echo 5; else printf hello; fi;;
short) if [ "$2" = objects ]; then echo 5; else printf hel; fi;;
esac
""",
}


@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run images.")
@pytest.mark.parametrize("tool", ["aws", "gcloud"])
@pytest.mark.parametrize(("case", "status"), [
    ("404", 3), ("403", 6), ("none", 7), ("other", 2), ("big", 4), ("text", 2), ("home", 0), ("short", 0),
    ("400", None),
])
def test_each_bucket_script_tells_each_answer_of_its_tool_apart(
    tmp_path: Path, tool: str, case: str, status: int | None
) -> None:
    if case == "400" and tool == "gcloud":
        pytest.skip("Only S3 answers a refused credential with HTTP 400.")
    stub = tmp_path / "stub"
    stub.mkdir()
    (stub / tool).write_text(_STUBS[tool], encoding="utf-8")
    (stub / tool).chmod(0o755)
    home = tmp_path / "home"
    folder = home / (".aws" if tool == "aws" else ".config/gcloud")
    (folder / "configurations").mkdir(parents=True)
    (folder / ("credentials" if tool == "aws" else "configurations/config_default")).write_text("x", encoding="utf-8")
    (folder / "logs").mkdir()
    value = "s3://example-forepass/f.sarif" if tool == "aws" else "gs://example-forepass/f.sarif"
    raw = _S3 if tool == "aws" else _GCS
    lock = full_lock()
    context = baseline_store.Context(tmp_path, configuration.Configuration(raw=raw), lock, _Recorder(), home=home,
                                     environ={})
    with pytest.raises(_Stop):
        baseline_store.read(baseline_location.parse(value), "explicit", context)
    args = list(context.command_runner.argv)
    # The stub stands first on the PATH, and the container runs offline.
    image = args.index(next(arg for arg in args if arg.startswith(("amazon/", "gcr.io/"))))
    args[image:image] = ["-v", f"{stub}:/stub:ro", "-e", "PATH=/stub:/usr/local/bin:/usr/bin:/bin:/usr/sbin",
                         "-e", f"CASE={case}", "--network", "none"]
    result = process.SubprocessRunner().run(args, timeout=120)
    assert result.exit_code == (7 if status is None else status), (result.exit_code, result.stderr[-300:])
    # Only the exit status and the bytes leave the container: none of the tool's error text does.
    assert "ERROR" not in result.stdout + result.stderr and "Forbidden" not in result.stdout + result.stderr
    if case == "home":
        assert result.stdout == f"5\n{base64.b64encode(b'hello').decode()}\n"
        # The tool wrote its cache in the copy, and the user's folder did not change.
        assert sorted(path.name for path in folder.rglob("*")) == sorted(
            ["configurations", "logs", "credentials" if tool == "aws" else "config_default"]
        )
    if case == "short":
        size, _, encoded = result.stdout.partition("\n")
        assert int(size) != len(base64.b64decode(encoded))


class _Stop(Exception):
    pass


class _Recorder:
    """Keeps the command that the baseline store would run, and stops the read there."""

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.argv = list(args)
        raise _Stop()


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
