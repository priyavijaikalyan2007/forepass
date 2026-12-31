# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: a430df1c-5bb4-4718-ba55-8ff9e0f12255
# Created: 2026

# COMPONENT: ForePassTestVmTests
# PURPOSE: Tests the test VM's host side, `forepass init`, and the helper's checks, with no VM (#466).
# RELATES: [[ForePassTestVmHost]] [[ForePassTestVmHelper]] [[ForePassInit]]

import importlib.util
import io
import json
import os
import re
import tarfile
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

from forepass import cli
from forepass.core import process, test_vm
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.tracks import test_vm_init
from tool_outputs import built_labels

_HELPER = Path(__file__).resolve().parents[3] / "containers" / "test-vm" / "forepass_vm.py"
_TEMPLATE = _HELPER.parent / "forepass-tests.yaml"


def _helper() -> ModuleType:
    spec = importlib.util.spec_from_file_location("forepass_vm", _HELPER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Runner:
    """Answers each command by its first words, and records each one."""

    def __init__(self, answers: dict[tuple[str, ...], Callable[[list[str]], process.CommandResult]]) -> None:
        self.answers = answers
        self.calls: list[list[str]] = []

    def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(argv))
        for prefix, answer in sorted(self.answers.items(), key=lambda item: -len(item[0])):
            if tuple(argv[:len(prefix)]) == prefix or _helper_words(argv)[:len(prefix)] == prefix:
                return answer(list(argv))
        return process.CommandResult(0, "", "")


def _helper_words(argv: list[str]) -> tuple[str, ...]:
    """Returns the helper's own words of a limactl shell command, such as ("probe", "run-1", ...)."""
    if "sudo" in argv and "forepass_vm.py" in " ".join(argv):
        index = next(i for i, item in enumerate(argv) if item.endswith("forepass_vm.py"))
        return ("helper", *argv[index + 1:])
    return ()


def _ok(stdout: str = "") -> Callable[[list[str]], process.CommandResult]:
    return lambda _argv: process.CommandResult(0, stdout, "")


_LIST = json.dumps({"name": "forepass-tests", "status": "Running", "cpus": 4, "dir": "/lima/forepass-tests"}) + "\n"


def test_the_state_comes_from_limactl_list() -> None:
    runner = _Runner({("limactl", "list"): _ok(json.dumps({"name": "other"}) + "\n" + _LIST)})
    expected = test_vm.VmState(exists=True, status="Running", cpus=4, folder="/lima/forepass-tests")
    assert test_vm.state(runner) == expected
    assert test_vm.state(_Runner({("limactl", "list"): _ok("")})) == test_vm.VmState(exists=False)


@pytest.mark.parametrize(("output", "ok"), [("limactl version 2.3.1", True), ("limactl version 3.0.0", True),
                                            ("limactl version 2.2.9", False), ("", False)])
def test_lima_must_be_2_3_or_later(output: str, ok: bool) -> None:
    runner = _Runner({("limactl", "--version"): _ok(output)})
    if ok:
        test_vm.check_lima(runner)
    else:
        with pytest.raises(test_vm.TestVmError, match="Lima 2.3 or later"):
            test_vm.check_lima(runner)


def test_init_refuses_a_host_that_is_not_macos() -> None:
    with pytest.raises(test_vm.TestVmError, match="only on macOS"):
        test_vm.create(_Runner({}), cpus=4, memory_gib=8, disk_gib=40, replace=False, progress=print,
                       platform="linux")


def test_init_keeps_a_vm_that_exists_unless_told_to_replace_it() -> None:
    answers = {("limactl", "--version"): _ok("limactl version 2.3.1"), ("limactl", "list"): _ok(_LIST)}
    with pytest.raises(test_vm.TestVmError, match="--replace"):
        test_vm.create(_Runner(answers), cpus=4, memory_gib=8, disk_gib=40, replace=False, progress=print,
                       platform="darwin")
    runner = _Runner(answers)
    test_vm.create(runner, cpus=2, memory_gib=6, disk_gib=30, replace=True, progress=lambda _line: None,
                   platform="darwin")
    commands = [call[:2] for call in runner.calls]
    assert commands.index(["limactl", "delete"]) < commands.index(["limactl", "create"])
    create = next(call for call in runner.calls if call[:2] == ["limactl", "create"])
    assert {"--name=forepass-tests", "--tty=false", "--cpus=2", "--memory=6", "--disk=30"} <= set(create)
    assert create[-1].endswith("containers/test-vm/forepass-tests.yaml")


def test_the_vm_settings_share_nothing_with_the_host() -> None:
    text = _TEMPLATE.read_text(encoding="utf-8")
    for line in ("vmType: vz", "plain: true", "mounts: []", "hostLoopback: false", "minimumLimaVersion: 2.3.0"):
        assert line in text
    # The user approved these packages, at these versions, on 26 December 2026. No root Docker comes in.
    for package in ('"podman=4.9.3+ds1-1ubuntu0.2"', '"docker-registry=2.8.2+ds1-1ubuntu0.24.04.3"'):
        assert package in text
    assert "docker.io" not in text.split("provision:")[1].split("apt-get purge")[0].replace("docker.io/", "")
    assert "systemctl mask --now systemd-resolved.service" in text


def test_the_tar_for_the_vm_holds_no_link(tmp_path: Path) -> None:
    source = tmp_path / "work"
    (source / "src").mkdir(parents=True)
    (source / "src" / "A.java").write_text("class A {}", encoding="utf-8")
    (source / "src" / "secret").symlink_to("/etc/hosts")
    (source / "outside").symlink_to(tmp_path, target_is_directory=True)
    target = tmp_path / "work.tar"
    assert test_vm.build_tar(source, target) == 2
    with tarfile.open(target) as archive:
        assert sorted(archive.getnames()) == ["src", "src/A.java"]
        assert all(member.isreg() or member.isdir() for member in archive)


def _tar(*members: tuple[str, bytes, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == b"link":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
            else:
                info.size = len(data)
            archive.addfile(info, io.BytesIO(data) if kind != b"link" else None)
    return buffer.getvalue()


def test_named_results_keep_plain_regular_files_under_the_named_entries() -> None:
    data = _tar(("fuzz.log", b"log", b""), ("new/crash-" + "a" * 40, b"FUZZ", b""), ("corpus/t/x", b"1", b""),
                ("corpus/t/link", b"", b"link"), ("other/file", b"x", b""), ("new/../escape", b"x", b""),
                ("new/.hidden", b"x", b""), ("results.json", b'{"truncated": true}', b""))
    files, _images, _others, truncated = test_vm.read_named_result(data, ["fuzz.log", "new", "corpus"])
    assert files == {"fuzz.log": b"log", "new/crash-" + "a" * 40: b"FUZZ", "corpus/t/x": b"1"}
    assert truncated
    # Without named entries, a step gets PIT's fixed files only.
    assert test_vm.read_result(data) == ({}, (), 0)


def test_the_helper_selects_named_results_within_its_limits() -> None:
    helper = _helper()
    assert helper.valid_result_name("corpus/demo.T/parse/abc") and not helper.valid_result_name("a/../b")
    assert not helper.valid_result_name("/etc/passwd") and not helper.valid_result_name("a/" * 9 + "b")
    data = _tar(("new/crash-1", b"x" * 10, b""), ("new/link", b"", b"link"), ("new/big", b"y" * 30, b""))
    helper.RESULT_FILE_LIMIT = 20
    kept, truncated = helper.select_results(data)
    assert kept == [("new/crash-1", b"x" * 10)] and truncated
    assert helper.select_results(data[:300]) == ([], True)
    assert helper.select_results(data[:1100])[0] == [("new/crash-1", b"x" * 10)]


def test_a_result_keeps_only_its_known_regular_files() -> None:
    images = json.dumps({"served": [{"name": "docker.io/library/postgres:16-alpine", "digest": "sha256:" + "b" * 64},
                                    {"name": "evil name\n# heading", "digest": "sha256:" + "c" * 64},
                                    {"name": "docker.io/library/redis:8", "digest": "md5:x"}],
                         "more": 0, "unverified": 1})
    data = _tar(("log.txt", b"log", b""), ("report/mutations.xml", b"<mutations/>", b""),
                ("../escape", b"x", b""), ("report/other.xml", b"x", b""), ("images.json", images.encode(), b""))
    files, found, others = test_vm.read_result(data)
    assert files == {"log.txt": b"log", "report/mutations.xml": b"<mutations/>"}
    assert found == (("docker.io/library/postgres:16-alpine", "sha256:" + "b" * 64),)
    # The helper counted one, and the host drops two malformed entries.
    assert others == 3
    linked, _, _ = test_vm.read_result(_tar(("log.txt", b"", b"link")))
    assert linked == {}
    assert test_vm.read_result(b"not a tar") == ({}, (), 0)


def test_the_host_and_the_helper_agree_on_the_result_files_and_paths() -> None:
    helper = _helper()
    assert helper.RESULT_FILES == test_vm.RESULT_FILES
    assert str(helper.SOCKET) == test_vm.SOCKET and str(helper.WORK) == test_vm.WORK and str(helper.PIT) == test_vm.OUT
    assert test_vm.TESTER_USER == f"{helper.TESTER_UID}:{helper.TESTER_UID}"


def test_the_helper_takes_only_job_names_that_forepass_makes(monkeypatch: pytest.MonkeyPatch) -> None:
    helper = _helper()
    monkeypatch.setenv("SUDO_USER", "lima")
    for name in ("../etc", "run-1;rm", "Run-1", "", "a" * 65):
        with pytest.raises(SystemExit, match="not valid"):
            helper._job(name)
    monkeypatch.setenv("SUDO_USER", "tester")
    with pytest.raises(SystemExit, match="through sudo"):
        helper._job("run-1")


def test_the_helper_rules_cover_tester_and_its_whole_subuid_range() -> None:
    helper = _helper()
    assert helper.RANGES == ((2000, 2000), (200000, 265535))
    assert helper._tester_uid(2000) and helper._tester_uid(201233) and helper._tester_uid(265535)
    assert not helper._tester_uid(0) and not helper._tester_uid(501) and not helper._tester_uid(1000)
    assert not helper._tester_uid(265536)


def test_the_helper_finds_a_missing_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    helper = _helper()
    good = {"OUTPUT": "-P OUTPUT ACCEPT\n-A OUTPUT -j FOREPASS-TESTER\n",
            "FOREPASS-TESTER": "-A FOREPASS-TESTER -m owner --uid-owner 2000 -j REJECT\n"
                               "-A FOREPASS-TESTER -m owner --uid-owner 200000-265535 -j REJECT\n"}
    tables = {"iptables": dict(good), "ip6tables": dict(good)}

    class Done:
        def __init__(self, stdout: str) -> None:
            self.stdout, self.returncode = stdout, 0

    monkeypatch.setattr(helper.subprocess, "run", lambda argv, **_: Done(tables[argv[0]][argv[-1]]))
    assert helper.firewall_problems() == []
    tables["ip6tables"]["OUTPUT"] = "-P OUTPUT ACCEPT\n-A OUTPUT -j ACCEPT\n-A OUTPUT -j FOREPASS-TESTER\n"
    tables["iptables"]["FOREPASS-TESTER"] = good["FOREPASS-TESTER"].splitlines()[0]
    problems = helper.firewall_problems()
    assert "ip6tables: the first OUTPUT rule is not the jump to FOREPASS-TESTER" in problems
    assert "iptables: no REJECT rule for the uids 200000-265535" in problems


class _Vm:
    """A fake VM: answers limactl and the helper, and writes the files that limactl copy would bring back."""

    def __init__(self, tmp_path: Path, probe: dict[str, object], status: str = "Running") -> None:
        self.tmp_path, self.probe, self.status = tmp_path, probe, status
        self.calls: list[list[str]] = []

    def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(argv))
        words = _helper_words(argv)
        if argv[:2] == ["limactl", "list"]:
            folder = self.tmp_path / "lima" / "forepass-tests"
            folder.mkdir(parents=True, exist_ok=True)
            return process.CommandResult(0, json.dumps({"name": "forepass-tests", "status": self.status,
                                                        "cpus": 6, "dir": str(folder)}) + "\n", "")
        if argv[-2:] == ["printenv", "HOME"]:
            return process.CommandResult(0, "/home/lima.guest\n", "")
        if argv[:3] == ["docker", "image", "inspect"]:
            if "{{json .Config.Labels}}" in argv:
                return process.CommandResult(0, built_labels(argv[-1]), "")
            return process.CommandResult(0, "sha256:" + "c" * 64 + "\n", "")
        if words[:2] == ("helper", "has-image"):
            return process.CommandResult(1, "", "")
        if argv[:2] == ["limactl", "copy"] and argv[2].startswith("forepass-tests:"):
            source, target = argv[2], Path(argv[3])
            if source.endswith("probe.json"):
                target.write_text(json.dumps(self.probe), encoding="utf-8")
            elif source.endswith("exit.json"):
                target.write_text(json.dumps({"code": 0, "timed_out": False}), encoding="utf-8")
            elif source.endswith("result.tar"):
                target.write_bytes(_tar(("log.txt", b">> Generated 1", b"")))
            return process.CommandResult(0, "", "")
        if words[:2] == ("helper", "probe"):
            return process.CommandResult(3 if self.probe.get("problems") else 0, "", "")
        return process.CommandResult(0, "", "")


def _safe_probe() -> dict[str, object]:
    return {"problems": [], "results": {"default network": ["closed internet", "closed dns-name"]},
            "control": "open"}


def test_a_second_session_waits_for_none_and_says_the_vm_is_busy(tmp_path: Path) -> None:
    (tmp_path / "work").mkdir()
    first = test_vm.Session(runner=_Vm(tmp_path, _safe_probe()), runtime="docker", pull=False, scratch=tmp_path)
    first.open("forepass/pit:1.31.0-jdk25", tmp_path / "work")
    second = test_vm.Session(runner=_Vm(tmp_path, _safe_probe()), runtime="docker", pull=False, scratch=tmp_path)
    with pytest.raises(test_vm.TestVmError, match="Another ForePass run uses the test VM"):
        second.open("forepass/pit:1.31.0-jdk25", tmp_path / "work")
    first.close()
    second.open("forepass/pit:1.31.0-jdk25", tmp_path / "work")
    second.close()


def test_the_helper_counts_only_images_that_a_mirror_served(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    helper = _helper()
    monkeypatch.setattr(helper, "STATE", tmp_path)
    served = "sha256:" + "b" * 64
    revision = (tmp_path / "mirrors/dockerhub/docker/registry/v2/repositories/library/postgres/_manifests/revisions"
                / "sha256" / ("b" * 64))
    revision.mkdir(parents=True)
    (revision / "link").write_text(served)
    listing = json.dumps([
        {"Names": ["docker.io/library/postgres:16-alpine"], "Digest": served},
        {"Names": ["docker.io/library/postgres:latest"], "Digest": "sha256:" + "d" * 64},
        {"Names": ["docker.io/forepass/pit:1.31.0-jdk25"], "Digest": "sha256:" + "a" * 64},
        {"Names": ["docker.io/library/../../etc:x"], "Digest": served},
        {"Names": ["registry.example/x:1"], "Digest": served},
    ])
    assert helper.served_images(listing) == {
        "served": [{"name": "docker.io/library/postgres:16-alpine", "digest": served}], "more": 0, "unverified": 3}


def test_a_session_sends_the_helper_and_the_build_then_probes(tmp_path: Path) -> None:
    work = tmp_path / "work"
    (work / "src").mkdir(parents=True)
    (work / "src" / "A.class").write_bytes(b"x")
    vm = _Vm(tmp_path, _safe_probe(), status="Stopped")
    session = test_vm.Session(runner=vm, runtime="docker", pull=True, scratch=tmp_path)
    session.open("forepass/pit:1.31.0-jdk25", work)
    words = [_helper_words(call)[:2] for call in vm.calls if _helper_words(call)]
    assert words == [("helper", "has-image"), ("helper", "prepare"), ("helper", "probe")]
    prepare = next(_helper_words(call) for call in vm.calls if _helper_words(call)[:2] == ("helper", "prepare"))
    assert prepare[2].startswith("run-") and prepare[3] == "pull"
    assert ["limactl", "start", "--tty=false", "forepass-tests"] in vm.calls
    assert any(call[:2] == ["docker", "save"] for call in vm.calls)
    helper_copy = next(call for call in vm.calls if call[:2] == ["limactl", "copy"] and call[2].endswith(".py"))
    assert helper_copy[-1] == "forepass-tests:/home/lima.guest/forepass/"
    assert session.probe == test_vm.Probe(checks=2, control="open") and session.cpus == 6
    result = session.run_step(0, ["podman", "run", "x"], {"classpath.txt": b"/work/a.jar\n"}, 60)
    assert result.files == {"log.txt": b">> Generated 1"} and result.exit_code == 0
    session.close()
    assert _helper_words(vm.calls[-2])[:2] == ("helper", "finish") and vm.calls[-1] == ["limactl", "stop",
                                                                                           "forepass-tests"]
    # Every argument to the helper is a fixed word, the job name, an image ID, an address, or a port, so the
    # shell that limactl shell runs in the VM sees no character that it treats as special.
    for call in vm.calls:
        for item in _helper_words(call)[1:]:
            assert re.fullmatch(r"[A-Za-z0-9._:-]+", item), item


def test_a_probe_that_finds_a_route_out_stops_the_session(tmp_path: Path) -> None:
    probe = {"problems": ["default network reached internet"], "results": {"default network": ["OPEN internet"]},
             "control": "open"}
    session = test_vm.Session(runner=_Vm(tmp_path, probe), runtime="docker", pull=False, scratch=tmp_path)
    (tmp_path / "work").mkdir()
    with pytest.raises(test_vm.TestVmError, match="not safe, so no test ran there. default network reached internet."):
        session.open("forepass/pit:1.31.0-jdk25", tmp_path / "work")


def test_a_missing_vm_points_to_forepass_init(tmp_path: Path) -> None:
    runner = _Runner({("limactl", "list"): _ok(""), ("docker", "image", "inspect"): _ok("sha256:" + "c" * 64)})
    session = test_vm.Session(runner=runner, runtime="docker", pull=False, scratch=tmp_path)
    with pytest.raises(test_vm.TestVmError, match="forepass init creates it"):
        session.open("img", tmp_path)


def test_init_checks_its_sizes_and_the_pit_image(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ForePassError, match="--cpus expects a whole number from 1 to 64"):
        test_vm_init.run_init(cpus=0, memory_gib=None, disk_gib=None, replace=False, global_config=None,
                              progress=print, runner=_Runner({}))
    missing = _Runner({("docker", "image", "inspect"): lambda _argv: process.CommandResult(1, "", "no such image")})
    monkeypatch.setattr(test_vm_init.configuration, "load_global", lambda _path: Configuration(raw={}))
    with pytest.raises(ForePassError, match="containers/pit/build.sh"):
        test_vm_init.run_init(cpus=None, memory_gib=None, disk_gib=None, replace=False, global_config=None,
                              progress=print, runner=missing)


def test_the_init_command_parses_its_options() -> None:
    args = cli.build_parser().parse_args(["init", "--cpus", "6", "--memory", "12", "--disk", "60", "--replace"])
    assert (args.cpus, args.memory, args.disk, args.replace) == (6, 12, 60, True)
    assert args.handler is cli._handle_init


def test_the_setting_test_vm_is_off_by_default_and_takes_true_or_false() -> None:
    assert Configuration(raw={}).test_vm() is False
    assert Configuration(raw={"test_vm": True}).test_vm() is True
    with pytest.raises(ForePassError, match="test_vm"):
        Configuration(raw={"test_vm": "yes"}).test_vm()


def test_the_helper_is_not_writable_by_others() -> None:
    assert not os.stat(_HELPER).st_mode & 0o022


# apt's own lines, as the setup's log of a VM with a planted pin held them (#482).
_SETUP_ERRORS = (
    "E: Version '1:4.13+dfsg1-4ubuntu3.0' for 'uidmap' was not found\n"
    "E: Version '4.9.3+ds1-1ubuntu0.1' for 'podman' was not found\n"
)
_POLICY = """uidmap:
  Installed: (none)
  Candidate: 1:4.13+dfsg1-4ubuntu3.4
  Version table:
     1:4.13+dfsg1-4ubuntu3.4 500
podman:
  Installed: (none)
  Candidate: 4.9.3+ds1-1ubuntu0.2
  Version table:
"""


def _setup_runner(log: str, marker: int = 1) -> _Runner:
    shell = ("limactl", "shell", "--workdir", "/", "forepass-tests", "--")
    return _Runner({
        (*shell, "sudo", "test"): lambda _argv: process.CommandResult(marker, "", ""),
        (*shell, "sudo", "grep"): lambda _argv: process.CommandResult(0 if log else 1, log, ""),
        (*shell, "apt-cache", "policy"): _ok(_POLICY),
    })


def _template(tmp_path: Path, *pins: str) -> Path:
    path = tmp_path / "forepass-tests.yaml"
    path.write_text("".join(f'      "{pin}" \\\n' for pin in pins), encoding="utf-8")
    return path


def test_a_pin_that_ubuntu_replaced_names_each_package_and_its_newer_build(tmp_path: Path) -> None:
    template = _template(tmp_path, "uidmap=1:4.13+dfsg1-4ubuntu3.0", "podman=4.9.3+ds1-1ubuntu0.1")
    with pytest.raises(test_vm.TestVmError) as raised:
        test_vm.check_setup(_setup_runner(_SETUP_ERRORS), template=template)
    message = str(raised.value)
    assert "of 2 package(s)" in message
    assert "uidmap 1:4.13+dfsg1-4ubuntu3.0 (Ubuntu now offers 1:4.13+dfsg1-4ubuntu3.4)" in message
    assert "podman 4.9.3+ds1-1ubuntu0.1 (Ubuntu now offers 4.9.3+ds1-1ubuntu0.2)" in message
    assert "needs a newer pin" in message and "--replace cannot help until then" in message


def test_a_line_for_a_version_that_forepass_does_not_pin_is_not_called_a_pin(tmp_path: Path) -> None:
    template = _template(tmp_path, "uidmap=1:4.13+dfsg1-4ubuntu3.4", "podman=4.9.3+ds1-1ubuntu0.2")
    with pytest.raises(test_vm.TestVmError) as raised:
        test_vm.check_setup(_setup_runner(_SETUP_ERRORS), template=template)
    message = str(raised.value)
    assert "did not finish" in message and "newer pin" not in message
    assert "Its last error: E: Version '4.9.3+ds1-1ubuntu0.1' for 'podman' was not found." in message


def test_a_setup_that_failed_with_no_error_line_says_so(tmp_path: Path) -> None:
    with pytest.raises(test_vm.TestVmError, match="names no error"):
        test_vm.check_setup(_setup_runner(""), template=_template(tmp_path, "podman=1"))


def test_a_finished_setup_reads_no_log(tmp_path: Path) -> None:
    runner = _setup_runner(_SETUP_ERRORS, marker=0)
    test_vm.check_setup(runner, template=_template(tmp_path, "podman=1"))
    assert len(runner.calls) == 1


def test_a_vm_that_does_not_answer_is_not_called_a_failed_setup(tmp_path: Path) -> None:
    with pytest.raises(test_vm.TestVmError, match="did not answer"):
        test_vm.check_setup(_setup_runner("", marker=255), template=_template(tmp_path, "podman=1"))


def test_init_stops_a_vm_whose_setup_failed_and_names_the_pin() -> None:
    pinned = test_vm.pins(_TEMPLATE)
    log = f"E: Version '{pinned['uidmap']}' for 'uidmap' was not found\n"
    runner = _setup_runner(log)
    runner.answers[("limactl", "--version")] = _ok("limactl version 2.3.1")
    runner.answers[("limactl", "list")] = _ok("")
    with pytest.raises(test_vm.TestVmError) as raised:
        test_vm.create(runner, cpus=4, memory_gib=8, disk_gib=40, replace=False, progress=lambda _line: None,
                       platform="darwin")
    assert f"uidmap {pinned['uidmap']}" in str(raised.value) and "ForePass stopped the VM." in str(raised.value)
    commands = [call[:2] for call in runner.calls]
    assert commands.index(["limactl", "start"]) < commands.index(["limactl", "stop"])


def test_a_scan_reports_a_failed_setup_before_it_sends_anything(tmp_path: Path) -> None:
    class _Unset(_Vm):
        def run(self, argv: list[str], *, timeout: float | None = None) -> process.CommandResult:
            if argv[-3:-1] == ["test", "-f"]:
                self.calls.append(list(argv))
                return process.CommandResult(1, "", "")
            return super().run(argv, timeout=timeout)

    vm = _Unset(tmp_path, _safe_probe())
    session = test_vm.Session(runner=vm, runtime="docker", pull=False, scratch=tmp_path)
    with pytest.raises(test_vm.TestVmError, match="did not finish"):
        session.open("forepass/pit:1", tmp_path)
    session.close()
    assert not any(call[:2] == ["limactl", "copy"] for call in vm.calls)


def test_each_package_of_the_setup_is_pinned() -> None:
    pinned = test_vm.pins(_TEMPLATE)
    # The user approved catatonit 0.1.7-1, Podman's init process, on 29 December 2026 (#510).
    assert set(pinned) == {
        "podman", "uidmap", "slirp4netns", "netavark", "aardvark-dns", "docker-registry", "catatonit"
    }
    assert pinned["catatonit"] == "0.1.7-1"
    # The template, the host, and the helper name the same setup marker.
    text = _TEMPLATE.read_text(encoding="utf-8")
    assert f"marker={test_vm.SETUP_MARKER}\n" in text
    assert str(_helper().PROVISION_MARKER) == test_vm.SETUP_MARKER
    # Each update installs only packages that the template pins, for a VM whose marker is not the current one.
    for marker, packages in test_vm.UPDATES.items():
        assert marker != test_vm.SETUP_MARKER and set(packages) <= set(pinned)


def _marker_runner(markers: set[str], status: str = "Running") -> _Runner:
    """Answers `sudo test -f` with 0 only for the given setup markers."""
    listed = json.dumps({"name": "forepass-tests", "status": status, "cpus": 4, "dir": "/lima/forepass-tests"}) + "\n"
    shell = ("limactl", "shell", "--workdir", "/", "forepass-tests", "--")
    runner = _Runner({
        ("limactl", "--version"): _ok("limactl version 2.3.1"),
        ("limactl", "list"): _ok(listed),
        (*shell, "sudo", "test"): lambda argv: process.CommandResult(0 if argv[-1] in markers else 1, "", ""),
    })

    def install(argv: list[str]) -> process.CommandResult:
        markers.add(test_vm.SETUP_MARKER)
        return process.CommandResult(0, "", "")

    runner.answers[(*shell, "sudo", "sh", "-c")] = install
    return runner


def test_init_updates_a_vm_of_an_older_setup_in_place() -> None:
    older = next(iter(test_vm.UPDATES))
    runner = _marker_runner({older}, status="Stopped")
    lines: list[str] = []
    test_vm.create(runner, cpus=4, memory_gib=8, disk_gib=40, replace=False, progress=lines.append,
                   platform="darwin")
    commands = [call[:2] for call in runner.calls]
    assert ["limactl", "delete"] not in commands and ["limactl", "create"] not in commands
    install = next(call for call in runner.calls if call[-3:-1] == ["sh", "-c"])
    assert f"catatonit={test_vm.pins(_TEMPLATE)['catatonit']}" in install[-1]
    assert "--no-install-recommends" in install[-1] and install[-1].endswith(f"touch {test_vm.SETUP_MARKER}")
    # It started the VM, so it stops it.
    assert commands.index(["limactl", "start"]) < commands.index(["limactl", "stop"])
    assert any("in place" in line for line in lines)


def test_init_keeps_a_vm_whose_setup_is_current() -> None:
    runner = _marker_runner({test_vm.SETUP_MARKER})
    with pytest.raises(test_vm.TestVmError, match="--replace"):
        test_vm.create(runner, cpus=4, memory_gib=8, disk_gib=40, replace=False, progress=print, platform="darwin")
    assert not any(call[-3:-1] == ["sh", "-c"] for call in runner.calls)
    # It did not start the VM, so it does not stop it.
    assert not any(call[:2] == ["limactl", "stop"] for call in runner.calls)


def test_a_scan_on_a_vm_of_an_older_setup_points_to_forepass_init(tmp_path: Path) -> None:
    runner = _marker_runner({next(iter(test_vm.UPDATES))})
    with pytest.raises(test_vm.TestVmError, match="older ForePass. forepass init updates it in place"):
        test_vm.check_setup(runner, template=_template(tmp_path, "podman=1"))


def test_each_container_that_the_helper_starts_has_an_init_process() -> None:
    # The helper starts only the probe's containers itself. Each step's command comes from the host's builder, which
    # adds --init (#510).
    text = _HELPER.read_text(encoding="utf-8")
    starts = re.findall(r'as_tester\(\["podman", "run"[^\]]*', text)
    assert starts and all('"--init"' in start for start in starts)


def test_a_session_on_the_image_guard_records_the_image_that_the_vm_runs(tmp_path: Path) -> None:
    from forepass.core import container

    work = tmp_path / "work"
    (work / "src").mkdir(parents=True)
    vm = _Vm(tmp_path, _safe_probe())
    guard = container.ImageGuard(vm)
    guard.stage = "pit"
    session = test_vm.Session(runner=guard, runtime="docker", pull=False, scratch=tmp_path)
    session.open("forepass/pit:1.31.0-jdk25", work)
    session.close()
    inspected = next(call for call in vm.calls if call[:3] == ["docker", "image", "inspect"])
    image_id = vm.run(inspected).stdout.strip()
    label = json.loads(built_labels("forepass/pit:1.31.0-jdk25"))["org.forepass.build-context"]
    assert guard.record() == [{"image": "forepass/pit:1.31.0-jdk25", "id": image_id, "started_by": ["pit"],
                               "build_context": label}]


def test_the_vm_never_runs_a_self_built_image_that_lags_its_folder(tmp_path: Path) -> None:
    from forepass.core import container

    class _StaleVm(_Vm):
        def run(self, argv, *, timeout=None):
            if argv[:3] == ["docker", "image", "inspect"] and "{{json .Config.Labels}}" in argv:
                self.calls.append(list(argv))
                return process.CommandResult(0, "null", "")
            return super().run(argv, timeout=timeout)

    work = tmp_path / "work"
    (work / "src").mkdir(parents=True)
    vm = _StaleVm(tmp_path, _safe_probe())
    guard = container.ImageGuard(vm)
    session = test_vm.Session(runner=guard, runtime="docker", pull=False, scratch=tmp_path)
    with pytest.raises(container.ImageStaleError, match="has no record of the folder that it was built from"):
        session.open("forepass/pit:1.31.0-jdk25", work)
    # The check comes first, so the run never starts, locks, or copies anything into the VM.
    assert not any(argv[0] == "limactl" for argv in vm.calls)
    assert guard.record() == []
