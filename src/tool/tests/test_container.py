# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: bde3d01d-a306-4feb-a7a3-d5a7a5f1f078
# Created: 2026

# COMPONENT: ForePassContainerTests
# PURPOSE: Verifies the hardened container run command built for docker and podman.
# RELATES: [[ForePassContainer]]
# FLOW: pytest -> container.build_run_command -> argv

"""Tests for the ForePass container invocation builder."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

from forepass.core import container
from forepass.core.errors import ForePassError

_IMAGE = "ghcr.io/trufflesecurity/trufflehog@sha256:abc"


def _build(**overrides) -> list[str]:
    defaults = dict(runtime="docker", image=_IMAGE, command=["filesystem", "/target"])
    defaults.update(overrides)
    return container.build_run_command(**defaults)


def test_command_starts_with_the_runtime_and_run() -> None:
    argv = _build()
    assert argv[0] == "docker"
    assert argv[1] == "run"


def test_podman_runtime_is_supported() -> None:
    argv = _build(runtime="podman")
    assert argv[0] == "podman"


def test_unsupported_runtime_raises() -> None:
    with pytest.raises(ForePassError):
        _build(runtime="chroot")


def test_hardening_flags_are_present_by_default() -> None:
    argv = _build()
    joined = " ".join(argv)
    assert "--rm" in argv
    assert "--read-only" in argv
    assert "--cap-drop" in argv and "ALL" in argv
    assert "no-new-privileges" in joined
    # Network is off by default.
    assert "--network" in argv
    assert argv[argv.index("--network") + 1] == "none"


def test_a_host_name_is_set_only_when_given() -> None:
    assert "--hostname" not in _build()
    argv = _build(hostname="localhost")
    assert argv[argv.index("--hostname") + 1] == "localhost"


def test_runs_as_a_non_root_user() -> None:
    argv = _build()
    user_value = argv[argv.index("--user") + 1]
    # A user:group pair, and not the root user.
    assert ":" in user_value
    assert not user_value.startswith("0:")


def test_network_can_be_opened_for_a_named_need() -> None:
    argv = _build(network="bridge")
    assert argv[argv.index("--network") + 1] == "bridge"


def test_network_none_value_omits_the_flag_for_the_runtime_default() -> None:
    # A restore step needs the network, but the runtime's own default network is
    # not named the same on docker and podman. Passing None omits the flag, so
    # the runtime chooses its default network.
    argv = _build(network=None)
    assert "--network" not in argv


def test_a_tag_without_a_digest_is_never_pulled() -> None:
    # A self-built image has a local tag only. If it is missing, a pull would
    # fetch whatever a registry holds under that name, so the runtime must fail.
    argv = _build(image="forepass/bandit:1.9.4")
    assert argv[argv.index("--pull") + 1] == "never"
    assert argv.index("--pull") < argv.index("forepass/bandit:1.9.4")


def test_a_digest_pinned_image_is_never_pulled_either() -> None:
    # A scan never contacts a registry, so a missing image stops its runner instead (#512).
    for image in (_IMAGE, "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:abc"):
        argv = _build(image=image)
        assert argv[argv.index("--pull") + 1] == "never" and argv.index("--pull") < argv.index(image)


def test_environment_variables_render_as_e_flags() -> None:
    argv = _build(env={"HOME": "/work", "NUGET_PACKAGES": "/work/nuget"})
    pairs = [argv[i + 1] for i, token in enumerate(argv) if token == "-e"]
    assert "HOME=/work" in pairs
    assert "NUGET_PACKAGES=/work/nuget" in pairs


def test_no_environment_variables_by_default() -> None:
    argv = _build()
    assert "-e" not in argv


def test_read_only_mount_renders_ro(tmp_path: Path) -> None:
    mount = container.Mount(source=tmp_path, target="/target", read_only=True)
    argv = _build(mounts=[mount])
    volume_value = argv[argv.index("--volume") + 1]
    assert volume_value == f"{tmp_path}:/target:ro"


def test_writable_mount_renders_rw(tmp_path: Path) -> None:
    mount = container.Mount(source=tmp_path, target="/out", read_only=False)
    argv = _build(mounts=[mount])
    volume_value = argv[argv.index("--volume") + 1]
    assert volume_value == f"{tmp_path}:/out:rw"


def test_image_precedes_the_tool_command() -> None:
    argv = _build(command=["filesystem", "/target", "--json"])
    image_index = argv.index(_IMAGE)
    assert argv[image_index + 1:] == ["filesystem", "/target", "--json"]


def test_an_entrypoint_comes_before_the_image() -> None:
    argv = container.build_run_command(runtime="docker", image="img@sha256:ab", command=["-c", "true"], entrypoint="sh")
    assert argv[argv.index("--entrypoint") + 1] == "sh"
    assert argv.index("--entrypoint") < argv.index("img@sha256:ab")
    assert argv[-2:] == ["-c", "true"]


def test_no_entrypoint_keeps_the_image_entrypoint() -> None:
    argv = container.build_run_command(runtime="docker", image="img@sha256:ab", command=[])
    assert "--entrypoint" not in argv


def test_each_container_gets_a_new_name_unless_one_is_given() -> None:
    first, second = _build(), _build()
    name = first[first.index("--name") + 1]
    assert name.startswith(container.NAME_PREFIX) and len(name) == len(container.NAME_PREFIX) + 16
    assert name != second[second.index("--name") + 1]
    named = _build(name="forepass-fixed")
    assert named[named.index("--name") + 1] == "forepass-fixed"


def test_tmp_allows_programs_only_when_asked() -> None:
    plain = _build()
    assert plain[plain.index("--tmpfs") + 1] == container.CONTAINER_TMP
    executable = _build(exec_tmp=True)
    assert executable[executable.index("--tmpfs") + 1] == f"{container.CONTAINER_TMP}:exec"
    assert "--read-only" in executable and "ALL" in executable


# ---- No container runs as root, and each one has an init process (#510) ----


@pytest.mark.parametrize("runtime", ["docker", "podman"])
def test_each_container_runs_with_an_init_process(runtime: str) -> None:
    argv = _build(runtime=runtime)
    assert argv.index("--init") < argv.index(_IMAGE)


@pytest.mark.parametrize(("uid", "gid"), [(0, 0), (0, 20), (501, 0)])
def test_a_host_user_of_root_or_group_0_is_refused(monkeypatch: pytest.MonkeyPatch, uid: int, gid: int) -> None:
    monkeypatch.setattr(container.os, "getuid", lambda: uid)
    monkeypatch.setattr(container.os, "getgid", lambda: gid)
    with pytest.raises(ForePassError, match="Run ForePass as a user that is not root"):
        _build()


def test_a_host_user_that_is_not_root_runs_as_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(container.os, "getuid", lambda: 501)
    monkeypatch.setattr(container.os, "getgid", lambda: 20)
    argv = _build()
    assert argv[argv.index("--user") + 1] == "501:20"


@pytest.mark.parametrize("user", ["0:1000", "1000:0", "root", "root:1000", "1000:root", "00:1000"])
def test_a_given_user_of_root_or_group_0_is_refused(user: str) -> None:
    with pytest.raises(ForePassError, match="runs no container as root"):
        _build(user=user)


@pytest.mark.parametrize("user", ["1000", ":1000", "1000:", ""])
def test_a_given_user_needs_a_user_and_a_group(user: str) -> None:
    with pytest.raises(ForePassError, match="needs a user and a group"):
        _build(user=user)


@pytest.mark.parametrize("user", ["2000:2000", "postgres", "postgres:postgres"])
def test_a_given_user_that_is_not_root_is_kept(user: str) -> None:
    argv = _build(user=user)
    assert argv[argv.index("--user") + 1] == user


# ---- A scan never pulls, and the run names each image ID (#512) ----

_ID = "sha256:" + "b" * 64


class _Inspect:
    """Answers image inspect with an ID for the images that are on the machine, and records each command."""

    def __init__(self, present: dict[str, str], labels: dict[str, str] | None = None) -> None:
        self.present = present
        # The answer to the label query of each image, else the labels of a build from its current folder (#520).
        self.labels = labels or {}
        self.calls: list[list[str]] = []

    def run(self, args, *, timeout=None):
        from forepass.core import process

        self.calls.append(list(args))
        if list(args[1:3]) == ["image", "inspect"]:
            found = self.present.get(args[-1])
            if found and "{{json .Config.Labels}}" in args:
                from tool_outputs import built_labels

                return process.CommandResult(0, self.labels.get(args[-1], built_labels(args[-1])), "")
            return process.CommandResult(0 if found else 1, found or "", "" if found else "Error: No such image")
        return process.CommandResult(0, "tool output", "")


def test_the_image_of_each_command_that_the_builder_makes_is_found(tmp_path: Path) -> None:
    argv = _build(
        mounts=[container.Mount(source=tmp_path, target="/src")], user="2000:2000", workdir="/src",
        env={"HOME": "/tmp"}, entrypoint="sh", hostname="localhost", platform="linux/amd64", name="forepass-x",
        exec_tmp=True, pass_env=["NVD_API_KEY"], userns="keep-id", network=None,
    )
    assert container.image_of(argv) == _IMAGE
    assert container.image_of(["docker", "image", "inspect", _IMAGE]) is None
    assert container.image_of(["git", "run", _IMAGE]) is None


def test_the_guard_starts_no_container_whose_image_is_missing_and_says_how_to_pull_it() -> None:
    inner = _Inspect({})
    guard = container.ImageGuard(inner)
    with pytest.raises(container.ImageMissingError, match=re.escape(f"Pull it with 'docker pull {_IMAGE}'")):
        guard.run(_build())
    assert [call[1] for call in inner.calls] == ["image"]
    with pytest.raises(container.ImageMissingError, match=r"Build it with containers/pmd/build\.sh\."):
        guard.run(_build(image="forepass/pmd:7.30.0-jdk25"))


@pytest.mark.parametrize("answer", ["tool output", "{}", "sha256:abc", ""])
def test_an_answer_that_is_not_an_image_id_counts_as_missing(answer: str) -> None:
    inner = _Inspect({_IMAGE: answer})
    with pytest.raises(container.ImageMissingError):
        container.ImageGuard(inner).run(_build())


def test_the_guard_records_each_image_id_and_who_started_it_and_asks_once() -> None:
    inner = _Inspect({_IMAGE: _ID, "forepass/pmd:7.30.0-jdk25": "c" * 64})
    guard = container.ImageGuard(inner)
    guard.run(_build())
    guard.stage = "trufflehog"
    guard.run(_build())
    guard.run(_build())
    guard.stage = "pmd"
    guard.run(_build(image="forepass/pmd:7.30.0-jdk25"))
    pmd_label = container.context_hash(container.build_folder("pmd"))
    assert guard.record() == [
        {"image": "forepass/pmd:7.30.0-jdk25", "id": "c" * 64, "started_by": ["pmd"], "build_context": pmd_label},
        {"image": _IMAGE, "id": _ID, "started_by": ["scope", "trufflehog"]},
    ]
    # Each image's ID is asked once, and a self-built image's labels once too.
    inspects = [call for call in inner.calls if call[1] == "image"]
    assert len(inspects) == 3
    # Another command passes through with no lookup.
    guard.run(["docker", "image", "save", _IMAGE])
    assert len([call for call in inner.calls if call[1] == "image" and call[2] == "inspect"]) == 3


# ---- An image that lags its folder (#520) ----

_PMD = "forepass/pmd:7.30.0-jdk25"


@pytest.mark.parametrize(("labels", "state"), [
    ("null", "has no record of the folder that it was built from"),
    ('{"org.forepass.build-context": "' + "0" * 64 + '"}', "was built from another version of containers/pmd/"),
    ('{"org.forepass.build-context": "not a hash"}', "has no record of the folder that it was built from"),
    ("not json", "has no record of the folder that it was built from"),
])
def test_a_self_built_image_that_lags_its_folder_stops_its_runner(labels: str, state: str) -> None:
    inner = _Inspect({_PMD: _ID}, labels={_PMD: labels})
    guard = container.ImageGuard(inner)
    with pytest.raises(container.ImageStaleError) as raised:
        guard.run(_build(image=_PMD))
    assert str(raised.value).startswith(f"The image {_PMD} {state}. So it may not be the tool that ForePass pins.")
    assert str(raised.value).endswith("Build it with containers/pmd/build.sh.")
    # The stale image is an image that the runner cannot use, so the run stops it in the same way as a missing one.
    assert isinstance(raised.value, container.ImageMissingError)
    assert not any(call[1] == "run" for call in inner.calls) and guard.record() == []


def test_an_upstream_image_by_digest_has_no_label_to_check() -> None:
    inner = _Inspect({_IMAGE: _ID})
    container.ImageGuard(inner).run(_build())
    assert not any("{{json .Config.Labels}}" in call for call in inner.calls)


def test_an_image_under_forepass_with_no_build_folder_is_not_a_pinned_tool() -> None:
    image = "forepass/unknown:1.0"
    with pytest.raises(container.ImageStaleError, match="ForePass ships no build folder for it"):
        container.ImageGuard(_Inspect({image: _ID})).run(_build(image=image))


def test_the_context_hash_follows_each_file_and_skips_what_no_build_reads(tmp_path: Path) -> None:
    folder = tmp_path / "containers" / "demo"
    folder.mkdir(parents=True)
    (tmp_path / "containers" / "build_context.py").write_bytes(
        (Path(__file__).resolve().parents[3] / "containers" / "build_context.py").read_bytes())
    (folder / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    first = container.context_hash(folder)
    (folder / "__pycache__").mkdir()
    (folder / "__pycache__" / "helper.cpython-312.pyc").write_bytes(b"\0")
    (folder / ".DS_Store").write_bytes(b"\0")
    assert container.context_hash(folder) == first
    (folder / "Dockerfile").write_text("FROM scratch\nUSER 1000\n", encoding="utf-8")
    second = container.context_hash(folder)
    assert second != first
    (folder / "apt.txt").write_text("git=1\n", encoding="utf-8")
    third = container.context_hash(folder)
    assert third not in (first, second)
    # A renamed file changes the hash, though its content is the same.
    (folder / "apt.txt").rename(folder / "pins.txt")
    assert container.context_hash(folder) not in (first, second, third)
    (folder / "link").symlink_to(tmp_path)
    with pytest.raises(ForePassError, match="is a link"):
        container.context_hash(folder)


def test_build_sh_and_forepass_compute_one_hash_for_each_image_folder() -> None:
    containers = Path(__file__).resolve().parents[3] / "containers"
    script = containers / "build_context.py"
    for build in sorted(containers.glob("*/build.sh")):
        text = build.read_text(encoding="utf-8")
        assert 'context="$("${PYTHON:-python3}" -I "${here}/../build_context.py" "${here}")"' in text, build
        assert text.count('"${runtime}" build --label "org.forepass.build-context=${context}" ') == 1, build
    pmd = containers / "pmd"
    printed = subprocess.run([sys.executable, "-I", str(script), str(pmd)], capture_output=True, text=True, check=True)
    assert printed.stdout.strip() == container.context_hash(pmd)
