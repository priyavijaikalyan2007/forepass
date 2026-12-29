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


def test_a_digest_pinned_image_keeps_the_default_pull() -> None:
    # The digest fixes the content, so a pull of a missing image is safe.
    assert "--pull" not in _build(image=_IMAGE)
    assert "--pull" not in _build(image="ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:abc")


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
