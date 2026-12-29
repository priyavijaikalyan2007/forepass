# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 0775e441-ec6c-467e-ae7f-40dee9752491
# Created: 2026

# COMPONENT: ForePassContainer
# PURPOSE: Builds a hardened docker or podman run command for a tool image.
# RELATES: [[ForePassPackage]] [[ForePassProcess]]
# FLOW: Runner -> container.build_run_command -> argv -> CommandRunner.run
# SECURITY: No root, no added privileges, read-only root filesystem, network off by default,
#           and no registry pull of a self-built local tag.

"""The container invocation builder for ForePass.

Every tool runs in a container, per the brief's supply-chain rules. This module
builds the run command for docker or podman, which take compatible flags. The
defaults are hardened: the container runs as a non-root user with no added
privileges, a read-only root filesystem, and no network. A runner opens the
network only when the target's configuration grants it for that tool.
"""

import os
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from forepass.core.errors import ForePassError

_SUPPORTED_RUNTIMES = ("docker", "podman")

# The network value that turns off all network access.
NETWORK_NONE = "none"

# The writable scratch folder in each container, a tmpfs that the run discards.
# A tool that needs a home folder, such as Docker Compose, gets this one.
CONTAINER_TMP = "/tmp"
TMP_HOME_ENV = {"HOME": CONTAINER_TMP}

# The separator between an image name and its content digest.
_DIGEST_SEPARATOR = "@sha256:"
# A name that `pass_env` accepts, so a value can never ride in as `NAME=value`.
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# Each container gets a name with this prefix, so a run that times out can stop it by name. Killing the runtime's
# client alone leaves the container running.
NAME_PREFIX = "forepass-"


@dataclass(frozen=True)
class Mount:
    """A bind mount from the host into the container.

    Attributes:
        source: The host path to mount.
        target: The path inside the container.
        read_only: Whether the mount is read-only. The default is read-only.
    """

    source: Path
    target: str
    read_only: bool = True


def build_run_command(
    *,
    runtime: str,
    image: str,
    command: Sequence[str],
    mounts: Sequence[Mount] = (),
    network: str | None = NETWORK_NONE,
    user: str | None = None,
    workdir: str | None = None,
    env: Mapping[str, str] | None = None,
    entrypoint: str | None = None,
    hostname: str | None = None,
    platform: str | None = None,
    name: str | None = None,
    exec_tmp: bool = False,
    pass_env: Sequence[str] = (),
    userns: str | None = None,
) -> list[str]:
    """Builds a hardened container run command.

    Args:
        runtime: The container runtime, "docker" or "podman".
        image: The image reference. A digest-pinned reference may be pulled.
            A reference without a digest is a self-built local tag, so the
            command forbids a pull of it.
        command: The tool's own arguments, run inside the container.
        mounts: The bind mounts, read-only by default.
        network: The network mode. The default is "none". A value of None omits
            the flag, so the runtime chooses its own default network, because
            the default network is not named the same on docker and podman.
        user: The user and group, as "uid:gid", or a user name of the image other than root. The default is the
            host user. ForePass refuses user 0, group 0, and root (#510).
        workdir: The working directory inside the container, if any.
        env: Environment variables to set inside the container. Each pair
            becomes a `-e KEY=VALUE` flag. A tool that must write a home
            directory, such as a build toolchain, needs these.
        entrypoint: A program inside the image to run instead of its entry
            point, such as "sh" for a fixed script. None keeps the image's own.
        hostname: The host name inside the container, or None for the runtime's own. With no network, the
            runtime's own name resolves to no address, so a tool that looks its host name up logs an error.
        platform: The image's platform, such as "linux/amd64", for an image built for one platform only. None
            keeps the runtime's own choice.
        name: The container's name, or None for a new random name that starts with "forepass-". The command
            runner stops the container by this name when the command times out.
        exec_tmp: Whether programs may run from the scratch folder /tmp. It is false by default, so /tmp is
            mounted with the runtime's own noexec option. Only a tool that must unpack and load its own native
            library there, such as Jazzer, asks for it.
        pass_env: The names of environment variables that the runtime copies from ForePass's own environment into
            the container. Each name becomes a `-e NAME` flag with no value, so a secret, such as an API key, never
            shows in the command line. The runtime leaves out a name that is not set.
        userns: The user namespace mode, or None for the runtime's own. The test VM's rootless Podman takes
            "keep-id", so the container's user is the VM's test user and may write that user's folders.

    Returns:
        The full argument vector for the runtime.

    Raises:
        ForePassError: If the runtime is not supported, or the user is root or in group 0.
    """
    if runtime not in _SUPPORTED_RUNTIMES:
        supported = ", ".join(_SUPPORTED_RUNTIMES)
        raise ForePassError(
            f"The container runtime '{runtime}' is not supported. Use one of: {supported}."
        )

    argv: list[str] = [
        runtime,
        "run",
        "--rm",
        # An init process is the container's process 1, so it reaps each child and passes each signal on. A tool that
        # crashes then ends, and its container with it.
        "--init",
        "--name",
        name or f"{NAME_PREFIX}{secrets.token_hex(8)}",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--tmpfs",
        f"{CONTAINER_TMP}:exec" if exec_tmp else CONTAINER_TMP,
    ]

    if network is not None:
        argv += ["--network", network]
    if hostname is not None:
        argv += ["--hostname", hostname]
    if platform is not None:
        argv += ["--platform", platform]

    # An image without a digest is a self-built local tag. If the user has not
    # built it, the runtime would pull whatever a registry holds under that
    # name, so a missing local image must fail instead.
    if _DIGEST_SEPARATOR not in image:
        argv += ["--pull", "never"]

    if userns is not None:
        argv += ["--userns", userns]
    argv += ["--user", checked_user(user)]

    for key, value in (env or {}).items():
        argv += ["-e", f"{key}={value}"]
    for key in pass_env:
        if not _ENV_NAME.fullmatch(key):
            raise ForePassError(f"The environment variable name '{key}' is not valid.")
        argv += ["-e", key]

    for mount in mounts:
        mode = "ro" if mount.read_only else "rw"
        argv += ["--volume", f"{mount.source}:{mount.target}:{mode}"]

    if workdir is not None:
        argv += ["--workdir", workdir]
    if entrypoint is not None:
        argv += ["--entrypoint", entrypoint]

    argv.append(image)
    argv += list(command)
    return argv


# The reason of a refused user. The design brief says that no container runs as root (#510).
_ROOT_REFUSAL = (
    "ForePass runs no container as root, so it does not run as user 0 or in group 0. It runs each container as the"
    " user that runs ForePass. Run ForePass as a user that is not root, such as with 'sudo -u <user> forepass ...',"
    " or as a user that your CI job creates."
)


def checked_user(user: str | None = None) -> str:
    """Returns the container's user, the host user by default, after it checks that the user is not root.

    A numeric user needs its group too, since the image could give a bare uid the group 0. A user name of the image
    takes its own group from the image.

    Raises:
        ForePassError: If the user is 0 or root, or its group is 0, or a numeric user has no group.
    """
    value = user if user is not None else _default_user()
    name, separator, group = value.partition(":")
    parts = (name, group) if separator else (name,)
    if any(part == "root" or (part.isdigit() and int(part) == 0) for part in parts):
        raise ForePassError(f"The container user is '{value}'. {_ROOT_REFUSAL}")
    if not name or (separator and not group) or (name.isdigit() and not separator):
        raise ForePassError(f"The container user '{value}' needs a user and a group, as 'uid:gid'.")
    return value


def _default_user() -> str:
    """Returns the host user and group as "uid:gid", or a non-root fallback."""
    get_uid = getattr(os, "getuid", None)
    get_gid = getattr(os, "getgid", None)
    if get_uid is None or get_gid is None:
        # On a platform without POSIX ids, use a fixed non-root pair.
        return "1000:1000"
    return f"{get_uid()}:{get_gid()}"
