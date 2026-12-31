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
# SECURITY: No root, no added privileges, read-only root filesystem, network off by default, an init process, and
#           no registry pull during a scan. ImageGuard records the image ID of each container that a run starts.

"""The container invocation builder for ForePass.

Every tool runs in a container, per the brief's supply-chain rules. This module
builds the run command for docker or podman, which take compatible flags. The
defaults are hardened: the container runs as a non-root user with no added
privileges, a read-only root filesystem, and no network. A runner opens the
network only when the target's configuration grants it for that tool.
"""

import importlib.util
import json
import os
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from forepass.core import resources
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
        image: The image reference: a digest-pinned reference, or a self-built local tag. The command forbids a pull
            of either, so the image must be on the machine.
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

    # A scan never pulls an image (#512). A self-built tag would get whatever a registry holds under its name, and a
    # digest-pinned image would make the runtime contact a registry. The user pulls or builds each image first.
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


# The image ID that docker and podman give, with or without its algorithm.
IMAGE_ID = re.compile(r"(?:sha256:)?[0-9a-f]{64}")
# The flags of build_run_command that take a value, so that image_of can step over them.
_VALUE_FLAGS = frozenset({
    "--name", "--cap-drop", "--security-opt", "--tmpfs", "--network", "--hostname", "--platform", "--pull",
    "--userns", "--user", "-e", "--volume", "--workdir", "--entrypoint",
})


class ImageMissingError(ForePassError):
    """Raised when a container's image is not on the machine. A scan never pulls it, so the runner did not run."""


class ImageStaleError(ImageMissingError):
    """Raised when a self-built image lags the folder that ForePass ships for it, so it is not the pinned tool (#520).

    It is an ImageMissingError, so the runner stops in the same way: the run names it and stays incomplete.
    """


# The label in which each build.sh records the hash of its folder (#520). containers/build_context.py names it too.
BUILD_CONTEXT_LABEL = "org.forepass.build-context"
_SELF_BUILT_PREFIX = "forepass/"


def image_of(argv: Sequence[str]) -> str | None:
    """Returns the image of a run command that build_run_command made, or None for another command."""
    if len(argv) < 3 or argv[0] not in _SUPPORTED_RUNTIMES or argv[1] != "run":
        return None
    index = 2
    while index < len(argv):
        item = argv[index]
        if item in _VALUE_FLAGS:
            index += 2
        elif item.startswith("-"):
            index += 1
        else:
            return item
    return None


def missing_image_message(runtime: str, image: str) -> str:
    """Returns the message for an image that is not on the machine, with the command that pulls or builds it."""
    if _DIGEST_SEPARATOR in image:
        how = f"Pull it with '{runtime} pull {image}', once you have checked where it comes from."
    else:
        repository = image.rpartition(":")[0] if ":" in image.rpartition("/")[2] else image
        name = repository.removeprefix("forepass/")
        how = _build_hint(name)
    return f"The image {image} is not on this machine, and a scan never pulls an image. {how}"


def build_folder(name: str) -> Path | None:
    """Returns the folder that ForePass ships for a self-built image, such as containers/plpgsql_check for
    forepass/plpgsql-check, or None when it ships none."""
    try:
        base_dir = resources.root()
    except ForePassError:
        return None
    folders = [base_dir / "containers" / candidate for candidate in dict.fromkeys((name, name.replace("-", "_")))]
    return next((folder for folder in folders if (folder / "build.sh").is_file()), None)


def self_built_name(image: str) -> str | None:
    """Returns the name of a self-built image, such as "pmd" for forepass/pmd:7.30.0-jdk25, or None for another one.

    A self-built image has a local tag under forepass/ and no digest, since a user builds it from its folder.
    """
    if _DIGEST_SEPARATOR in image or not image.startswith(_SELF_BUILT_PREFIX):
        return None
    repository = image.rpartition(":")[0] if ":" in image.rpartition("/")[2] else image
    return repository.removeprefix(_SELF_BUILT_PREFIX)


def context_hash(folder: Path) -> str:
    """Returns the hash of an image's folder, with the same code that each build.sh runs (#520).

    Raises:
        ForePassError: If ForePass ships no containers/build_context.py, or the folder holds a link.
    """
    script = folder.parent / "build_context.py"
    spec = importlib.util.spec_from_file_location("forepass_build_context", script)
    if spec is None or spec.loader is None or not script.is_file():
        raise ForePassError(f"ForePass ships no {script}, so it cannot check the image of {folder.name}.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        return module.context_hash(folder)
    except ValueError as error:
        raise ForePassError(str(error)) from error


def _build_hint(name: str) -> str:
    """Returns how to build a self-built image: its build script in the checkout, or in the installation (#515)."""
    found = build_folder(name)
    if found is None:
        return "Build it with its build.sh under containers/ of the ForePass repository."
    if resources.installed():
        # A wheel need not keep a script's mode, so the message runs it through bash.
        return f"Build it with 'bash {found / 'build.sh'}'."
    return f"Build it with containers/{found.name}/build.sh."


class ImageGuard:
    """A command runner that checks each container's image before the run, and records the image ID that ran (#512).

    The runtime never pulls during a scan, so an image that is not on the machine stops its runner with a message
    that names the command that pulls or builds it. The run record names each image ID, and who started it.

    Attributes:
        stage: Who starts the next containers: "scope" for the scope stage, or a runner's tool identifier.
    """

    def __init__(self, inner: object) -> None:
        self._inner = inner
        self._ids: dict[tuple[str, str], str | None] = {}
        self._started: dict[tuple[str, str], list[str]] = {}
        self._labels: dict[tuple[str, str], str] = {}
        self._contexts: dict[Path, str] = {}
        self.stage = "scope"

    def run(self, args: Sequence[str], *, timeout: float | None = None):
        """Runs a command. A container run first needs its image on the machine.

        Raises:
            ImageMissingError: If a container's image is not on the machine.
        """
        argv = list(args)
        image = image_of(argv)
        if image is not None:
            image_id = self.image_id(argv[0], image)
            if image_id is None:
                raise ImageMissingError(missing_image_message(argv[0], image))
            self.check_build(argv[0], image)
            self.note(image, image_id)
        return self._inner.run(argv, timeout=timeout)

    def check_build(self, runtime: str, image: str) -> None:
        """Checks that a self-built image was built from the folder that ForePass ships for it (#520).

        Each build.sh labels its image with the hash of its folder. A changed Dockerfile, pin file, or helper since
        the build means that the image is not the tool that ForePass pins, so the runner stops.

        Raises:
            ImageStaleError: If the image has no label, or its label differs from the folder's hash.
        """
        name = self_built_name(image)
        if name is None:
            return
        folder = build_folder(name)
        if folder is None:
            raise ImageStaleError(f"The image {image} is under forepass/, but ForePass ships no build folder for it,"
                                  " so it cannot be a tool that ForePass pins.")
        if folder not in self._contexts:
            self._contexts[folder] = context_hash(folder)
        label = self.build_label(runtime, image)
        if label == self._contexts[folder]:
            return
        state = ("has no record of the folder that it was built from" if not label else
                 f"was built from another version of containers/{folder.name}/")
        raise ImageStaleError(f"The image {image} {state}. So it may not be the tool that ForePass pins. A scan never"
                              f" builds an image. {_build_hint(name)}")

    def build_label(self, runtime: str, image: str) -> str:
        """Returns the build-context label of a local image, or "" when it has none. Each image is asked once."""
        key = (runtime, image)
        if key not in self._labels:
            found = self._inner.run([runtime, "image", "inspect", "--format", "{{json .Config.Labels}}", image],
                                    timeout=60)
            try:
                labels = json.loads(found.stdout) if found.exit_code == 0 else None
            except json.JSONDecodeError:
                labels = None
            value = labels.get(BUILD_CONTEXT_LABEL) if isinstance(labels, dict) else None
            self._labels[key] = value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) else ""
        return self._labels[key]

    def image_id(self, runtime: str, image: str) -> str | None:
        """Returns the ID of a local image, or None when it is not on the machine. Each image is asked for once."""
        key = (runtime, image)
        if key not in self._ids:
            found = self._inner.run([runtime, "image", "inspect", "--format", "{{.Id}}", image], timeout=60)
            value = found.stdout.strip()
            self._ids[key] = value if found.exit_code == 0 and IMAGE_ID.fullmatch(value) else None
        return self._ids[key]

    def note(self, image: str, image_id: str) -> None:
        """Records that the current stage started an image, such as an image that the test VM runs."""
        stages = self._started.setdefault((image, image_id), [])
        if self.stage not in stages:
            stages.append(self.stage)

    def record(self) -> list[dict]:
        """Returns each image that the run started, with its ID and who started it, sorted by image.

        A self-built image also names its build-context label, the hash of the folder that it was built from (#520).
        """
        labels = {image: label for (_runtime, image), label in self._labels.items() if label}
        return [
            {"image": image, "id": image_id, "started_by": list(stages)}
            | ({"build_context": labels[image]} if image in labels else {})
            for (image, image_id), stages in sorted(self._started.items())
        ]
