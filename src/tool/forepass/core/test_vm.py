# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 871e3163-0d23-4ca7-80ed-db29fb443266
# Created: 2026

# COMPONENT: ForePassTestVmHost
# PURPOSE: Creates ForePass's test VM for `forepass init`, and drives one run's use of it: the helper, the image,
#   the staged build, the probe, each step's container, and the results (#466).
# RELATES: [[ForePassTestVm]] [[ForePassTestVmHelper]] [[ForePassPitRunner]] [[ForePassProcess]]
# FLOW: PitRunner -> Session.open -> limactl copy + helper prepare + probe -> Session.run_step -> Session.close
# SECURITY: Uses no shared folder. Files go in and out with limactl copy. Each command to the VM is a fixed argv with
#   a job name that ForePass makes, so no value of the target reaches a shell. A result file is read from a tar as
#   bytes, by an exact name and a size limit, and never unpacked. A probe that finds a route out stops the run.

"""ForePass's test VM, from the host's side.

A target's tests may start their own containers, such as with Testcontainers.
ForePass never gives a container the socket of your own engine, so those tests
run in a Lima VM of their own, `forepass-tests`, with rootless Podman. The VM
has no shared folder, and its test user reaches only the VM's loopback. See
containers/test-vm/forepass_vm.py for the VM's side.

`create` makes the VM for `forepass init`. A `Session` is one run's use of it.
"""

import contextlib
import dataclasses
import fcntl
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import sys
import tarfile
import tempfile
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from forepass.core import container, process, prose, resources
from forepass.core.errors import ForePassError

VM_NAME = "forepass-tests"
# The minimum Lima release, the first with the switch that closes the host's loopback to the guest.
MIN_LIMA = (2, 3, 0)
# The VM's paths that a step's container sees at the same paths, so a Testcontainers bind mount finds its files.
WORK = "/work"
OUT = "/pit"
SOCKET = "/run/forepass-tests/podman/podman.sock"
CONTAINER_SOCKET = "/run/podman.sock"
# The test user's uid and group in the VM. Podman's keep-id makes it the container's user too.
TESTER_USER = "2000:2000"
# The environment of a step's container, for Testcontainers on the VM's rootless Podman. Ryuk, Testcontainers' own
# cleanup, needs a root engine, so the helper removes each container after a step instead.
TESTCONTAINERS_ENV = {
    "DOCKER_HOST": f"unix://{CONTAINER_SOCKET}",
    "TESTCONTAINERS_RYUK_DISABLED": "true",
    "TESTCONTAINERS_HOST_OVERRIDE": "localhost",
}
DEFAULT_CPUS = 4
DEFAULT_MEMORY_GIB = 8
DEFAULT_DISK_GIB = 40

# The files that a step's result may hold, each with its size limit in bytes. The helper keeps the same list.
RESULT_FILES = {"log.txt": 64 << 20, "report/mutations.xml": 256 << 20}
_IMAGES_FILE = "images.json"
# The limits of a step that names its result entries, as the helper applies them (#481). The host checks again.
_RESULT_PART = re.compile(r"[A-Za-z0-9_+=@-][A-Za-z0-9._+=@-]{0,254}")
_RESULT_DEPTH = 8
_RESULT_FILE_LIMIT = 64 << 20
_RESULT_TOTAL_LIMIT = 512 << 20
_RESULT_COUNT_LIMIT = 20000
_RESULT_MANIFEST = "results.json"
_HOME = re.compile(r"/[A-Za-z0-9._/-]{1,200}")
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
# The form of an image reference in a mirror's cache, as the helper checks it: a registry, a repository, and a tag.
_IMAGE_NAME = re.compile(r"[a-z0-9.-]+/[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?")
_MAX_IMAGES = 50
_LIMA_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
# The time limits of the steps of a session that are not a test run, in seconds.
_START_SECONDS = 900.0
_STEP_SECONDS = 600.0
_PROBE_SECONDS = 900.0
# The time that the host waits past a step's own limit, which the helper enforces in the VM.
_BACKSTOP_SECONDS = 300.0


class TestVmError(ForePassError):
    """Raised when the test VM is missing, not safe, or a step of it fails."""


@dataclass(frozen=True)
class VmState:
    """The state of the test VM, from `limactl list`.

    Attributes:
        exists: Whether the VM exists.
        status: Lima's status, such as "Running" or "Stopped", or "" when the VM does not exist.
        cpus: The VM's processors, or 0 when the VM does not exist.
        folder: Lima's own folder of the VM, which a run locks, or "" when the VM does not exist.
    """

    exists: bool
    status: str = ""
    cpus: int = 0
    folder: str = ""


@dataclass(frozen=True)
class StepResult:
    """What one step's container did in the VM.

    Attributes:
        exit_code: The container's exit code, or 124 when the step ran out of time.
        timed_out: Whether the helper stopped the step at its time limit.
        stdout: The end of the container's standard output.
        stderr: The end of its standard error.
        files: Each result file, by its name, such as "report/mutations.xml".
        images: Each image that a mirror served the step, as (name, digest).
        other_images: How many more images the test user held that no mirror's cache confirms, such as one that a
            test built, or that the summary does not list.
        truncated: Whether the step's named results passed a limit, so some of its files did not come back.
    """

    exit_code: int
    timed_out: bool
    stdout: str
    stderr: str
    files: Mapping[str, bytes]
    images: tuple[tuple[str, str], ...]
    other_images: int = 0
    truncated: bool = False


def files_dir() -> Path:
    """Returns the folder of the VM's settings file and helper, containers/test-vm beside tools.lock."""
    return resources.root() / "containers" / "test-vm"


def lima(*args: str) -> list[str]:
    """Returns a limactl command."""
    return ["limactl", *args]


# The VM's setup writes this marker when it has installed each package (#482). Lima reports the boot scripts as
# finished in plain mode even when the setup fails, so ForePass checks the marker itself.
SETUP_MARKER = "/etc/forepass-tests/provisioned-3"
# Each older marker, with the packages of the settings file that a VM of that setup lacks. forepass init installs them
# in place, at the settings file's pins, and writes the current marker (#510). catatonit is the init process of each
# container, which Podman's --init starts.
UPDATES = {"/etc/forepass-tests/provisioned-2": ("catatonit",)}
# The guest's log of its setup, where apt names each pinned version that it could not find.
SETUP_LOG = "/var/log/cloud-init-output.log"
# A pin in the settings file, such as "podman=4.9.3+ds1-1ubuntu0.2", and apt's line for a version it did not find.
_PIN = re.compile(r'"([a-z0-9][a-z0-9+.-]*)=([A-Za-z0-9.+:~-]+)"')
_NOT_FOUND = re.compile(r"E: Version '([A-Za-z0-9.+:~-]+)' for '([a-z0-9][a-z0-9+.-]*)' was not found")
_CANDIDATE = re.compile(r"^([a-z0-9][a-z0-9+.-]*):\n(?:[ \t].*\n)*?[ \t]+Candidate: ([A-Za-z0-9.+:~()-]+)",
                        re.MULTILINE)


def pins(template: Path) -> dict[str, str]:
    """Returns each package that the VM's settings file pins, with its version."""
    return dict(_PIN.findall(template.read_text(encoding="utf-8")))


def check_setup(runner: process.CommandRunner, name: str = VM_NAME, template: Path | None = None) -> None:
    """Checks that the VM's setup installed each package, and says why when it did not.

    Ubuntu's archive keeps only the newest build of a package in its updates, so a pinned build can disappear. Then
    apt names it in the setup's log, and ForePass needs a newer pin. The message names only pins of the settings
    file, so text from the guest does not reach it unchecked.

    Raises:
        TestVmError: If the VM does not answer, or its setup did not finish.
    """

    def shell(*command: str) -> list[str]:
        return lima("shell", "--workdir", "/", name, "--", *command)

    try:
        marker = runner.run(shell("sudo", "test", "-f", SETUP_MARKER), timeout=60)
    except process.CommandTimeoutError as error:
        raise TestVmError(f"The test VM {name} did not answer within 60 seconds.") from error
    if marker.exit_code == 0:
        return
    if marker.exit_code != 1:
        detail = _last_line(marker.stderr) or f"exit code {marker.exit_code}"
        raise TestVmError(f"The test VM {name} did not answer: {detail}")
    if older_setup(runner, name) is not None:
        raise TestVmError(
            f"The test VM {name} has the setup of an older ForePass. forepass init updates it in place, with its"
            " mirrors' downloads."
        )
    log = runner.run(shell("sudo", "grep", "-E", "^E: ", SETUP_LOG), timeout=60).stdout
    pinned = pins(template or files_dir() / "forepass-tests.yaml")
    missing = [(package, version) for version, package in _NOT_FOUND.findall(log)
               if pinned.get(package) == version]
    if missing:
        policy = runner.run(shell("apt-cache", "policy", *(package for package, _ in missing)), timeout=60).stdout
        offered = dict(_CANDIDATE.findall(policy + "\n"))
        named = ", ".join(
            f"{package} {version}" + (f" (Ubuntu now offers {offered[package]})"
                                      if offered.get(package, "(none)") != "(none)" else "")
            for package, version in dict(missing).items()
        )
        raise TestVmError(
            f"The test VM {name} could not install the version that ForePass pins of {len(dict(missing))}"
            f" package(s): {named}. Ubuntu keeps only the newest build of a package in its updates, so ForePass"
            " needs a newer pin in containers/test-vm/forepass-tests.yaml. forepass init --replace cannot help until"
            " then. Update ForePass, or report it as an issue of ForePass."
        )
    errors = [line.strip() for line in log.splitlines() if line.startswith("E: ")]
    last = "".join(char for char in errors[-1] if char.isprintable())[:200] if errors else ""
    reason = f" Its last error: {last}" if last else f" Its log, {SETUP_LOG} in the VM, names no error."
    raise TestVmError(
        f"The setup of the test VM {name} did not finish.{reason.rstrip('.')}. forepass init --replace creates the VM"
        " again and runs its setup again."
    )


def older_setup(runner: process.CommandRunner, name: str = VM_NAME) -> str | None:
    """Returns the marker of an older setup that forepass init can update in place, or None."""
    for marker in UPDATES:
        found = runner.run(lima("shell", "--workdir", "/", name, "--", "sudo", "test", "-f", marker), timeout=60)
        if found.exit_code == 0:
            return marker
    return None


def update(runner: process.CommandRunner, marker: str, template: Path, progress: Callable[[str], None]) -> None:
    """Installs the packages that a VM of an older setup lacks, at the settings file's pins, then marks the setup.

    Raises:
        TestVmError: If apt could not install a package.
    """
    pinned = pins(template)
    packages = [f"{package}={pinned[package]}" for package in UPDATES[marker]]
    progress(f"Updating the test VM {VM_NAME} in place. It installs {', '.join(packages)} ...")
    script = (
        "set -eu; export DEBIAN_FRONTEND=noninteractive; apt-get update;"
        f" apt-get install -y --no-install-recommends {' '.join(shlex.quote(item) for item in packages)};"
        f" touch {shlex.quote(SETUP_MARKER)}"
    )
    _check(runner, lima("shell", "--workdir", "/", VM_NAME, "--", "sudo", "sh", "-c", script), 2 * _START_SECONDS,
           "The test VM could not install its new packages")


def state(runner: process.CommandRunner) -> VmState:
    """Returns the test VM's state.

    Raises:
        TestVmError: If Lima is not installed.
    """
    try:
        result = runner.run(lima("list", "--json"), timeout=60)
    except process.CommandNotFoundError as error:
        raise TestVmError(
            "The test VM needs Lima, and limactl is not installed. Install Lima 2.3 or later, then run forepass init."
        ) from error
    for line in result.stdout.splitlines():
        with contextlib.suppress(ValueError):
            entry = json.loads(line)
            if isinstance(entry, dict) and entry.get("name") == VM_NAME:
                cpus = entry.get("cpus")
                return VmState(exists=True, status=str(entry.get("status", "")),
                               cpus=cpus if isinstance(cpus, int) else 0, folder=str(entry.get("dir", "")))
    return VmState(exists=False)


def check_lima(runner: process.CommandRunner) -> None:
    """Checks that Lima is installed, at 2.3.0 or later.

    Raises:
        TestVmError: If Lima is missing or older.
    """
    try:
        result = runner.run(lima("--version"), timeout=60)
    except process.CommandNotFoundError as error:
        raise TestVmError("The test VM needs Lima 2.3 or later, and limactl is not installed.") from error
    match = _LIMA_VERSION.search(result.stdout)
    if match is None or tuple(int(part) for part in match.groups()) < MIN_LIMA:
        found = match.group(0) if match else result.stdout.strip()[:40] or "an unknown version"
        raise TestVmError(
            f"The test VM needs Lima 2.3 or later, which closes the host's loopback to the guest. limactl is {found}."
        )


def create(
    runner: process.CommandRunner,
    *,
    cpus: int,
    memory_gib: int,
    disk_gib: int,
    replace: bool,
    progress: Callable[[str], None],
    platform: str = sys.platform,
) -> str:
    """Creates the test VM for `forepass init`, from containers/test-vm/forepass-tests.yaml.

    A scan never creates or deletes the VM. Only this command does, when you run it. A VM of an older setup is
    updated in place, unless replace asks for a new one.

    Returns:
        "created", or "updated" for a VM that was updated in place.

    Raises:
        TestVmError: If the host is not macOS, Lima is missing or older, the VM exists and replace is false, or a
            step of Lima fails.
    """
    if platform != "darwin":
        raise TestVmError(
            "ForePass has checked the test VM only on macOS, with Apple's Virtualization framework. There Lima can"
            " close the host's loopback to the guest. On this host, forepass init does not create the VM."
        )
    check_lima(runner)
    current = state(runner)
    template = files_dir() / "forepass-tests.yaml"
    if current.exists and not replace:
        _update_in_place(runner, current, template, progress)
        return "updated"
    if current.exists:
        progress(f"Deleting the test VM {VM_NAME} ...")
        _check(runner, lima("delete", "--force", VM_NAME), _START_SECONDS, "Lima could not delete the test VM")
    progress(f"Creating the test VM {VM_NAME} with {cpus} CPUs, {memory_gib} GiB of memory, and {disk_gib} GiB of"
             " disk ...")
    _check(runner, lima("create", f"--name={VM_NAME}", "--tty=false", f"--cpus={cpus}", f"--memory={memory_gib}",
                        f"--disk={disk_gib}", str(template)), _START_SECONDS, "Lima could not create the test VM")
    progress(f"Starting the test VM {VM_NAME}. The first start downloads Ubuntu and installs Podman ...")
    _check(runner, lima("start", "--tty=false", VM_NAME), 2 * _START_SECONDS, "Lima could not start the test VM")
    try:
        check_setup(runner, VM_NAME, template)
    except TestVmError as error:
        # This command started the VM, so it stops it. The VM stays, so the setup's log can be read.
        with contextlib.suppress(ForePassError):
            runner.run(lima("stop", VM_NAME), timeout=_START_SECONDS)
        raise TestVmError(f"{error} ForePass stopped the VM.") from error
    return "created"


def _update_in_place(
    runner: process.CommandRunner, current: VmState, template: Path, progress: Callable[[str], None]
) -> None:
    """Updates a VM of an older setup in place, or refuses a VM whose setup is current.

    Raises:
        TestVmError: If the setup is current, or of no known version, or the update failed.
    """
    started = current.status != "Running"
    if started:
        _check(runner, lima("start", "--tty=false", VM_NAME), _START_SECONDS, "Lima could not start the test VM")
    try:
        current_setup = runner.run(
            lima("shell", "--workdir", "/", VM_NAME, "--", "sudo", "test", "-f", SETUP_MARKER), timeout=60
        )
        marker = None if current_setup.exit_code == 0 else older_setup(runner)
        if marker is None:
            raise TestVmError(
                f"The test VM {VM_NAME} exists. forepass init --replace deletes it and creates it again, with its"
                " mirrors' downloads."
            )
        update(runner, marker, template, progress)
        check_setup(runner, VM_NAME, template)
        progress(f"Updated the test VM {VM_NAME}.")
    finally:
        if started:
            with contextlib.suppress(ForePassError):
                runner.run(lima("stop", VM_NAME), timeout=_START_SECONDS)


def _check(runner: process.CommandRunner, argv: Sequence[str], timeout: float, what: str) -> process.CommandResult:
    try:
        result = runner.run(argv, timeout=timeout)
    except process.CommandTimeoutError as error:
        raise TestVmError(f"{what} within {int(timeout)} seconds.") from error
    if result.exit_code != 0:
        detail = _last_line(result.stderr) or _last_line(result.stdout) or f"exit code {result.exit_code}"
        raise TestVmError(f"{what}: {detail}")
    return result


def _last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines()
             if line.strip() and "unable to resolve host" not in line]
    return lines[-1][:300] if lines else ""


def host_address() -> str | None:
    """Returns the host's address on its default route, or None when it has none.

    The probe opens a listener there, since the VM reaches the host's LAN address through the VM's network.
    """
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        # A datagram socket's connect sends nothing. It only picks the route.
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
        if not ipaddress.ip_address(address).is_loopback:
            return str(address)
    return None


class _Listener:
    """A listener on each of the host's addresses, which the probe must not reach from a test container."""

    def __init__(self) -> None:
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("0.0.0.0", 0))
        self._socket.listen(64)
        self._socket.settimeout(0.5)
        self.port = self._socket.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            with contextlib.suppress(OSError):
                connection, _ = self._socket.accept()
                connection.close()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._socket.close()


def build_tar(source: Path, target: Path) -> int:
    """Writes a tar of a folder's folders and regular files, and returns how many links and special files it left out.

    The tar holds no link, so the VM's copy holds nothing of the host past the folder. Python writes it, so it holds
    none of the macOS metadata files that the system tar adds.
    """
    left_out = 0
    with tarfile.open(target, "w") as archive:
        for root, folders, files in os.walk(source):
            base = Path(root)
            for name in sorted(folders):
                path = base / name
                if path.is_symlink():
                    left_out += 1
                    continue
                archive.add(path, arcname=path.relative_to(source).as_posix(), recursive=False)
            folders[:] = sorted(name for name in folders if not (base / name).is_symlink())
            for name in sorted(files):
                path = base / name
                if path.is_symlink() or not path.is_file():
                    left_out += 1
                    continue
                archive.add(path, arcname=path.relative_to(source).as_posix(), recursive=False)
    return left_out


def read_result(
    data: bytes, named: Sequence[str] | None = None
) -> tuple[dict[str, bytes], tuple[tuple[str, str], ...], int]:
    """Reads a step's result tar: each result file within its limit, and the test user's images.

    Without named entries, the result files are PIT's fixed ones. With them, a file is a result when its path
    lies under one of the entries, with plain parts and within the limits. A member with another name, a link,
    or a size past its limit is left out. Nothing is unpacked to disk.
    """
    files, images, others, _truncated = read_named_result(data, named)
    return files, images, others


def read_named_result(
    data: bytes, named: Sequence[str] | None = None
) -> tuple[dict[str, bytes], tuple[tuple[str, str], ...], int, bool]:
    """Reads a step's result tar as read_result does, and also whether the helper or the host hit a limit."""
    files: dict[str, bytes] = {}
    images: tuple[tuple[str, str], ...] = ()
    others = 0
    truncated = False
    total = 0
    limits: dict[str, int] = {_IMAGES_FILE: 16 << 20}
    limits.update(RESULT_FILES if named is None else {_RESULT_MANIFEST: 4096})
    with contextlib.suppress(tarfile.TarError, OSError), tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        for member in tar:
            limit = limits.get(member.name)
            if limit is None and named is not None and _named_result(member.name, named):
                limit = _RESULT_FILE_LIMIT
                if total + member.size > _RESULT_TOTAL_LIMIT or len(files) >= _RESULT_COUNT_LIMIT:
                    truncated = True
                    continue
            if limit is None or not member.isreg() or member.size > limit:
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            content = handle.read(limit + 1)[:limit]
            if member.name == _IMAGES_FILE:
                images, others = _images(content)
            elif member.name == _RESULT_MANIFEST and named is not None:
                with contextlib.suppress(ValueError):
                    truncated = truncated or json.loads(content.decode("utf-8")).get("truncated") is True
            else:
                files[member.name] = content
                total += len(content)
    return files, images, others, truncated


def _named_result(name: str, named: Sequence[str]) -> bool:
    """Returns whether a result path is plain and lies under one of the step's named entries."""
    parts = name.split("/")
    if not 0 < len(parts) <= _RESULT_DEPTH or not all(_RESULT_PART.fullmatch(part) for part in parts):
        return False
    return parts[0] in named


def _images(content: bytes) -> tuple[tuple[tuple[str, str], ...], int]:
    """Returns each image that the helper found in a mirror's cache, as (name, digest), sorted.

    The helper checks each image of the test user's store against the mirrors' cache, which tests cannot write.
    The host checks each name and digest again, so the report shows only a well-formed reference, and at most 50.
    It also returns how many other images the test user held, which the report counts.
    """
    try:
        found = json.loads(content.decode("utf-8", errors="replace"))
    except ValueError:
        return (), 0
    served = found.get("served") if isinstance(found, dict) else None
    images: set[tuple[str, str]] = set()
    others = 0
    for key in ("unverified", "more"):
        value = found.get(key) if isinstance(found, dict) else None
        others += value if isinstance(value, int) and 0 <= value < 1 << 20 else 0
    for entry in served if isinstance(served, list) else []:
        if not isinstance(entry, dict):
            others += 1
            continue
        name, digest = entry.get("name"), entry.get("digest")
        if isinstance(name, str) and isinstance(digest, str) and _IMAGE_NAME.fullmatch(name) \
                and _IMAGE_ID.fullmatch(digest):
            images.add((name, digest))
        else:
            others += 1
    kept = tuple(sorted(images))
    return kept[:_MAX_IMAGES], others + max(0, len(kept) - _MAX_IMAGES)


@dataclass
class Probe:
    """What the probe found before the tests ran.

    Attributes:
        checks: How many routes the probe tried, across the three kinds of container.
        control: Whether root in the VM reached the host's listener: "open", "closed", or "none".
    """

    checks: int = 0
    control: str = "none"


@dataclass
class Session:
    """One run's use of the test VM: open it, run each step, then close it.

    Attributes:
        runner: The subprocess boundary.
        runtime: The host's container runtime, which saves the step image for the VM.
        pull: Whether the grant `testcontainers = "pull"` turns the mirrors on.
        scratch: A folder of the run's output folder for the files that go to the VM.
    """

    runner: process.CommandRunner
    runtime: str
    pull: bool
    scratch: Path
    cpus: int = 0
    probe: Probe = dataclasses.field(default_factory=Probe)
    left_out: int = 0
    _job: str = ""
    _home: str = ""
    _started: bool = False
    _local: Path | None = None
    _lock: object = None

    def open(self, image: str, workdir: Path) -> None:
        """Starts the VM if it is stopped, sends the helper, the image, and the build, and probes the VM.

        Raises:
            TestVmError: If the VM does not exist, a step fails, or the probe finds a route out.
        """
        # The image is checked first, so an image that is missing or lags its folder stops the run before the VM
        # starts or is locked (#520).
        image_id = self._image_id(image)
        current = state(self.runner)
        if not current.exists:
            raise TestVmError(f"The test VM {VM_NAME} does not exist. forepass init creates it.")
        self._take_lock(current.folder)
        self.cpus = current.cpus
        if current.status != "Running":
            _check(self.runner, lima("start", "--tty=false", VM_NAME), _START_SECONDS,
                   "Lima could not start the test VM")
            self._started = True
        home = _check(self.runner, self._shell("printenv", "HOME"), 60, "The test VM did not answer").stdout.strip()
        if not _HOME.fullmatch(home) or ".." in home.split("/"):
            raise TestVmError(f"The test VM gave a home folder that is not valid: {home[:80]!r}.")
        check_setup(self.runner)
        self._home = home
        self._job = f"run-{secrets.token_hex(8)}"
        self._local = Path(tempfile.mkdtemp(prefix="test-vm-", dir=self.scratch))
        job = self._local / self._job
        job.mkdir()
        (job / "image-id").write_text(image_id + "\n", encoding="utf-8")
        (job / "image-ref").write_text(image + "\n", encoding="utf-8")
        self.left_out = build_tar(workdir, job / "work.tar")
        _check(self.runner, self._shell("mkdir", "-p", f"{home}/forepass/jobs"), 60,
               "The test VM could not make its job folder")
        # The helper comes from this copy of ForePass at each run, so the VM never runs an older one.
        _check(self.runner, lima("copy", str(files_dir() / "forepass_vm.py"), f"{VM_NAME}:{home}/forepass/"),
               _STEP_SECONDS, "Lima could not copy the helper into the test VM")
        held = self.runner.run(self._helper("has-image", image_id), timeout=60).exit_code == 0
        if not held:
            _check(self.runner, [self.runtime, "save", "-o", str(job / "image.tar"), image], _STEP_SECONDS,
                   f"The container runtime could not save the image {image}")
        _check(self.runner, lima("copy", "-r", str(job), f"{VM_NAME}:{home}/forepass/jobs/"), _STEP_SECONDS,
               "Lima could not copy the build into the test VM")
        shutil.rmtree(job, ignore_errors=True)
        _check(self.runner, self._helper("prepare", self._job, "pull" if self.pull else "none"), _STEP_SECONDS,
               "The test VM could not get ready")
        self._probe()

    def _take_lock(self, folder: str) -> None:
        """Locks Lima's own folder of the VM, so that a second run cannot remove the test user under this one.

        The lock is on the folder itself, so it writes no file. The system drops it when the run ends.
        """
        if not folder or not Path(folder).is_dir():
            raise TestVmError(f"Lima gave no folder for the test VM {VM_NAME}, so the run cannot lock it.")
        handle = os.open(folder, os.O_RDONLY)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            os.close(handle)
            raise TestVmError("Another ForePass run uses the test VM. Run this one when it ends.") from error
        self._lock = handle

    def _image_id(self, image: str) -> str:
        result = _check(self.runner, [self.runtime, "image", "inspect", "--format", "{{.Id}}", image], 60,
                        f"The image {image} is not on this host. Build it with its build.sh")
        image_id = result.stdout.strip()
        if not _IMAGE_ID.fullmatch(image_id):
            raise TestVmError(f"The container runtime gave an image ID that is not valid: {image_id[:80]!r}.")
        # The VM runs this image, so the run record names its ID, as for a container on the host (#512), and the
        # image must be built from the folder that ForePass ships for it (#520).
        if isinstance(self.runner, container.ImageGuard):
            self.runner.check_build(self.runtime, image)
            self.runner.note(image, image_id)
        return image_id

    def _probe(self) -> None:
        listener = _Listener()
        try:
            address = host_address() or "-"
            result = self.runner.run(self._helper("probe", self._job, address, str(listener.port)),
                                     timeout=_PROBE_SECONDS)
        finally:
            listener.close()
        report = self._fetch(f"jobs/{self._job}/probe.json")
        try:
            found = json.loads(report.decode("utf-8")) if report else {}
        except ValueError:
            found = {}
        problems = [str(item) for item in found.get("problems", [])] if isinstance(found, dict) else []
        results = found.get("results", {}) if isinstance(found, dict) else {}
        self.probe = Probe(checks=sum(len(lines) for lines in results.values() if isinstance(lines, list)),
                           control=str(found.get("control", "none")) if isinstance(found, dict) else "none")
        if result.exit_code != 0 or problems or not self.probe.checks:
            detail = prose.sentences(problems) or prose.sentences([_last_line(result.stderr) or
                                                                    f"It exited with status {result.exit_code}"])
            raise TestVmError(f"The test VM's probe found it not safe, so no test ran there. {detail}")

    def run_step(
        self,
        index: int,
        argv: Sequence[str],
        files: Mapping[str, bytes],
        timeout: float,
        *,
        results: Sequence[str] | None = None,
        folders: Sequence[str] = (),
    ) -> StepResult:
        """Runs one step's container in the VM and returns its result.

        Args:
            index: The step's number in the session.
            argv: The step's `podman run` command, which the helper runs as the test user.
            files: The files that the step's output folder starts with, by name.
            timeout: The step's time limit in seconds, which the helper enforces.
            results: The entries of the output folder to bring back, or None for PIT's fixed result files.
            folders: The folders that the output folder starts with, even when they hold no file.

        Raises:
            TestVmError: If a step of Lima or of the helper fails.
        """
        if self._local is None:
            raise TestVmError("The test VM's session is not open.")
        step = self._local / str(index)
        step.mkdir()
        spec: dict[str, object] = {"argv": list(argv), "timeout": timeout}
        if results is not None:
            spec["results"] = list(results)
        (step / "step.json").write_text(json.dumps(spec), encoding="utf-8")
        with tarfile.open(step / "pit.tar", "w") as archive:
            for name in folders:
                info = tarfile.TarInfo(name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        steps = f"{self._home}/forepass/jobs/{self._job}/steps"
        _check(self.runner, self._shell("mkdir", "-p", steps), 60, "The test VM could not make its step folder")
        _check(self.runner, lima("copy", "-r", str(step), f"{VM_NAME}:{steps}/"), _STEP_SECONDS,
               "Lima could not copy the step into the test VM")
        shutil.rmtree(step, ignore_errors=True)
        try:
            ran = self.runner.run(self._helper("run", self._job, str(index)), timeout=timeout + _BACKSTOP_SECONDS)
        except process.CommandTimeoutError as error:
            raise TestVmError("The test VM did not end the step at its time limit.") from error
        if ran.exit_code != 0:
            raise TestVmError(f"The test VM could not run the step: {_last_line(ran.stderr) or ran.exit_code}")
        exit_info = self._fetch(f"jobs/{self._job}/steps/{index}/exit.json")
        try:
            outcome = json.loads(exit_info.decode("utf-8"))
        except ValueError as error:
            raise TestVmError("The test VM gave no exit code for the step.") from error
        found, images, others, truncated = read_named_result(
            self._fetch(f"jobs/{self._job}/steps/{index}/result.tar"), results
        )
        return StepResult(
            exit_code=int(outcome.get("code", 1)),
            timed_out=bool(outcome.get("timed_out", False)),
            stdout=ran.stdout,
            stderr=ran.stderr,
            files=found,
            images=images,
            other_images=others,
            truncated=truncated,
        )

    def close(self) -> None:
        """Removes the test user and the job from the VM, and stops the VM when this session started it."""
        if self._job and self._home:
            with contextlib.suppress(ForePassError):
                self.runner.run(self._helper("finish", self._job), timeout=_STEP_SECONDS)
        if self._started:
            with contextlib.suppress(ForePassError):
                self.runner.run(lima("stop", VM_NAME), timeout=_START_SECONDS)
        if self._local is not None:
            shutil.rmtree(self._local, ignore_errors=True)
        if isinstance(self._lock, int):
            os.close(self._lock)
            self._lock = None

    def _shell(self, *command: str) -> list[str]:
        return lima("shell", "--workdir", "/", VM_NAME, "--", *command)

    def _helper(self, *args: str) -> list[str]:
        return self._shell("sudo", "python3", "-I", f"{self._home}/forepass/forepass_vm.py", *args)

    def _fetch(self, relative: str) -> bytes:
        """Copies one file of the job back from the VM and returns its bytes, or b"" when it is missing."""
        if self._local is None:
            return b""
        target = self._local / "fetched"
        target.unlink(missing_ok=True)
        result = self.runner.run(lima("copy", f"{VM_NAME}:{self._home}/forepass/{relative}", str(target)),
                                 timeout=_STEP_SECONDS)
        if result.exit_code != 0 or not target.is_file():
            return b""
        data = target.read_bytes()
        target.unlink(missing_ok=True)
        return data
