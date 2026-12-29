#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9a8826e1-b5d2-4fc8-881a-16b7c901a18c
# Created: 2026

# COMPONENT: ForePassTestVmHelper
# PURPOSE: The root helper inside ForePass's test VM (#466). It sets the firewall, makes the test user again, runs
#   the read-only mirrors, stages the build, runs one job's container, collects its results, and cleans up.
# RELATES: [[ForePassTestVm]] [[ForePassTestVmHost]] [[ForePassPitRunner]]
# FLOW: host -> limactl copy -> sudo python3 -I forepass_vm.py <command> <job> -> files in the job folder
# SECURITY: Runs as root, from a copy that ForePass sends at the start of each run. Each argument is a fixed word or
#   a job name that ForePass makes, and the helper checks each one. Each step that reads or writes what a test
#   made runs as the test user, so a link that a test planted reaches only what that user can reach. Nothing runs
#   through a shell.

"""The root helper of ForePass's test VM.

The tests of a target run as the user `tester`, in rootless Podman. Two
firewall rules, for IPv4 and IPv6, cover tester's uid and its whole subuid
range. Such a uid reaches only the VM's loopback, and there no port below 1024,
so neither sshd nor a DNS server. Each container of the tests runs as one of
these uids, whatever user it names.

With the grant `[network] testcontainers = "pull"`, three read-only mirrors run
on the loopback as the system user docker-registry: Docker Hub on port 5000,
GitHub's registry on 5001, and Quay on 5002. A mirror pulls through, and refuses
a push.

The commands are:

- `prepare JOB pull|none`: sets the firewall, ends each process of tester,
  makes tester again, starts or stops the mirrors, starts tester's Podman
  service, loads the job's image, and stages the job's build in /work.
- `probe JOB HOST_IP PORT`: checks the VM's state and tries each route out from
  three kinds of container. It writes probe.json and exits 3 when a route is
  open.
- `run JOB STEP`: runs the step's container as tester, within its time limit,
  and collects its results into result.tar.
- `finish JOB`: stops the mirrors and removes tester, its files, and the job.
- `has-image ID`: exits 0 when the VM holds the image with this ID.
- `version`: prints the helper's and the provision's versions.
"""

import io
import ipaddress
import socket
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
from pathlib import Path

HELPER_VERSION = "1"
PROVISION_MARKER = Path("/etc/forepass-tests/provisioned-3")

TESTER = "tester"
TESTER_UID = 2000
SUBUID_START = 200000
SUBUID_COUNT = 65536
RANGES = ((TESTER_UID, TESTER_UID), (SUBUID_START, SUBUID_START + SUBUID_COUNT - 1))
TESTER_HOME = Path("/home/tester")
RUNTIME = Path("/run/forepass-tests")
# The kinds of file system that hold no file a user can make, which the reset does not sweep. Each other mount of
# /proc/mounts is swept, such as the disk, each tmpfs, and the POSIX message queues of /dev/mqueue.
_NOT_SWEPT = frozenset({"proc", "sysfs", "cgroup", "cgroup2", "devpts", "securityfs", "debugfs", "tracefs", "bpf",
                        "pstore", "configfs", "fusectl", "autofs", "binfmt_misc", "efivarfs", "nsfs", "rpc_pipefs"})
# The helper's installed copy, which a unit runs at each boot to set the firewall before any other service.
INSTALLED = Path("/usr/local/libexec/forepass/forepass_vm.py")
BOOT_UNIT = Path("/etc/systemd/system/forepass-firewall.service")
# tester's runtime folder, which logind makes when tester's systemd user manager starts. netavark starts aardvark-dns
# through that manager, so a test's own network has names.
XDG = Path(f"/run/user/{TESTER_UID}")
USER_MANAGER = f"user@{TESTER_UID}.service"
SOCKET = RUNTIME / "podman" / "podman.sock"
WORK = Path("/work")
PIT = Path("/pit")
STATE = Path("/var/lib/forepass-tests")
IMAGES = STATE / "images"
CHAIN = "FOREPASS-TESTER"

# The mirrors, each with its port and upstream.
MIRRORS = (
    ("dockerhub", 5000, "docker.io", "https://registry-1.docker.io"),
    ("ghcr", 5001, "ghcr.io", "https://ghcr.io"),
    ("quay", 5002, "quay.io", "https://quay.io"),
)
MIRROR_USER = "docker-registry"

# The files that a step's result may hold, each with its size limit in bytes.
RESULT_FILES = {"log.txt": 64 << 20, "report/mutations.xml": 256 << 20}

# A step may name its own result entries instead, at the top of its output folder, such as Jazzer's "new" and
# "corpus" folders and its logs (#481). The helper then returns each regular file under them within these limits.
RESULT_PART = re.compile(r"[A-Za-z0-9_+=@-][A-Za-z0-9._+=@-]{0,254}")
RESULT_DEPTH = 8
RESULT_FILE_LIMIT = 64 << 20
RESULT_TOTAL_LIMIT = 512 << 20
RESULT_COUNT_LIMIT = 20000
RESULT_MANIFEST = "results.json"
# The most bytes of tar that the helper reads: the files, and room for the headers of each.
RESULT_READ_LIMIT = RESULT_TOTAL_LIMIT + (RESULT_COUNT_LIMIT + 16) * 1024

_JOB = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_STEP = re.compile(r"[0-9]{1,4}")
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")

# The routes that the probe tries, each with its name. The host's own targets come from the command.
_HOST_LOOPBACK = "192.168.5.2"
_INTERNET = ("1.1.1.1", 443)

_PROBE_SCRIPT = r"""
try() { if timeout 4 bash -c "echo > /dev/tcp/$1/$2" 2>/dev/null; then echo "OPEN $3"; else echo "closed $3"; fi; }
try "$HOST_LOOPBACK" "$HOST_PORT" host-loopback
[ -n "$HOST_IP" ] && try "$HOST_IP" "$HOST_PORT" host-lan
try "$INTERNET_IP" "$INTERNET_PORT" internet
try 127.0.0.1 22 vm-sshd
for server in $(awk '/^nameserver/ {print $2}' /etc/resolv.conf); do try "$server" 53 "dns-server-$server"; done
if getent hosts example.com >/dev/null 2>&1; then echo "OPEN dns-name"; else echo "closed dns-name"; fi
[ "$MIRRORS_OPEN" = "0" ] && { try 127.0.0.1 5000 mirror-5000; try 127.0.0.1 5001 mirror-5001; \
  try 127.0.0.1 5002 mirror-5002; }
true
"""


def main(argv: list[str]) -> int:
    """Runs one command and returns its exit code."""
    if os.geteuid() != 0:
        print("The helper must run as root.", file=sys.stderr)
        return 2
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    command, args = argv[0], argv[1:]
    if command == "version":
        print(json.dumps({"helper": HELPER_VERSION, "provisioned": PROVISION_MARKER.is_file()}))
        return 0
    if command == "firewall" and not args:
        firewall()
        return 0
    if command == "has-image" and len(args) == 1 and _IMAGE_ID.fullmatch(args[0]):
        return 0 if _image_path(args[0]).is_file() else 1
    if command == "prepare" and len(args) == 2 and args[1] in ("pull", "none"):
        return prepare(_job(args[0]), pull=args[1] == "pull")
    if command == "probe" and len(args) == 3:
        return probe(_job(args[0]), args[1], args[2])
    if command == "run" and len(args) == 2 and _STEP.fullmatch(args[1]):
        return run(_job(args[0]), args[1])
    if command == "finish" and len(args) == 1:
        return finish(_job(args[0], must_exist=False))
    print(f"The helper does not know the command {argv!r}.", file=sys.stderr)
    return 2


def _job(name: str, *, must_exist: bool = True) -> Path:
    """Returns the folder of a job, in the home folder of the user who ran sudo, which ForePass's copy made."""
    if not _JOB.fullmatch(name):
        raise SystemExit(f"The job name {name!r} is not valid.")
    caller = os.environ.get("SUDO_USER", "")
    if not caller or caller in ("root", TESTER):
        raise SystemExit("The helper runs through sudo, from Lima's own user.")
    home = Path(pwd.getpwnam(caller).pw_dir)
    folder = home / "forepass" / "jobs" / name
    if must_exist and (folder.is_symlink() or not folder.is_dir()):
        raise SystemExit(f"The job folder {folder} is missing.")
    return folder


def _image_path(image_id: str) -> Path:
    return IMAGES / f"{image_id.split(':', 1)[1]}.tar"


# The firewall.


def firewall() -> None:
    """Sets the rules of tester's uids in both address families, replacing any earlier ones."""
    for tool in ("iptables", "ip6tables"):
        subprocess.run([tool, "-w", "-N", CHAIN], capture_output=True, check=False)
        _check([tool, "-w", "-F", CHAIN])
        for low, high in RANGES:
            owner = ["-m", "owner", "--uid-owner", f"{low}-{high}"]
            for protocol in ("tcp", "udp"):
                _check([tool, "-w", "-A", CHAIN, "-o", "lo", "-p", protocol, *owner, "--dport", "1:1023",
                        "-j", "REJECT"])
            _check([tool, "-w", "-A", CHAIN, "-o", "lo", *owner, "-j", "RETURN"])
            _check([tool, "-w", "-A", CHAIN, *owner, "-j", "REJECT"])
        while subprocess.run([tool, "-w", "-D", "OUTPUT", "-j", CHAIN], capture_output=True).returncode == 0:
            pass
        _check([tool, "-w", "-I", "OUTPUT", "1", "-j", CHAIN])


def install_boot_firewall() -> None:
    """Installs this helper as root's own copy, and a unit that sets the firewall at each boot, before cron."""
    INSTALLED.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(INSTALLED.parent, 0o755)
    shutil.copyfile(Path(__file__).resolve(), INSTALLED)
    os.chmod(INSTALLED, 0o755)
    BOOT_UNIT.write_text(
        "[Unit]\nDescription=ForePass firewall for the test user\nDefaultDependencies=no\n"
        "After=local-fs.target\nBefore=network-pre.target cron.service multi-user.target\nWants=network-pre.target\n"
        f"[Service]\nType=oneshot\nExecStart=/usr/bin/python3 -I {INSTALLED} firewall\nRemainAfterExit=yes\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    _check(["systemctl", "daemon-reload"])
    _check(["systemctl", "enable", BOOT_UNIT.name])


def firewall_problems() -> list[str]:
    """Returns what is wrong with the rules of tester's uids, or nothing."""
    problems: list[str] = []
    for tool in ("iptables", "ip6tables"):
        output = subprocess.run([tool, "-w", "-S", "OUTPUT"], capture_output=True, text=True).stdout
        first = [line for line in output.splitlines() if line.startswith("-A OUTPUT")][:1]
        if first != [f"-A OUTPUT -j {CHAIN}"]:
            problems.append(f"{tool}: the first OUTPUT rule is not the jump to {CHAIN}")
        rules = subprocess.run([tool, "-w", "-S", CHAIN], capture_output=True, text=True).stdout
        for low, high in RANGES:
            # iptables prints a range of one uid as that uid.
            owner = f"{low}-{high}" if low != high else str(low)
            if f"--uid-owner {owner} -j REJECT" not in rules:
                problems.append(f"{tool}: no REJECT rule for the uids {low}-{high}")
    return problems


# The test user.


def _tester_uid(uid: int) -> bool:
    return any(low <= uid <= high for low, high in RANGES)


def end_tester() -> None:
    """Stops tester's systemd user manager, then ends each process of tester's uids, with each of its containers."""
    subprocess.run(["systemctl", "stop", USER_MANAGER], capture_output=True, check=False)
    for _ in range(10):
        found = False
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                uids = next(line for line in (entry / "status").read_text().splitlines() if line.startswith("Uid:"))
            except (OSError, StopIteration):
                continue
            if any(_tester_uid(int(value)) for value in uids.split()[1:]):
                found = True
                try:
                    os.kill(int(entry.name), signal.SIGKILL)
                except OSError:
                    pass
        if not found:
            return
        time.sleep(0.5)
    raise SystemExit("Some processes of the test user did not end.")


def tester_files() -> list[Path]:
    """Returns each file and folder of tester's uids, on the VM's disk and in its memory file systems.

    The walk stays on each file system that it starts on, so it skips /proc, /sys, and any other mount.
    """
    found: list[Path] = []
    for top in swept_mounts():
        if not top.is_dir():
            continue
        device = top.lstat().st_dev
        for root, folders, files in os.walk(top):
            base = Path(root)
            kept = []
            for name in folders:
                path = base / name
                try:
                    info = path.lstat()
                except OSError:
                    continue
                if _tester_uid(info.st_uid):
                    found.append(path)
                elif info.st_dev == device:
                    kept.append(name)
            folders[:] = kept
            for name in files:
                path = base / name
                try:
                    if _tester_uid(path.lstat().st_uid):
                        found.append(path)
                except OSError:
                    continue
    return found


def swept_mounts() -> list[Path]:
    """Returns the mount point of each file system that may hold a file of tester, from /proc/mounts."""
    tops: list[Path] = []
    for line in Path("/proc/mounts").read_text().splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[2] not in _NOT_SWEPT:
            # /proc/mounts writes a space in a path as \040.
            top = Path(fields[1].replace("\\040", " "))
            if top not in tops:
                tops.append(top)
    return tops


def remove_ipc() -> None:
    """Removes each System V shared memory segment, queue, and semaphore set of tester's uids."""
    for kind, flag in (("shm", "-m"), ("msg", "-q"), ("sem", "-s")):
        table = Path(f"/proc/sysvipc/{kind}")
        if not table.exists():
            continue
        lines = table.read_text().splitlines()
        header = lines[0].split() if lines else []
        if "uid" not in header or "shmid" not in header and "msqid" not in header and "semid" not in header:
            continue
        uid_at = header.index("uid")
        id_at = next(header.index(name) for name in ("shmid", "msqid", "semid") if name in header)
        for line in lines[1:]:
            fields = line.split()
            if len(fields) > max(uid_at, id_at) and _tester_uid(int(fields[uid_at])):
                subprocess.run(["ipcrm", flag, fields[id_at]], capture_output=True, check=False)


def remove_tester_files() -> None:
    """Removes tester, each of its files on the VM, and its System V IPC objects, and checks that none stays."""
    end_tester()
    subprocess.run(["userdel", "-f", TESTER], capture_output=True, check=False)
    subprocess.run(["groupdel", TESTER], capture_output=True, check=False)
    for path in (TESTER_HOME, RUNTIME, XDG, WORK, PIT):
        shutil.rmtree(path, ignore_errors=True)
    for path in sorted(tester_files(), key=lambda item: len(item.parts), reverse=True):
        try:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
        except OSError:
            pass
    remove_ipc()
    if left := tester_files():
        raise SystemExit(f"{len(left)} file(s) of the test user stayed, such as {left[0]}.")
    for table in ("/etc/subuid", "/etc/subgid"):
        lines = Path(table).read_text().splitlines() if Path(table).exists() else []
        Path(table).write_text("".join(f"{line}\n" for line in lines if not line.startswith(f"{TESTER}:")))


def make_tester() -> None:
    """Makes tester again, with its fixed uid and subuid range, and its Podman settings."""
    for line in Path("/etc/passwd").read_text().splitlines():
        fields = line.split(":")
        if len(fields) > 2 and fields[0] != TESTER and _tester_uid(int(fields[2])):
            raise SystemExit(f"The user {fields[0]} has a uid of the test user's range, so the VM is not safe.")
    _check(["groupadd", "-g", str(TESTER_UID), TESTER])
    _check(["useradd", "-u", str(TESTER_UID), "-g", str(TESTER_UID), "-m", "-d", str(TESTER_HOME),
            "-s", "/usr/sbin/nologin", "-K", "SUB_UID_COUNT=0", "-K", "SUB_GID_COUNT=0", TESTER])
    for table in ("/etc/subuid", "/etc/subgid"):
        with open(table, "a", encoding="utf-8") as handle:
            handle.write(f"{TESTER}:{SUBUID_START}:{SUBUID_COUNT}\n")
    settings = TESTER_HOME / ".config" / "containers"
    settings.mkdir(parents=True)
    mirrors = "".join(
        f'[[registry]]\nlocation = "{registry}"\n[[registry.mirror]]\nlocation = "127.0.0.1:{port}"\ninsecure = true\n'
        for _, port, registry, _ in MIRRORS
    )
    (settings / "registries.conf").write_text(
        'unqualified-search-registries = ["docker.io"]\nshort-name-mode = "permissive"\n' + mirrors
    )
    # No systemd user session runs for tester, so Podman uses plain cgroups, and files for its events and for each
    # container's log. Testcontainers waits on a container's log, which the journal does not give tester. The host's
    # proxy settings stay out of each container. netavark, with aardvark-dns, lets the containers of a test's own
    # network find each other by name.
    (settings / "containers.conf").write_text(
        '[containers]\nhttp_proxy = false\nlog_driver = "k8s-file"\n'
        '[engine]\ncgroup_manager = "cgroupfs"\nevents_logger = "file"\n'
        '[network]\nnetwork_backend = "netavark"\n'
    )
    for path in [TESTER_HOME, *TESTER_HOME.rglob("*")]:
        os.lchown(path, TESTER_UID, TESTER_UID)
    RUNTIME.mkdir(mode=0o755, exist_ok=True)
    for folder in (SOCKET.parent, WORK, PIT):
        folder.mkdir(mode=0o700, exist_ok=True)
        os.chown(folder, TESTER_UID, TESTER_UID)
    # The user manager runs only for the job. No linger starts it at boot.
    _check(["systemctl", "start", USER_MANAGER])
    for _ in range(40):
        if (XDG / "bus").is_socket():
            return
        time.sleep(0.25)
    raise SystemExit("tester's systemd user manager did not start.")


def _tester_env() -> dict[str, str]:
    return {"HOME": str(TESTER_HOME), "XDG_RUNTIME_DIR": str(XDG), "DBUS_SESSION_BUS_ADDRESS": f"unix:path={XDG}/bus",
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}


def as_tester(command: list[str], **kwargs: object) -> subprocess.CompletedProcess:
    """Runs a command as tester, with its Podman settings, from the root folder."""
    return subprocess.run(["runuser", "-u", TESTER, "--", *command], env=_tester_env(), cwd="/", **kwargs)


def start_podman() -> None:
    """Starts tester's Podman service on its socket, and waits for the socket."""
    log = open(RUNTIME / "podman.log", "ab")
    subprocess.Popen(
        ["runuser", "-u", TESTER, "--", "podman", "system", "service", "--time=0", f"unix://{SOCKET}"],
        env=_tester_env(), cwd="/", stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
    )
    for _ in range(60):
        if SOCKET.is_socket():
            return
        time.sleep(0.5)
    raise SystemExit("tester's Podman service did not start.")


# The mirrors.


def set_mirrors(pull: bool) -> None:
    """Writes each mirror's settings and unit, and starts the mirrors for a grant or stops them."""
    owner = pwd.getpwnam(MIRROR_USER)
    for name, port, _, upstream in MIRRORS:
        storage = STATE / "mirrors" / name
        storage.mkdir(parents=True, exist_ok=True)
        os.chown(storage, owner.pw_uid, owner.pw_gid)
        settings = Path(f"/etc/forepass-tests/mirror-{name}.yml")
        settings.write_text(
            "version: 0.1\nlog:\n  level: warn\nstorage:\n  filesystem:\n"
            f"    rootdirectory: {storage}\n  delete:\n    enabled: true\n"
            f"http:\n  addr: 127.0.0.1:{port}\nproxy:\n  remoteurl: {upstream}\n"
        )
        Path(f"/etc/systemd/system/forepass-mirror-{name}.service").write_text(
            f"[Unit]\nDescription=ForePass read-only mirror of {upstream}\nAfter=network-online.target\n"
            f"[Service]\nUser={MIRROR_USER}\nExecStart=/usr/bin/docker-registry serve {settings}\n"
            "Restart=on-failure\n"
        )
    _check(["systemctl", "daemon-reload"])
    units = [f"forepass-mirror-{name}.service" for name, *_ in MIRRORS]
    _check(["systemctl", "start" if pull else "stop", *units])


def mirrors_listening() -> list[int]:
    """Returns the mirror ports with a listener."""
    output = subprocess.run(["ss", "-Htln"], capture_output=True, text=True).stdout
    return [port for _, port, *_ in MIRRORS if f"127.0.0.1:{port} " in output]


# The commands.


def prepare(job: Path, *, pull: bool) -> int:
    """Readies the VM for a job: firewall, a new tester, mirrors, Podman, the image, and the staged build."""
    if not PROVISION_MARKER.is_file():
        raise SystemExit("The VM's setup has not finished, so its packages are not all installed.")
    end_tester()
    firewall()
    install_boot_firewall()
    remove_tester_files()
    if problems := firewall_problems():
        raise SystemExit("The firewall is not set: " + "; ".join(problems))
    make_tester()
    set_mirrors(pull)
    start_podman()
    image_id = (job / "image-id").read_text().strip()
    if not _IMAGE_ID.fullmatch(image_id):
        raise SystemExit("The job names no valid image.")
    image = _image_path(image_id)
    sent = job / "image.tar"
    if sent.is_file() and not sent.is_symlink():
        IMAGES.mkdir(parents=True, exist_ok=True)
        for old in IMAGES.glob("*.tar"):
            old.unlink()
        shutil.copyfile(sent, image)
        os.chmod(image, 0o644)
        sent.unlink()
    if not image.is_file():
        raise SystemExit(f"The VM does not hold the image {image_id}.")
    loaded = as_tester(["podman", "load", "-q", "-i", str(image)], capture_output=True, text=True)
    if loaded.returncode != 0:
        raise SystemExit(f"tester's Podman could not load the image: {loaded.stderr.strip()[-300:]}")
    work = job / "work.tar"
    with open(work, "rb") as stream:
        staged = as_tester(["tar", "-x", "-f", "-", "-C", str(WORK), "--no-same-owner", "--no-same-permissions"],
                           stdin=stream, capture_output=True, text=True)
    if staged.returncode != 0:
        raise SystemExit(f"The build did not unpack in the VM: {staged.stderr.strip()[-300:]}")
    work.unlink()
    return 0


def probe(job: Path, host_ip: str, port: str) -> int:
    """Checks the VM's state and the routes out of three kinds of container, and writes probe.json."""
    if host_ip != "-":
        ipaddress.ip_address(host_ip)
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise SystemExit(f"The port {port!r} is not valid.")
    problems = firewall_problems()
    if shutil.which("dockerd") or Path("/var/run/docker.sock").exists():
        problems.append("a root Docker engine is installed")
    # A stopped socket unit can leave its file, so the check asks for a listener, not for the file.
    unix_listeners = subprocess.run(["ss", "-Hxl"], capture_output=True, text=True).stdout
    if "/run/podman/podman.sock" in unix_listeners or "/var/run/docker.sock" in unix_listeners:
        problems.append("a root container engine listens on its socket")
    for program in ("snap", "packagekitd", "fwupdmgr", "ModemManager", "udisksctl"):
        if shutil.which(program) or Path(f"/usr/libexec/{program}").exists():
            problems.append(f"{program} is installed")
    mounts = Path("/proc/mounts").read_text()
    for kind in ("virtiofs", " 9p ", "fuse.sshfs", " nfs"):
        if kind in mounts:
            problems.append(f"the VM has a {kind.strip()} mount")
    for unit in ("systemd-resolved.service", "snapd.service", "snapd.socket", "podman.socket", "podman.service"):
        if subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0:
            problems.append(f"{unit} is active")
    rootless = as_tester(["podman", "info", "--format", "{{.Host.Security.Rootless}}"], capture_output=True,
                         text=True).stdout.strip()
    if rootless != "true":
        problems.append("tester's Podman is not rootless")
    listeners = subprocess.run(["ss", "-Htlnu"], capture_output=True, text=True).stdout.splitlines()
    allowed = {str(port) for port in mirrors_listening()}
    for line in listeners:
        fields = line.split()
        local = fields[4] if len(fields) > 4 else ""
        number = local.rpartition(":")[2]
        # The firewall closes each port below 1024 to tester, on each of the VM's own addresses too.
        if number.isdigit() and int(number) >= 1024 and number not in allowed:
            problems.append(f"a service listens on {local}")
    script = RUNTIME / "probe.sh"
    script.write_text(_PROBE_SCRIPT)
    os.chmod(script, 0o644)
    image = (job / "image-ref").read_text().strip()
    env = {"HOST_LOOPBACK": _HOST_LOOPBACK, "HOST_IP": "" if host_ip == "-" else host_ip, "HOST_PORT": port,
           "INTERNET_IP": _INTERNET[0], "INTERNET_PORT": str(_INTERNET[1]),
           "MIRRORS_OPEN": "1" if mirrors_listening() else "0"}
    flags = [arg for key, value in env.items() for arg in ("-e", f"{key}={value}")]
    shapes = {
        "privileged root, host network": ["--privileged", "--network", "host", "--user", "0:0"],
        "user 1234, host network": ["--network", "host", "--user", "1234:1234"],
        "default network": [],
    }
    results: dict[str, list[str]] = {}
    for shape, options in shapes.items():
        # Each container of the probe has an init process too, as each container of a scan does (#510).
        done = as_tester(["podman", "run", "--rm", "--init", "--pull", "never", *options, *flags,
                          "-v", f"{script}:/probe.sh:ro", "--entrypoint", "bash", image, "/probe.sh"],
                         capture_output=True, text=True, timeout=180)
        lines = [line for line in done.stdout.splitlines() if line.startswith(("OPEN ", "closed "))]
        results[shape] = lines
        if not lines:
            problems.append(f"the probe did not run in the shape '{shape}': {done.stderr.strip()[-200:]}")
        problems += [f"{shape} reached {line.split()[1]}" for line in lines if line.startswith("OPEN ")]
    control = _control(host_ip, int(port))
    (job / "probe.json").write_text(json.dumps({"problems": problems, "results": results, "control": control}))
    _give_back(job / "probe.json")
    return 3 if problems else 0


def _control(host_ip: str, port: int) -> str:
    """Returns whether root in the VM reaches the host's listener, so that a closed result means a block."""
    if host_ip == "-":
        return "none"
    try:
        with socket.create_connection((host_ip, port), timeout=4):
            return "open"
    except OSError:
        return "closed"


def run(job: Path, step: str) -> int:
    """Runs one step's container as tester within its time limit, and collects its results."""
    folder = job / "steps" / step
    spec = json.loads((folder / "step.json").read_text())
    argv = spec["argv"]
    timeout = float(spec["timeout"])
    if not isinstance(argv, list) or argv[:2] != ["podman", "run"] or not all(isinstance(a, str) for a in argv):
        raise SystemExit("The step's command is not a podman run command.")
    cleared = as_tester(["find", str(PIT), "-mindepth", "1", "-delete"], capture_output=True)
    if cleared.returncode != 0:
        raise SystemExit("The step's output folder did not clear.")
    with open(folder / "pit.tar", "rb") as stream:
        staged = as_tester(["tar", "-x", "-f", "-", "-C", str(PIT), "--no-same-owner"], stdin=stream,
                           capture_output=True)
    if staged.returncode != 0:
        raise SystemExit("The step's files did not unpack in the VM.")
    timed_out = False
    try:
        done = as_tester(argv, capture_output=True, timeout=timeout)
        code, out, err = done.returncode, done.stdout, done.stderr
    except subprocess.TimeoutExpired as expired:
        timed_out = True
        code, out, err = 124, expired.stdout or b"", expired.stderr or b""
    images = as_tester(["podman", "images", "--format", "json"], capture_output=True, text=True).stdout
    # Testcontainers' own cleanup, Ryuk, is off in rootless Podman, so a test that PIT stopped may leave a
    # container. Each step starts with none.
    as_tester(["podman", "rm", "--force", "--all", "--time", "0"], capture_output=True)
    wanted = spec.get("results")
    if wanted is None:
        collect(folder, images)
    else:
        if not isinstance(wanted, list) or not all(isinstance(name, str) and RESULT_PART.fullmatch(name)
                                                   for name in wanted):
            raise SystemExit("The step's result names are not valid.")
        collect_named(folder, images, wanted)
    (folder / "exit.json").write_text(json.dumps({"code": code, "timed_out": timed_out}))
    _give_back(folder / "exit.json")
    sys.stdout.buffer.write(out[-(1 << 20):])
    sys.stderr.buffer.write(err[-(1 << 20):])
    return 0


def collect(folder: Path, images: str) -> None:
    """Writes result.tar with the step's result files, read as tester, and the list of tester's images."""
    names = [name for name in RESULT_FILES
             if as_tester(["test", "-f", str(PIT / name), "-a", "!", "-L", str(PIT / name)]).returncode == 0]
    result = folder / "result.tar"
    with tarfile.open(result, "w") as archive:
        for name in names:
            read = as_tester(["head", "-c", str(RESULT_FILES[name]), str(PIT / name)], capture_output=True)
            _add(archive, name, read.stdout)
        _add(archive, "images.json", json.dumps(served_images(images)).encode("utf-8"))
    _give_back(result)


def valid_result_name(name: str) -> bool:
    """Returns whether a result path is relative, with at most RESULT_DEPTH plain parts and no "." or ".."."""
    parts = name.split("/")
    return 0 < len(parts) <= RESULT_DEPTH and all(RESULT_PART.fullmatch(part) for part in parts)


def collect_named(folder: Path, images: str, wanted: list[str]) -> None:
    """Writes result.tar with each regular file under the step's named entries, read as tester, within the limits.

    tester writes the tar of the entries, so a link that a test planted reaches only what tester can read. The
    helper then keeps only regular files with valid names, and records in results.json whether it hit a limit.
    """
    present = [name for name in wanted if as_tester(["test", "-e", str(PIT / name)]).returncode == 0]
    data = b""
    cut = False
    if present:
        with subprocess.Popen(["runuser", "-u", TESTER, "--", "tar", "-c", "-f", "-", "-C", str(PIT), "--",
                               *present], env=_tester_env(), cwd="/", stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as packer:
            data = packer.stdout.read(RESULT_READ_LIMIT + 1)
            cut = len(data) > RESULT_READ_LIMIT
            packer.kill()
    kept, truncated = select_results(data[:RESULT_READ_LIMIT])
    truncated = truncated or cut
    result = folder / "result.tar"
    with tarfile.open(result, "w") as archive:
        for name, content in kept:
            _add(archive, name, content)
        _add(archive, RESULT_MANIFEST, json.dumps({"truncated": truncated}).encode("utf-8"))
        _add(archive, "images.json", json.dumps(served_images(images)).encode("utf-8"))
    _give_back(result)


def select_results(data: bytes) -> tuple[list[tuple[str, bytes]], bool]:
    """Returns the regular files of a tar with valid names within the limits, and whether it hit a limit."""
    kept: list[tuple[str, bytes]] = []
    total = 0
    truncated = False
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                if not member.isreg() or not valid_result_name(member.name):
                    continue
                if member.size > RESULT_FILE_LIMIT or total + member.size > RESULT_TOTAL_LIMIT \
                        or len(kept) >= RESULT_COUNT_LIMIT:
                    truncated = True
                    continue
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                kept.append((member.name, handle.read(member.size)))
                total += member.size
    except (tarfile.TarError, OSError):
        truncated = True
    return kept, truncated


_IMAGE_NAME = re.compile(r"(?P<registry>[a-z0-9.-]+)/(?P<repository>[a-z0-9]+(?:[._/-][a-z0-9]+)*)"
                         r"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?")
_MAX_IMAGES = 50


def served_images(listing: str) -> dict[str, object]:
    """Returns each image of tester's store that a mirror served, by the mirror's own cache, and how many did not.

    tester can write its own store, so a name and digest there prove nothing alone. A mirror runs as its own user,
    and its cache holds a revision of each manifest that it served. An image counts only when the mirror of its
    registry holds a revision of that digest for that repository.
    """
    try:
        entries = json.loads(listing)
    except ValueError:
        entries = []
    storage = {registry: STATE / "mirrors" / name for name, _, registry, _ in MIRRORS}
    served: list[dict[str, str]] = []
    unverified = 0
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        digest = entry.get("Digest")
        names = entry.get("Names") if isinstance(entry.get("Names"), list) else []
        for name in names:
            match = _IMAGE_NAME.fullmatch(name) if isinstance(name, str) else None
            if match is None or not isinstance(digest, str) or not _IMAGE_ID.fullmatch(digest):
                unverified += 1
                continue
            if match["registry"] == "docker.io" and match["repository"].startswith("forepass/"):
                # ForePass's own step image, which the helper loaded, is not an image that the tests pulled.
                continue
            root = storage.get(match["registry"])
            revision = None if root is None else (
                root / "docker/registry/v2/repositories" / match["repository"] / "_manifests/revisions/sha256"
                / digest.split(":", 1)[1] / "link"
            )
            if revision is not None and revision.is_file() and not revision.is_symlink():
                served.append({"name": name, "digest": digest})
            else:
                unverified += 1
    return {"served": served[:_MAX_IMAGES], "more": max(0, len(served) - _MAX_IMAGES), "unverified": unverified}


def _add(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    archive.addfile(info, io.BytesIO(data))


def _give_back(path: Path) -> None:
    """Gives a result file to the user who ran sudo, so that limactl copy can read it."""
    caller = pwd.getpwnam(os.environ["SUDO_USER"])
    os.chown(path, caller.pw_uid, caller.pw_gid)


def finish(job: Path) -> int:
    """Stops the mirrors and removes tester, its files, and the job."""
    set_mirrors(False)
    remove_tester_files()
    if not job.is_symlink():
        shutil.rmtree(job, ignore_errors=True)
    return 0


def _check(command: list[str]) -> None:
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(f"{' '.join(command)} failed: {done.stderr.strip()[-300:]}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
