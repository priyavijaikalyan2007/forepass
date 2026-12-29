# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: df282458-fc94-4bfc-a8ef-a10a7fc10617
# Created: 2026

# COMPONENT: ForePassInit
# PURPOSE: The `forepass init` command: creates ForePass's test VM, probes it, and stops it (#466).
# RELATES: [[ForePassTestVmHost]] [[ForePassCli]]
# FLOW: cli -> run_init -> test_vm.create -> test_vm.Session.open (probe) -> close -> limactl stop
# SECURITY: Creates or deletes the VM only when you run this command. The probe must find no route out of the VM's
#   test containers, or the command fails.

"""The `forepass init` command.

The command creates the test VM from containers/test-vm/forepass-tests.yaml,
then runs the same probe as each scan: three kinds of container try to reach
the host's loopback, the host's LAN address, the internet, DNS, and the VM's
sshd. It needs the PIT image, which the probe runs in.
"""

import tempfile
from collections.abc import Callable
from pathlib import Path

from forepass.core import configuration, process, test_vm, tool_lock
from forepass.core.errors import ForePassError
from forepass.tracks import code

_RANGES = {"cpus": (1, 64), "memory": (2, 256), "disk": (20, 2048)}


def run_init(
    *,
    cpus: int | None,
    memory_gib: int | None,
    disk_gib: int | None,
    replace: bool,
    global_config: str | None,
    progress: Callable[[str], None],
    runner: process.CommandRunner | None = None,
) -> str:
    """Creates the test VM, probes it, stops it, and returns a summary.

    Raises:
        ForePassError: If a size is out of range, the PIT image is not built, or a step fails.
    """
    sizes = {
        "cpus": test_vm.DEFAULT_CPUS if cpus is None else cpus,
        "memory": test_vm.DEFAULT_MEMORY_GIB if memory_gib is None else memory_gib,
        "disk": test_vm.DEFAULT_DISK_GIB if disk_gib is None else disk_gib,
    }
    for name, value in sizes.items():
        low, high = _RANGES[name]
        if not low <= value <= high:
            raise ForePassError(f"The option --{name} expects a whole number from {low} to {high}. It got {value}.")
    command_runner = runner or process.SubprocessRunner()
    config = configuration.load_global(code._global_config_path(global_config))
    lock = tool_lock.load(code._find_tools_lock())
    locked = lock.get("pit")
    image = locked.source or locked.digest
    runtime = config.container_runtime()
    probe_image = command_runner.run([runtime, "image", "inspect", "--format", "{{.Id}}", image], timeout=60)
    if probe_image.exit_code != 0:
        raise ForePassError(f"The probe runs in the PIT image {image}, which is not built. Build it with"
                            " containers/pit/build.sh, then run forepass init again.")
    done = test_vm.create(command_runner, cpus=sizes["cpus"], memory_gib=sizes["memory"], disk_gib=sizes["disk"],
                          replace=replace, progress=progress)
    progress("Probing the test VM ...")
    with tempfile.TemporaryDirectory(prefix="forepass-init-") as scratch:
        session = test_vm.Session(runner=command_runner, runtime=runtime, pull=False, scratch=Path(scratch))
        empty = Path(scratch) / "empty"
        empty.mkdir()
        try:
            session.open(image, empty)
        finally:
            session.close()
    command_runner.run(test_vm.lima("stop", test_vm.VM_NAME), timeout=900)
    control = {
        "open": "A control from the VM's root user reached the same listener, so each closed route is a block.",
        "closed": "The VM's root user did not reach the listener either, so the probe could not prove each block.",
        "none": "The host had no LAN address, so the probe tried no listener there.",
    }.get(session.probe.control, "")
    return (
        f"ForePass {done} the test VM {test_vm.VM_NAME} and stopped it. A scan starts it when the setting"
        f" test_vm = true asks for it. The probe tried {session.probe.checks} routes out from three kinds of"
        f" container, and each was closed. {control}"
    )
