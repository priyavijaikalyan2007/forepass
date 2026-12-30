<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 69db4c40-b977-4709-b138-13c571d25c25
Created: 2026
-->

<!-- AGENT: User documentation for ForePass's test VM, `forepass init`, the setting test_vm, and the grant
testcontainers. -->

# The test VM

Some tests start their own containers. A test that uses Testcontainers, for
example, starts a Postgres container before it runs. In the normal container of
PIT or Jazzer such a test fails, because ForePass never gives a container the socket of your
container engine. That socket would let a container start another one with your
home folder mounted.

ForePass's test VM gives these tests a container engine of their own, in a
separate Linux VM. The VM shares no folder with your machine, and the tests in
it cannot reach your network. PIT and Jazzer use the VM when a setting asks
for it.

```toml
test_vm = true

[network]
testcontainers = "pull"
```

## Create the VM

The VM runs on Lima 2.3 or later, on macOS. Create it once.

```sh
forepass init
```

The command creates a Lima VM named `forepass-tests`, from the settings file
`containers/test-vm/forepass-tests.yaml`. Its first start downloads Ubuntu
24.04 and installs Podman and `catatonit`, which takes a few minutes. Then it probes the VM,
as each scan does, and stops it. That probe runs in the PIT image, so build that
first with `containers/pit/build.sh`. A run of `forepass fuzz` probes with the
Jazzer image.

| Option | What it does | Default |
|---|---|---|
| `--cpus` | The VM's processors | 4 |
| `--memory` | The VM's memory, in GiB | 8 |
| `--disk` | The VM's disk, in GiB. It holds the images that tests download | 40 |
| `--replace` | Deletes the VM first, with its downloads, then creates it again | Off |

A scan never creates or deletes the VM. When the VM is stopped, a scan starts
it, and stops it again at the end.

### Update a VM from an older ForePass

When a new ForePass adds a package to the VM, run `forepass init` again, with
no `--replace`. It starts the VM, installs the new packages at their pins, and
keeps the mirrors' downloads. Then it probes the VM and stops it. Its sizes
stay, so it ignores `--cpus`, `--memory`, and `--disk`.

A scan on a VM from an older ForePass stops before it runs a test, with this
message:

```text
The test VM forepass-tests has the setup of an older ForePass. forepass init
updates it in place, with its mirrors' downloads.
```

On a VM whose setup is current, `forepass init` says that the VM exists, and
changes nothing. ForePass 29 December 2026 added `catatonit`, the init process
of each container, which Podman's `--init` starts.

## Settings

| Setting | Values | Default |
|---|---|---|
| `test_vm` | `true` or `false` | `false` |
| `[network] testcontainers` | `"pull"` | Not set |

`test_vm = true` runs the tests of `forepass mutate` and the fuzz tests of
`forepass fuzz` in the VM. Without it, PIT and Jazzer run them in their normal
containers, and the note names each test that failed there. The setting
gives your tests a container engine, so only the per-target file
`forepass.toml` may set it, as for the grant.

The grant `testcontainers = "pull"` lets the VM download the images that your
tests name. Only the per-target file `forepass.toml` may set it. Without the
grant, a test that needs an image fails, and Testcontainers retries for several
minutes first. The grant does nothing without `test_vm = true`, and the note
says so.

## What a run does

For each run of `forepass mutate` or `forepass fuzz`, ForePass does these
steps:

1. It starts the VM if it is stopped.
2. It sends the VM a helper script, the image of PIT or Jazzer, and a copy of
   the build. It
   uses `limactl copy`, never a shared folder. The copy holds no link, so it
   holds nothing of your machine past the build.
3. The helper sets the firewall and creates the test user `tester` again. It
   also starts the image mirrors when the grant is set.
4. A probe tries each route out of the VM's containers. If one is open, no test
   runs, and PIT's row says why.
5. PIT runs each module's tests in a container of the VM, as `tester`. Jazzer
   runs each step of each fuzz test there too. That container holds the socket
   of the VM's rootless Podman, so a test can start its own containers.
6. The helper removes each container after a step. It returns only PIT's
   report and log, and the list of images, with their digests. For Jazzer, it
   returns the step's logs, the new failing inputs, and the corpus.
7. At the end, the helper removes `tester`, with each of its processes and
   images. It sweeps each file system of the VM for the files of `tester`'s
   users, and removes their System V IPC objects. It stops if anything stays.
   Only the mirrors' downloads stay for the next run.

The row of PIT or Jazzer names each image that the tests pulled, with its
digest:

```text
The VM's read-only mirrors served the tests 1 image(s):
docker.io/library/postgres:16-alpine (sha256:e7642ac3...).
```

A test can write the test user's own list of images, so that list proves
nothing alone. The helper names an image only when the mirror of its registry
holds that digest for that repository. The mirrors run as their own user, so a
test cannot change what they hold.

## How the VM keeps tests in

The VM has its own kernel. Lima's plain mode disables every mount and every
port forward, so the VM sees no file of yours. The guest cannot reach your
machine's loopback, so it cannot reach a database that listens on
`127.0.0.1`.

The tests run in rootless Podman, as `tester`. The engine's socket gives a test
only what `tester` has, not root. Every container of the tests runs as `tester`
or as a user of its subuid range, whatever user it names. Firewall rules for
IPv4 and IPv6 cover all those users. They let them reach only the VM's own
loopback, and there no port below 1024. So the tests reach no LAN address, no
internet address, no DNS server, and not the VM's SSH server.

The VM runs no service that would fetch something for an ordinary user. Its
setup removes snapd, PackageKit, fwupd, ModemManager, and UDisks. It also disables
systemd-resolved, which would look up a name for any user. Podman's root
service stays off.

With the grant, three read-only mirrors run on the VM's loopback, as their own
system user. They serve Docker Hub on port 5000, GitHub's registry on 5001, and
Quay on 5002. A mirror downloads an image the first time a test asks for it,
and keeps it on the VM's disk for later runs. A mirror refuses each upload, so
a test cannot push your code to a registry.

The probe runs before each run and in `forepass init`. Three containers run
it: a privileged one as root, one as another user on the VM's network, and one
on Podman's own network. Each one tries to reach these targets:

- a listener that ForePass opens on your machine's LAN address
- your machine's loopback, through Lima's host address
- an internet address and each DNS server
- a name lookup
- the VM's SSH server
- the mirrors, when the grant is not set

As a control, the VM's root user tries the same LAN listener. When the control
gets through, each closed route is a real block. The probe also checks the
VM's state:

- the firewall rules are in place
- no root container engine listens
- the VM has no shared folder
- Podman is rootless
- no service listens on another port that the tests could reach

## Limits

- The VM's provision pins Podman and the six other packages that it installs
  by exact version. apt chooses their dependencies when the VM is made, so a
  dependency can be younger than seven days.
- The test VM runs on macOS only. Lima closes the host's loopback to the
  guest only with Apple's Virtualization framework. ForePass has not checked
  a Linux host, so `forepass init` refuses there. Issue #479 tracks a Linux
  host.
- A test chooses which images it pulls. A registry can show the owner of an
  image how often it is pulled, so a test could signal a little data that way.
- Testcontainers' own cleanup, Ryuk, needs a root engine, so it is off. When
  PIT stops a test that ran out of time, the test's containers can stay until
  the module ends. Then the helper removes them.
- The build sits at `/work` both in the VM and in PIT's container.
  Testcontainers' documentation asks for the same path on both sides for a
  bind mount of a test's file.
- A test still has no network of its own, only the mirrors for its images. A
  test that calls an outside service fails, and PIT's note names it.
- A test's containers on a network of their own find each other by name,
  such as `db`, through Podman's aardvark-dns. A name outside that network
  does not resolve.
- One run at a time uses the VM, since each run creates the test user again. A
  run locks Lima's own folder of the VM, which writes no file. A second run
  says that the VM is busy, and PIT does not run there.
- The VM pins each package at the version that ForePass tested. Ubuntu keeps
  only the newest build of a package in its updates. When Ubuntu replaces a
  pinned build, `forepass init` fails until ForePass updates the pin. A VM that
  exists keeps working, since its setup runs once. The message names each
  replaced pin. If Ubuntu replaced the pinned `uidmap` with a build `3.5`, the
  message would start like this:

  ```text
  The test VM forepass-tests could not install the version that ForePass pins
  of 1 package(s): uidmap 1:4.13+dfsg1-4ubuntu3.4 (Ubuntu now offers
  1:4.13+dfsg1-4ubuntu3.5). ...
  ```

  ForePass stops the VM, and leaves it so that you can read its setup log.
  `forepass init --replace` cannot help until ForePass has the newer pin.
  [`forepass tools check`](tools-check.md) reports each such pin before you
  run `forepass init`. A
  failed setup for another reason, such as no network, names apt's last error.
  Then `forepass init --replace` tries again.
- The VM runs images for its own processor, with no emulation. On a Mac with
  Apple silicon, an image with no arm64 build does not start, such as
  `postgis/postgis:16-3.4-alpine`. The test that needs it fails, and PIT's note
  names it.
- ForePass sends each Jazzer step the fuzz test's corpus and stored inputs, and
  gets the corpus back after the step. The helper returns 20,000 files and
  512 MiB at most for each step, and 64 MiB at most for each file. When a step
  passes a limit, Jazzer's note says so, and some corpus entries or inputs do
  not come back.
- The mirrors keep each image on the VM's disk. `forepass init --replace`
  starts again with an empty disk.
