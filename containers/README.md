<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: bd627644-f9f8-4c9e-8e3f-b200e312f4eb
Created: 2026
-->

<!-- AGENT: How to build the self-built tool images for ForePass. -->

# Self-built tool images

Most tools ship an official container image, which ForePass pins by digest in
`tools.lock`. A few tools have no official image, such as detect-secrets, a
Python tool. For these, ForePass checks in a Dockerfile and a build script, so a
user builds the image themselves. In the future these images may be published to
a container registry, which would turn the local tag into a pinned digest.

Each self-built image has its own folder here, with a `Dockerfile` and a
`build.sh`. Each `build.sh` labels its image with the hash of its folder, as
`org.forepass.build-context`, from `build_context.py` (#520). A run compares
that label with the folder, so it never uses an image that lags its folder.
Build the image again after each change to its folder. The Dockerfile pins the base image by digest and the tool by an
exact version.

A Node image pins every package by version and SHA-512 in its
`package-lock.json` (#519). `scripts/lock_npm_packages.sh` writes the lock
with npm's `--before`, set to seven days ago, so each locked version is at
least seven days old. The build runs `npm ci --ignore-scripts`, so it installs
exactly the locked tree, and no package's install script runs. A network test,
`test_node_images.py`, reads each locked version's time from npm's registry.

An image that installs Ubuntu packages names each package that its apt install
adds or changes, by exact version, in its `apt.txt` (#519). The build fails
when apt changes any other package. Ubuntu's snapshot archive does not serve
arm64, so the pins carry the age check. `scripts/pin_ubuntu_packages.py` writes
each pin with the time that Ubuntu first published it, on arm64 and amd64, from
Launchpad. It refuses a version younger than seven days.

A younger version
needs the user's approval, written above its pin. A network test,
`test_apt_images.py`, reads each time from Launchpad again.

The plpgsql_check image builds on the user's own PostgreSQL image, so it adds
only the plpgsql_check package (#521). When that package needs a newer server
than the base holds, the build fails, and names the version that it needs.

A Python image pins every package that it holds, by exact version and SHA-256,
in its `requirements.txt` (#319). That includes each package that the tool
needs, such as the six that Bandit needs. pip installs binary wheels only, with
`--no-deps`, so the image holds exactly that set. The base image's pip has no
age check, so it first installs the pinned pip of `pip.txt`. That pip then
downloads every package with `--uploaded-prior-to P7D`, so the build fails on
any file younger than seven days.

Each Python image keeps pip's install report in
`/usr/local/share/forepass-pip-report.json`, and the build time in
`/usr/local/share/forepass-pip-cutoff.txt`. A comment above each pin records
the newest upload time of its wheels. `scripts/pin_python_wheels.py` writes the
pins from PyPI, and it refuses a wheel younger than seven days.

pip skips the age check when an index gives no upload time. PyPI gives one for
every file. A network test, `test_python_images.py`, reads each pinned file's
upload time from PyPI itself, so a gap there shows too.

The .NET image is different. It pins the analyzers by version and fetches them
from NuGet during the build, so the build needs the network once. The build then
compiles a stub project through the same injection path a scan uses. This proves
that the analyzers load on the pinned SDK. The build fails if one cannot, so a
gap shows at build time, not during a scan.

The plpgsql_check image is different too. It builds onto a PostgreSQL image
that you choose, so the check runs on the same version and extensions as your
database. The build script takes that image's name, never pulls it, and builds
from its digest. apt installs the signed PGDG package of plpgsql_check during
the build, so the build needs the network once:

```bash
./containers/plpgsql_check/build.sh pgvector/pgvector:pg17
```

## Build an image

```bash
./containers/detect-secrets/build.sh
```

Set `FOREPASS_CONTAINER_RUNTIME=podman` to build with Podman instead of Docker.

A runner whose self-built image is not present reports a skip, with a hint to
run the build script. The run continues, and the report records it. ForePass runs
a self-built image with `--pull never`, so a missing image is never fetched from
a registry under the same name.

## Images

| Tool | Folder | Tag |
|---|---|---|
| detect-secrets | `detect-secrets/` | `forepass/detect-secrets:1.5.0` |
| opengrep | `opengrep/` | `forepass/opengrep:2.2.0` |
| bandit | `bandit/` | `forepass/bandit:1.9.4` |
| ruff | `ruff/` | `forepass/ruff:0.17.6` |
| shellcheck | `shellcheck/` | `forepass/shellcheck:0.12.0` |
| actionlint | `actionlint/` | `forepass/actionlint:1.7.12` |
| compose | `compose/` | `forepass/compose:5.8.1` |
| jinja | `jinja/` | `forepass/jinja:3.1.6` |
| djlint | `djlint/` | `forepass/djlint:1.54.8` |
| template-js | `template-js/` | `forepass/template-js:1.0.0` |
| eslint | `eslint/` | `forepass/eslint:10.16.0` |
| dotnet | `dotnet/` | `forepass/dotnet:10.0` |
| java-build | `java-build/` | `forepass/java-build:3.10.3-jdk17-jdk25` |
| freemarker | `freemarker/` | `forepass/freemarker:2.3.35` |
| velocity | `velocity/` | `forepass/velocity:2.5` |
| archunit | `archunit/` | `forepass/archunit:1.5.1` |
| pmd | `pmd/` | `forepass/pmd:7.30.0-jdk25` |
| spotbugs | `spotbugs/` | `forepass/spotbugs:4.10.5-jdk25` |
| errorprone | `errorprone/` | `forepass/errorprone:2.54.0-jdk25` |
| infer | `infer/` | `forepass/infer:1.3.0-jdk25`, built for linux/amd64 |
| pit | `pit/` | `forepass/pit:1.31.0-jdk25` |
| jazzer | `jazzer/` | `forepass/jazzer:0.30.0-jdk25` |
| osv-scanner | `osv-scanner/` | `forepass/osv-scanner:2.7.1` |
| dependency-check | `dependency-check/` | `forepass/dependency-check:13.1.0` |
| test (BATS) | `test/` | `forepass/test:bats-1.14.0` |

## The test VM

The folder `test-vm/` holds no image. It holds the Lima settings of ForePass's
test VM, `forepass-tests.yaml`, and the helper that runs as root in the VM,
`forepass_vm.py`. `forepass init` creates the VM from them, and each run of
`forepass mutate` with `test_vm = true` sends the helper again. See
[The test VM](../docs/forepass/test-vm.md).
