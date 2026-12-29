<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-FileCopyrightText: 2026 Outcrop Inc, WA, USA. Priya & Vijai Kalyan.
SPDX-License-Identifier: GPL-3.0-or-later
Repository: ForePass
File GUID: d0d02e37-8f37-4376-98a9-55905b092e53
Created: 2026
-->

<!-- AGENT: Project overview, verified setup steps, and the first useful action. -->

# ForePass

Project to wrap security, quality and reliability tools and run them against an existing repository, service or cloud.

## Project overview

Intended users: SaaS developers.

Expected value: Identify many low/medium level security, reliability and quality issues before engaging professional pen testing, compliance or auditing companies.

Read [project facts](<PROJECT.md>) for the user problem, scope, constraints, and success criteria.

## Getting started

ForePass is under construction. The `code` command runs today. The other commands print a message until their track is built.

### Prerequisites

- Python 3.11 or later.
- Docker or Podman. Docker is the default. Set `FOREPASS_CONTAINER_RUNTIME=podman` to use Podman for the build scripts and for each scan.
  The variable wins over the setting `container_runtime` in a `forepass.toml` or the global file.
- Git, to clone the repository.

### Install

```bash
git clone https://github.com/priyavijaikalyan2007/forepass.git
cd forepass
./build.sh
```

`./build.sh` creates `.venv` and installs the `forepass` package with its dev extras. This step downloads Python packages. Each one must be at least seven days old, which pip checks with `--uploaded-prior-to P7D`. When the pip of `.venv` is older than 26.1, the script first installs the pip of `pip.txt`, pinned by hash.
Set `PYTHON` to choose the interpreter.

You can also install the wheel that `./package.sh` builds, such as with `pip install dist/forepass-0.0.1-py3-none-any.whl`.
The wheel holds each file that a scan reads: `tools.lock`, `config/global.toml`, the Opengrep rules, and `containers/`.
ForePass reads them from its installation, or from its checkout, and never from the folder where you run it.

### Get the tool images

ForePass runs each tool in a container. `tools.lock` pins each tool image by digest, and records its source and license class.
Check each source in `tools.lock` before the first run. A scan never pulls an image, so pull each pinned image yourself.

Some tools have no published image. Build those images from the recipes under `containers/`:

```bash
./build.sh images
```

This step pulls the pinned base images. A runner whose image is missing reports a skip, and the run exits with status 3.
The message names the command that pulls or builds the image.

### First run

```bash
./run.sh code <FOLDER> --out <OUTPUT_FOLDER>
```

`./run.sh` starts `forepass` from `.venv` and passes each argument through.
Open `summary.md` or `report.html` in the run folder that the command prints.
Use `./run.sh -- --help` for the help of `forepass`.

### Build, test, package, and clean

| Command | What it does |
|---|---|
| `./build.sh` | Install the package into `.venv` |
| `./build.sh images` | Build the self-built tool images |
| `./test.sh` | Run the tool test suite with pytest |
| `./test.sh scripts` | Run the BATS tests for the root scripts in the test image |
| `./package.sh` | Build the wheel and the source archive into `dist/`. It never publishes |
| `./clean.sh` | Remove the generated output. It keeps `.venv` |

Each script prints its options with `--help`.

## Development

Read [project facts](<PROJECT.md>) for architecture and verified commands.
Read [AGENTS.md](<AGENTS.md>) for agent instructions and component selection.

## Project policies

- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Security reporting](SECURITY.md)
- [License](<LICENSE>)

Repository: https://github.com/priyavijaikalyan2007/forepass
