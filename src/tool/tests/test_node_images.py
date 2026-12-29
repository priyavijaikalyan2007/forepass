# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 8cc1da47-4cdc-4b52-9556-93ddef52cae0
# Created: 2026

# COMPONENT: ForePassNodeImageTests
# PURPOSE: Checks that each Node image locks every package by hash, runs no package's script, and that each locked
#          version is at least seven days old.
# RELATES: [[ForePassPythonImageTests]] [[ForePassImages]]
# FLOW: pytest -> containers/*/Dockerfile and package-lock.json -> the rules of #519; npm's registry and the images
#       when allowed
# SECURITY: The registry test runs only when FOREPASS_NETWORK_TESTS=1, and the image test only when
#           FOREPASS_IMAGE_TESTS=1, offline, with --pull never.

"""Tests of the npm installs of ForePass's images (#519)."""

import datetime as dt
import json
import os
import re
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from forepass.core import tool_lock

_CONTAINERS = Path(__file__).resolve().parents[3] / "containers"
_NODE_IMAGES = sorted(folder.name for folder in _CONTAINERS.iterdir() if (folder / "package.json").is_file())
_SEVEN_DAYS = dt.timedelta(days=7)


def _locked(image: str) -> dict[str, dict]:
    packages = json.loads((_CONTAINERS / image / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    return {path: item for path, item in packages.items() if path}


def _name(path: str) -> str:
    return path.rsplit("node_modules/", 1)[-1]


def test_each_node_image_is_found() -> None:
    assert _NODE_IMAGES == ["eslint", "template-js"]


def test_every_npm_command_under_containers_installs_the_lock_and_runs_no_script() -> None:
    for dockerfile in sorted(_CONTAINERS.glob("*/Dockerfile")):
        lines = dockerfile.read_text(encoding="utf-8").splitlines()
        text = "\n".join(line for line in lines if not line.lstrip().startswith("#")).replace("\\\n", " ")
        commands = re.findall(r"\bnpm (\S+)([^;&\n]*)", text)
        if not commands:
            continue
        assert dockerfile.parent.name in _NODE_IMAGES, f"{dockerfile} runs npm without package.json"
        assert "COPY package.json package-lock.json ./" in text, dockerfile
        installs = [(verb, options) for verb, options in commands if verb != "cache"]
        assert [verb for verb, _ in installs] == ["ci"], dockerfile
        assert "--ignore-scripts" in installs[0][1], dockerfile


@pytest.mark.parametrize("image", _NODE_IMAGES)
def test_the_lock_matches_package_json_and_hashes_each_package(image: str) -> None:
    folder = _CONTAINERS / image
    wanted = json.loads((folder / "package.json").read_text(encoding="utf-8"))["dependencies"]
    root = json.loads((folder / "package-lock.json").read_text(encoding="utf-8"))["packages"][""]
    assert root["dependencies"] == wanted
    locked = _locked(image)
    assert all(locked[f"node_modules/{name}"]["version"] == version for name, version in wanted.items())
    for path, item in locked.items():
        assert item["resolved"].startswith("https://registry.npmjs.org/"), path
        assert item["integrity"].startswith("sha512-"), path
        assert not item.get("hasInstallScript"), path


@pytest.mark.skipif(os.environ.get("FOREPASS_NETWORK_TESTS") != "1", reason="Set FOREPASS_NETWORK_TESTS=1 to run "
                    "the network tests.")
@pytest.mark.parametrize("image", _NODE_IMAGES)
def test_each_locked_version_is_on_the_registry_and_seven_days_old(image: str) -> None:
    # npm ci checks the hash of each package and not its age, so this test reads each version's time itself.
    now = dt.datetime.now(dt.timezone.utc)
    for path, item in _locked(image).items():
        name = _name(path)
        url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}/{item['version']}"
        request = urllib.request.Request(url, headers={"User-Agent": "forepass-tools-check"})
        with urllib.request.urlopen(request, timeout=30) as response:
            assert json.load(response)["dist"]["integrity"] == item["integrity"], path
        request = urllib.request.Request(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}",
                                         headers={"User-Agent": "forepass-tools-check",
                                                  "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=30) as response:
            published = json.load(response)["time"][item["version"]]
        age = now - dt.datetime.fromisoformat(published.replace("Z", "+00:00"))
        assert age >= _SEVEN_DAYS, f"{image}: {name} {item['version']} is under seven days old"


@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the "
                    "image tests.")
@pytest.mark.parametrize("image", _NODE_IMAGES)
def test_each_image_holds_exactly_its_locked_tree(image: str) -> None:
    source = tool_lock.load(_CONTAINERS.parent / "tools.lock").tools[image].source
    done = subprocess.run(
        ["docker", "run", "--rm", "--init", "--pull", "never", "--network", "none",
         "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "cat", source,
         "/forepass/node_modules/.package-lock.json"],
        capture_output=True, text=True, timeout=120,
    )
    assert done.returncode == 0, done.stderr
    held = {path: item["version"] for path, item in json.loads(done.stdout)["packages"].items() if path}
    assert held == {path: item["version"] for path, item in _locked(image).items()}
