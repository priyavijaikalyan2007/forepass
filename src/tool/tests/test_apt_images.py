# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 43c32e58-6da0-4696-bcc3-174303057be8
# Created: 2026

# COMPONENT: ForePassAptImageTests
# PURPOSE: Checks that each apt install of an image changes only the packages that it pins, and that each Ubuntu
#          pin is at least seven days old, or approved by the user.
# RELATES: [[ForePassPythonImageTests]] [[ForePassNodeImageTests]] [[ForePassImages]]
# FLOW: pytest -> containers/*/Dockerfile and apt.txt -> the rules of #519 and #521; Launchpad and the images
#       when allowed
# SECURITY: The Launchpad test runs only when FOREPASS_NETWORK_TESTS=1, and the image test only when
#           FOREPASS_IMAGE_TESTS=1, offline, with --pull never.

"""Tests of the apt installs of ForePass's images (#519, #521)."""

import datetime as dt
import importlib.util
import os
import re
import subprocess
from pathlib import Path

import pytest

from forepass.core import tool_lock

_ROOT = Path(__file__).resolve().parents[3]
_CONTAINERS = _ROOT / "containers"
_APT_IMAGES = sorted(folder.name for folder in _CONTAINERS.iterdir() if (folder / "apt.txt").is_file())
# A pin with the time that Ubuntu published it, and an optional approval of the user above it.
_PIN = re.compile(
    r"# (?P<name>\S+) (?P<version>\S+): published (?P<published>\d{4}-\d\d-\d\d \d\d:\d\d) UTC\.\n"
    r"(?P<exception># Exception: the user approved this version on (?P<approved>\d{4}-\d\d-\d\d),"
    r"[^\n]*\n(?:#[^\n]*\n)*)?(?P=name)=(?P=version)\n"
)
_SEVEN_DAYS = dt.timedelta(days=7)


def _pins(image: str) -> list[re.Match]:
    text = (_CONTAINERS / image / "apt.txt").read_text(encoding="utf-8")
    pins = list(_PIN.finditer(text))
    covered = "".join(match.group(0) for match in pins)
    loose = [line for line in text.splitlines() if line.strip() and not line.startswith("#") and line not in covered]
    assert pins and loose == [], f"{image}: {loose}"
    return pins


def test_each_apt_image_is_found() -> None:
    assert _APT_IMAGES == ["infer", "java-build"]


def test_every_apt_install_under_containers_changes_only_what_it_pins() -> None:
    for dockerfile in sorted(_CONTAINERS.glob("*/Dockerfile")):
        text = dockerfile.read_text(encoding="utf-8")
        if "apt-get install" not in text:
            continue
        name = dockerfile.parent.name
        if name == "plpgsql_check":
            # The base is the user's own PostgreSQL image, so the build adds only the plpgsql_check package, and
            # fails when apt would change any other one, such as the server (#521).
            assert 'plan="$(apt-get install --yes --simulate' in text
            assert 'if [ "${plan}" != "${package}" ]; then' in text
            continue
        assert name in _APT_IMAGES, f"{dockerfile} runs apt without apt.txt"
        assert "xargs apt-get install --yes --no-install-recommends < /tmp/forepass-pins" in text, dockerfile
        assert "if ! cmp -s /tmp/forepass-pins /tmp/forepass-changed; then" in text, dockerfile
        assert text.count("apt-get install") == 1, dockerfile
        # Each version that a part pins in an ARG is one of the pins.
        pinned = {f"{match['name']}={match['version']}" for match in _pins(name)}
        checks = re.findall(r'grep -qx "([a-z0-9.+-]+)=\$\{([A-Z_]+)\}"', text)
        assert checks, dockerfile
        for package, argument in checks:
            value = re.search(rf"^ARG {argument}=(\S+)$", text, re.MULTILINE)
            assert value and f"{package}={value.group(1)}" in pinned, (dockerfile, package)


@pytest.mark.skipif(os.environ.get("FOREPASS_NETWORK_TESTS") != "1", reason="Set FOREPASS_NETWORK_TESTS=1 to run "
                    "the network tests.")
@pytest.mark.parametrize("image", _APT_IMAGES)
def test_each_pin_is_published_and_seven_days_old_or_approved(image: str) -> None:
    spec = importlib.util.spec_from_file_location("pin_ubuntu_packages", _ROOT / "scripts" / "pin_ubuntu_packages.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    now = dt.datetime.now(dt.timezone.utc)
    for match in _pins(image):
        times = [script.published("noble", match["name"], match["version"], arch) for arch in script.ARCHES]
        assert None not in times, f"{image}: Ubuntu has not published {match['name']} {match['version']}"
        newest = max(times)
        assert f"{newest:%Y-%m-%d %H:%M}" == match["published"], f"{image}: {match['name']}"
        if now - newest >= _SEVEN_DAYS:
            continue
        # A younger version needs the user's approval, given on or after the day that Ubuntu published it.
        assert match["approved"], f"{image}: {match['name']} {match['version']} is under seven days old"
        assert match["approved"] >= f"{newest:%Y-%m-%d}", f"{image}: {match['name']}"


@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the "
                    "image tests.")
def test_the_java_build_image_holds_each_pinned_version() -> None:
    # Infer's apt install runs in a stage whose files the image does not keep, so only the Java build is checked.
    source = tool_lock.load(_ROOT / "tools.lock").tools["java-build"].source
    done = subprocess.run(
        ["docker", "run", "--rm", "--init", "--pull", "never", "--network", "none",
         "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "dpkg-query", source,
         "-W", "-f", "${Package}=${Version}\\n"],
        capture_output=True, text=True, timeout=120,
    )
    assert done.returncode == 0, done.stderr
    held = set(done.stdout.split())
    assert {f"{match['name']}={match['version']}" for match in _pins("java-build")} <= held
