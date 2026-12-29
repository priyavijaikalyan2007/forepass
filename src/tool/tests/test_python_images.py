# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 153cc65a-e426-44fa-bfd7-c3cc33e477fa
# Created: 2026

# COMPONENT: ForePassPythonImageTests
# PURPOSE: Checks that each Python image pins and hashes every package, and that the build checks each one's age.
# RELATES: [[ForePassPythonPins]] [[ForePassImages]]
# FLOW: pytest -> containers/*/Dockerfile and requirements -> the rules of #319; PyPI and the images when allowed
# SECURITY: The PyPI test runs only when FOREPASS_NETWORK_TESTS=1, and the image test only when FOREPASS_IMAGE_TESTS=1,
#           offline, with --pull never.

"""Tests of the Python installs of ForePass's images (#319)."""

import datetime as dt
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

import pytest

from forepass.core import tool_lock

_CONTAINERS = Path(__file__).resolve().parents[3] / "containers"
_PYTHON_IMAGES = sorted(folder.name for folder in _CONTAINERS.iterdir() if (folder / "pip.txt").is_file())
# A pinned line, its hashes, and the comment above it that records the newest upload time of its wheels.
_PIN = re.compile(
    r"# (?P<label>[^\n]+): \d+ wheel\(s\), the newest uploaded (?P<uploaded>\d{4}-\d\d-\d\d \d\d:\d\d) UTC\.\n"
    r"(?P<name>[A-Za-z0-9._-]+)==(?P<version>[^ \\\n]+)(?P<hashes>(?: \\\n    --hash=sha256:[0-9a-f]{64})+)\n"
)
_SEVEN_DAYS = dt.timedelta(days=7)


def _pins(path: Path) -> list[re.Match]:
    text = path.read_text(encoding="utf-8")
    pins = list(_PIN.finditer(text))
    # Every line that is not a comment belongs to a pin, so no package goes unhashed or without its upload time.
    covered = "".join(match.group(0) for match in pins)
    loose = [line for line in text.splitlines() if line.strip() and not line.startswith("#") and line not in covered]
    assert loose == [], f"{path}: {loose}"
    return pins


def _normal(name: str) -> str:
    """Returns a package name in the form of PEP 503, so that typing_extensions matches typing-extensions."""
    return re.sub(r"[-_.]+", "-", name).lower()


def test_each_python_image_is_found() -> None:
    assert _PYTHON_IMAGES == ["actionlint", "bandit", "detect-secrets", "djlint", "jinja", "ruff"]


def test_every_pip_command_under_containers_follows_the_age_rule() -> None:
    # Each install reads only the downloads that pip checked with --uploaded-prior-to P7D, except the bootstrap of
    # the pinned pip itself, which the check then downloads again.
    for dockerfile in sorted(_CONTAINERS.glob("*/Dockerfile")):
        text = dockerfile.read_text(encoding="utf-8").replace("\\\n", " ")
        commands = re.findall(r"\bpip3? (install|download)\b([^;&\n]*)", text)
        if not commands:
            continue
        assert dockerfile.parent.name in _PYTHON_IMAGES, f"{dockerfile} runs pip without pip.txt"
        for verb, options in commands:
            for flag in ("--only-binary=:all:", "--no-deps", "--require-hashes"):
                assert flag in options, f"{dockerfile}: pip {verb} lacks {flag}"
        kinds = [(verb, "-r pip.txt" in options and "-r requirements.txt" not in options, options)
                 for verb, options in commands]
        assert [verb for verb, bootstrap, _ in kinds] == ["install", "download", "install"], dockerfile
        assert kinds[0][1], f"{dockerfile}: the first install is not the bootstrap of pip.txt alone"
        assert "--uploaded-prior-to P7D" in kinds[1][2] and "-r pip.txt -r requirements.txt" in kinds[1][2]
        assert "--no-index --find-links wheels" in kinds[2][2] and "--report " in kinds[2][2]


@pytest.mark.parametrize("image", _PYTHON_IMAGES)
def test_each_requirement_is_pinned_hashed_and_dated(image: str) -> None:
    folder = _CONTAINERS / image
    assert [match["name"] for match in _pins(folder / "pip.txt")] == ["pip"]
    pins = _pins(folder / "requirements.txt")
    assert pins and all(match["name"] != "pip" for match in pins)


def test_build_sh_and_each_image_install_the_same_pinned_pip() -> None:
    def pins(path: Path) -> list[tuple[str, str, str]]:
        return [(match["name"], match["version"], match["hashes"]) for match in _pins(path)]

    want = pins(_CONTAINERS.parent / "pip.txt")
    assert want and all(pins(_CONTAINERS / image / "pip.txt") == want for image in _PYTHON_IMAGES)


@pytest.mark.skipif(os.environ.get("FOREPASS_NETWORK_TESTS") != "1", reason="Set FOREPASS_NETWORK_TESTS=1 to run "
                    "the network tests.")
@pytest.mark.parametrize("image", _PYTHON_IMAGES)
def test_each_pinned_wheel_is_on_pypi_and_seven_days_old(image: str) -> None:
    # pip skips the age check when an index gives no upload time, so this test reads each file's time itself.
    now = dt.datetime.now(dt.timezone.utc)
    for path in (_CONTAINERS / image / "pip.txt", _CONTAINERS / image / "requirements.txt"):
        for match in _pins(path):
            request = urllib.request.Request(f"https://pypi.org/pypi/{match['name']}/{match['version']}/json",
                                             headers={"User-Agent": "forepass-tools-check"})
            with urllib.request.urlopen(request, timeout=30) as response:
                files = {item["digests"]["sha256"]: item for item in json.load(response)["urls"]}
            for value in re.findall(r"[0-9a-f]{64}", match["hashes"]):
                assert value in files, f"{path}: {match['name']} has no file with hash {value}"
                uploaded = dt.datetime.fromisoformat(files[value]["upload_time_iso_8601"].replace("Z", "+00:00"))
                assert uploaded.strftime("%Y-%m-%d %H:%M") <= match["uploaded"], f"{path}: {match['name']}"
                assert now - uploaded >= _SEVEN_DAYS, f"{path}: {match['name']} is under seven days old"


@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the "
                    "image tests.")
@pytest.mark.parametrize("image", _PYTHON_IMAGES)
def test_each_image_holds_exactly_its_pins_and_keeps_the_evidence(image: str) -> None:
    lock = tool_lock.load(_CONTAINERS.parent / "tools.lock")
    source = lock.tools[image].source
    done = subprocess.run(
        ["docker", "run", "--rm", "--init", "--pull", "never", "--network", "none",
         "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "sh", source, "-c",
         "pip freeze --all; echo ---; cat /usr/local/share/forepass-pip-report.json; echo; echo ---;"
         " cat /usr/local/share/forepass-pip-cutoff.txt"],
        capture_output=True, text=True, timeout=120,
    )
    assert done.returncode == 0, done.stderr
    frozen, report, cutoff = done.stdout.split("\n---\n")
    want = {(_normal(m["name"]), m["version"]) for m in _pins(_CONTAINERS / image / "requirements.txt")}
    held = {(_normal(name), version) for name, _, version in (line.partition("==") for line in frozen.split())}
    assert held - {("pip", "26.3.1")} == want
    installed = json.loads(report)["install"]
    assert {(_normal(item["metadata"]["name"]), item["metadata"]["version"]) for item in installed} == want
    assert all(item["download_info"]["archive_info"]["hashes"]["sha256"] for item in installed)
    assert cutoff.strip().endswith("--uploaded-prior-to P7D")


def test_no_pin_uses_the_one_digest_that_the_user_excepted_from_the_age_rule() -> None:
    # The user excepted one Temurin digest on 20 December 2026. #500 replaced it with a build that meets the rule,
    # so no exception is in force, and that digest may not come back without a new approval (#319).
    lapsed = "a14f6874e06bff96fbb3eba067a30fdb3581cf6ec59e1666b0e32b8635242138"
    root = _CONTAINERS.parent
    files = [root / "tools.lock", root / "tools.parts.toml", *sorted(_CONTAINERS.glob("*/Dockerfile"))]
    assert [path.name for path in files if lapsed in path.read_text(encoding="utf-8")] == []
