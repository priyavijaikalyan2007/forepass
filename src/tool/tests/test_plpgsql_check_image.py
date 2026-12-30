# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7648a54d-9a81-4a87-9c8e-660fc8bf9846
# Created: 2026

# COMPONENT: ForePassPlpgsqlCheckImageTests
# PURPOSE: Checks that the user name that the plpgsql_check runner passes is not root in each built image (#510).
# RELATES: [[ForePassPlpgsqlCheckRunner]] [[ForePassContainer]]
# FLOW: pytest -> each local plpgsql_check image -> id in a hardened container -> uid and gid
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1, offline, with --pull never.

import os
import subprocess
from pathlib import Path

import pytest

from forepass.core import container, tool_lock

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")


def test_the_postgres_user_of_each_plpgsql_check_image_is_not_root() -> None:
    # The runner names the image's own user, "postgres", so the builder cannot see its ids. Each local build of the
    # image, one for each PostgreSQL base, is checked.
    source = _LOCK.get("plpgsql_check").source
    listed = subprocess.run(
        ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}", source.partition(":")[0]],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    images = [image for image in listed if image.startswith(f"{source}-")]
    if not images:
        pytest.skip(f"No image of {source} is built. Run containers/plpgsql_check/build.sh with a PostgreSQL image.")
    for image in images:
        argv = container.build_run_command(
            runtime="docker", image=image, command=["-c", "echo $(id -u):$(id -g)"], user="postgres",
            entrypoint="sh",
        )
        done = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=True)
        uid, _, gid = done.stdout.strip().partition(":")
        assert uid.isdigit() and gid.isdigit() and int(uid) != 0 and int(gid) != 0, (image, done.stdout)


def test_each_plpgsql_check_image_runs_the_server_version_of_its_base() -> None:
    # The build adds only the plpgsql_check package, so the check runs the user's own server version (#521).
    source = _LOCK.get("plpgsql_check").source
    listed = subprocess.run(
        ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}", source.partition(":")[0]],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    images = [image for image in listed if image.startswith(f"{source}-")]
    if not images:
        pytest.skip(f"No image of {source} is built. Run containers/plpgsql_check/build.sh with a PostgreSQL image.")

    def server(image: str) -> str:
        argv = container.build_run_command(
            runtime="docker", image=image, user="postgres", entrypoint="sh",
            command=["-c", "dpkg-query -W -f '${Version}' \"postgresql-${PG_MAJOR}\""],
        )
        return subprocess.run(argv, capture_output=True, text=True, timeout=120, check=True).stdout.strip()

    for image in images:
        base = subprocess.run(
            ["docker", "image", "inspect", "--format", '{{index .Config.Labels "org.forepass.base-id"}}', image],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        assert server(image) == server(base), image
