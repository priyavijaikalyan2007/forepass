# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ac8de349-95e9-45d4-bfac-95a1911cf16d
# Created: 2026

# COMPONENT: ForePassWheelTests
# PURPOSE: Builds the wheel offline, installs it outside any checkout, and runs ForePass from it (#515).
# RELATES: [[ForePassResources]] [[ForePassBuild]]
# FLOW: pytest -> copy of the tracked files -> pip wheel -> pip install --target -> python -I -S -> forepass
# SECURITY: The build has no index and no network. The scan runs only when FOREPASS_IMAGE_TESTS=1, with --pull never.

"""Tests that an installed wheel holds and reads each file that a scan needs."""

import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

from forepass.core import resources

_REPOSITORY = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def source(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Copies the files of the working tree, so that no build output reaches the checkout."""
    source = tmp_path_factory.mktemp("source") / "forepass"
    # The tracked files, and the new ones that git does not ignore, as a build of the working tree reads them.
    tracked = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=_REPOSITORY,
                             capture_output=True, check=True).stdout
    for name in tracked.decode().split("\0"):
        if name and (_REPOSITORY / name).is_file():
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(_REPOSITORY / name, source / name)
    return source


@pytest.fixture(scope="module")
def wheel(source: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Builds the wheel from the copy, as pip builds it from a working tree."""
    work = tmp_path_factory.mktemp("wheel")
    out = work / "out"
    subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "-q", "--no-index", "--no-build-isolation", "--no-deps", "-w", str(out),
         str(source)],
        check=True, capture_output=True,
    )
    # The build copies the bundle into its output, never into the source.
    assert not (source / "src" / "tool" / "forepass" / "_bundle").exists()
    return next(out.glob("forepass-*.whl"))


@pytest.fixture(scope="module")
def installed(wheel: Path) -> Path:
    """Installs the wheel and PyYAML, its one dependency, in a folder outside any checkout."""
    lib = wheel.parent.parent / "lib"
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--no-index", "--no-deps", "--target", str(lib),
                    str(wheel)], check=True, capture_output=True)
    yaml_root = Path(yaml.__file__).resolve().parent
    shutil.copytree(yaml_root, lib / "yaml")
    for extension in yaml_root.parent.glob("_yaml*"):
        (shutil.copytree if extension.is_dir() else shutil.copy2)(extension, lib / extension.name)
    return lib


def _python(lib: Path, cwd: Path, code: str, *, path: str = "/usr/bin:/bin") -> subprocess.CompletedProcess:
    # -I drops PYTHONPATH and the user's site, and -S drops the site-packages of the venv, which hold the checkout.
    script = f"import sys\nsys.path.insert(0, {str(lib)!r})\n{code}"
    return subprocess.run([sys.executable, "-I", "-S", "-c", script], cwd=cwd, capture_output=True, text=True,
                          env={"HOME": os.environ.get("HOME", str(cwd)), "PATH": path})


def test_the_wheel_holds_each_file_that_a_scan_reads(wheel: Path) -> None:
    names = set(zipfile.ZipFile(wheel).namelist())
    tracked = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", *resources.BUNDLED],
                             cwd=_REPOSITORY, capture_output=True, text=True, check=True).stdout.split()
    assert len(tracked) > 150
    assert sorted(f"forepass/_bundle/{name}" for name in tracked if f"forepass/_bundle/{name}" not in names) == []
    assert not [name for name in names if "__pycache__" in name or name.endswith(".pyc")]


def test_a_wheel_built_from_the_sdist_holds_the_same_bundle(source: Path, wheel: Path, tmp_path: Path) -> None:
    # ./package.sh builds the sdist, then the wheel from it, so MANIFEST.in must carry each bundled file (#515).
    sdist = tmp_path / "sdist"
    subprocess.run([sys.executable, "setup.py", "-q", "sdist", "-d", str(sdist)], cwd=source, check=True,
                   capture_output=True)
    archive = next(sdist.glob("forepass-*.tar.gz"))
    out = tmp_path / "out"
    subprocess.run([sys.executable, "-m", "pip", "wheel", "-q", "--no-index", "--no-build-isolation", "--no-deps",
                    "-w", str(out), str(archive)], check=True, capture_output=True)

    def bundle(path: Path) -> set[str]:
        return {name for name in zipfile.ZipFile(path).namelist() if "/_bundle/" in name}

    from_sdist = bundle(next(out.glob("forepass-*.whl")))
    assert len(from_sdist) > 150 and from_sdist == bundle(wheel)


def test_an_installed_wheel_reads_its_own_files_from_outside_any_checkout(installed: Path, tmp_path: Path) -> None:
    done = _python(installed, tmp_path, """
import forepass
from forepass.core import container, resources, test_vm, tool_lock
from forepass.normalizer import categories
from forepass.tracks import code
print(forepass.__file__)
print(resources.root())
print(resources.installed())
print(len(tool_lock.load(resources.tools_lock()).tools))
print(len(categories.load_opengrep_rows(code._default_rules_dir())))
print((test_vm.files_dir() / "forepass_vm.py").is_file())
print(container.missing_image_message("docker", "forepass/pmd:7.30.0-jdk25"))
""")
    assert done.returncode == 0, done.stderr
    module, root, flag, tools, rows, helper, message = done.stdout.splitlines()
    assert module.startswith(str(installed)) and root == str(installed / "forepass" / "_bundle")
    assert flag == "True" and int(tools) > 20 and int(rows) > 20 and helper == "True"
    assert f"'bash {installed}/forepass/_bundle/containers/pmd/build.sh'" in message


def test_a_tools_lock_in_the_working_folder_never_chooses_the_images(installed: Path, tmp_path: Path) -> None:
    # A scan runs in the target, so a target's own tools.lock must not stand in for ForePass's (#515). The
    # installation sits inside the target, as a venv in a project does, so a search of its parents finds the lock.
    target = tmp_path / "target"
    target.mkdir()
    (target / "tools.lock").write_text("[tools]\n", encoding="utf-8")
    broken = target / ".venv" / "lib" / "python3" / "site-packages"
    shutil.copytree(installed, broken)
    (broken / "forepass" / "_bundle" / "tools.lock").unlink()
    done = _python(broken, target, "from forepass.core import resources\nprint(resources.tools_lock())")
    assert done.returncode != 0 and "Could not find tools.lock" in done.stderr


@pytest.mark.skipif(os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the "
                    "image tests.")
def test_an_installed_wheel_completes_a_scan_outside_any_checkout(installed: Path, tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "README.md").write_text("# Example\n", encoding="utf-8")
    out = tmp_path / "out"
    runtime = shutil.which("docker")
    assert runtime is not None
    done = _python(installed, tmp_path, f"""
from forepass.cli import cli
sys.argv = ["forepass", "code", {str(target)!r}, "--out", {str(out)!r}]
cli()
""", path=f"{Path(runtime).parent}:/usr/bin:/bin")
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    record = json.loads(next(out.glob("run-*/run.json")).read_text(encoding="utf-8"))
    assert record["images"]
