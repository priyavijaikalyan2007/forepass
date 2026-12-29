# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: c17c634d-b2ff-448d-808c-e7a158cf3645
# Created: 2026

"""Tests for the osv-scanner runner (#472).

The canned records follow real osv-scanner 2.7.1 JSON output for a planted package-lock.json and pom.xml, trimmed to
the fields that the converter reads.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from forepass.core import configuration, output_layout, process, tool_lock
from forepass.normalizer import categories
from forepass.runners import base, scan_scope, suppression_comments, tool_settings
from forepass.runners.code_security import java_build, osv_scanner

_LOCK = tool_lock.loads(
    '[tools.osv-scanner]\nversion = "2.7.1"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/osv-scanner:2.7.1"\n'
)
_GRANTED = configuration.Configuration(raw={"network": {"osv": "download"}})


def _vulnerability(vuln_id: str, name: str, fixed: str | None, summary: str = "A summary") -> dict:
    events: list[dict] = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": fixed})
    return {"id": vuln_id, "summary": summary,
            "affected": [{"package": {"ecosystem": "npm", "name": name},
                          "ranges": [{"type": "SEMVER", "events": events}]}]}


def _package(name: str, version: str, ecosystem: str, groups: list[dict], vulns: list[dict]) -> dict:
    return {"package": {"name": name, "version": version, "ecosystem": ecosystem}, "groups": groups,
            "vulnerabilities": vulns}


_LODASH = _package(
    "lodash", "4.17.15", "npm",
    [{"ids": ["GHSA-29mw-wpgm-hmr9"], "aliases": ["CVE-2020-28500", "GHSA-29mw-wpgm-hmr9"], "max_severity": "5.3"},
     {"ids": ["GHSA-p6mc-m468-83gw"], "aliases": ["CVE-2020-8203"], "max_severity": "7.4"}],
    [_vulnerability("GHSA-29mw-wpgm-hmr9", "lodash", "4.17.21",
                    "Regular Expression Denial of Service (ReDoS) in lodash"),
     _vulnerability("GHSA-p6mc-m468-83gw", "lodash", "4.17.19")],
)
_BEANUTILS = _package(
    "commons-beanutils:commons-beanutils", "1.7.0", "Maven",
    [{"ids": ["GHSA-6phf-73q6-gh87"], "aliases": ["CVE-2019-10086"], "max_severity": "7.3"}],
    [{"id": "GHSA-6phf-73q6-gh87", "summary": "Insecure Deserialization",
      "affected": [{"package": {"name": "commons-beanutils:commons-beanutils"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.9.4"}]}]}]}],
)
_SNAKEYAML = _package(
    "org.yaml:snakeyaml", "1.28", "Maven",
    [{"ids": ["GHSA-3mc7-4q67-w48m"], "aliases": ["CVE-2022-25857"], "max_severity": ""}],
    [{"id": "GHSA-3mc7-4q67-w48m", "summary": "Uncontrolled Resource Consumption in snakeyaml", "affected": []}],
)
_CANNED = json.dumps({"results": [
    {"source": {"path": "/scan/app/forepass-resolved/gradle.lockfile", "type": "lockfile"},
     "packages": [_BEANUTILS, _SNAKEYAML]},
    {"source": {"path": "/scan/web/package-lock.json", "type": "lockfile"}, "packages": [_LODASH]},
    {"source": {"path": "/scan/app/pom.xml", "type": "lockfile"}, "packages": [_BEANUTILS]},
]})
_POM = (
    "<project>\n  <dependencies>\n    <dependency>\n      <groupId>commons-beanutils</groupId>\n"
    "      <artifactId>commons-beanutils</artifactId>\n      <version>1.7.0</version>\n    </dependency>\n"
    "  </dependencies>\n</project>\n"
)
_LOCKFILE = '{\n  "packages": {\n    "node_modules/lodash": {\n      "version": "4.17.15"\n    }\n  }\n}\n'


class _FakeCommandRunner:
    """Records each command, and answers the scan with the canned output."""

    def __init__(self, scan: process.CommandResult | None = None, download: process.CommandResult | None = None,
                 raises: Exception | None = None) -> None:
        self.calls: list[list[str]] = []
        self.seeds: dict[str, str] = {}
        self.copies: list[str] = []
        self._scan = scan or process.CommandResult(exit_code=1, stdout=_CANNED, stderr="")
        self._download = download or process.CommandResult(exit_code=0, stdout="{}", stderr="")
        self._raises = raises

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        argv = list(args)
        self.calls.append(argv)
        if self._raises is not None:
            raise self._raises
        source = Path(_mount_source(argv, "/scan"))
        files = sorted(path.relative_to(source).as_posix() for path in source.rglob("*") if path.is_file())
        if "--download-offline-databases" in argv:
            self.seeds = {name: (source / name).read_text(encoding="utf-8") for name in files}
            return self._download
        self.copies = files
        return self._scan


def _mount_source(argv: list[str], target: str) -> str:
    for index, item in enumerate(argv):
        if item in ("-v", "--volume", "--mount") and index + 1 < len(argv):
            value = argv[index + 1]
            if value.startswith("type=bind"):
                fields = dict(part.split("=", 1) for part in value.split(",") if "=" in part)
                if fields.get("target", fields.get("dst")) == target:
                    return fields.get("source", fields.get("src", ""))
            elif value.split(":")[1:2] == [target]:
                return value.split(":")[0]
    raise AssertionError(f"no mount of {target} in {argv}")


def _target(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    target = tmp_path / "target"
    planted = files if files is not None else {
        "app/pom.xml": _POM, "web/package-lock.json": _LOCKFILE, "app/src/main/java/A.java": "class A {}\n",
    }
    for relative, text in planted.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return target


def _context(target: Path, tmp_path: Path, scope: scan_scope.ScanScope | None = None) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, scope=scope or scan_scope.ScanScope())


def _run(tmp_path: Path, fake: _FakeCommandRunner, files: dict[str, str] | None = None,
         config: configuration.Configuration = _GRANTED, build: object | None = None) -> base.RunnerResult:
    target = _target(tmp_path, files)
    runner = osv_scanner.OsvScannerRunner(_LOCK, config, fake, build=build)  # type: ignore[arg-type]
    return runner.run(_context(target, tmp_path))


def _results(result: base.RunnerResult) -> list[dict]:
    assert result.sarif is not None, result.message
    return result.sarif["runs"][0]["results"]


def _by_id(result: base.RunnerResult) -> dict[str, dict]:
    return {item["message"]["text"].split(", ")[1]: item for item in _results(result)}


# Discovery.


def test_dependency_files_reads_each_known_name_and_skips_excluded_folders(tmp_path: Path) -> None:
    target = _target(tmp_path, {
        "Cargo.lock": "", "a/requirements.txt": "", "a/b/App.deps.json": "{}", "node_modules/x/package-lock.json": "",
        "gradle/verification-metadata.xml": "", "other/verification-metadata.xml": "", "README.md": "",
        "c/conan.lock": "", "skip/go.mod": "",
    })
    found = osv_scanner.dependency_files(target, scan_scope.ScanScope(exclude_paths=("skip",)))
    assert found == ["Cargo.lock", "a/b/App.deps.json", "a/requirements.txt", "c/conan.lock",
                     "gradle/verification-metadata.xml"]


def test_each_ecosystem_has_a_seed_file_that_osv_scanner_reads() -> None:
    ecosystems = set(osv_scanner.ECOSYSTEMS.values())
    assert ecosystems == set(osv_scanner.SEEDS)
    for ecosystem, (name, _text) in osv_scanner.SEEDS.items():
        assert osv_scanner.ecosystem_of(name) == ecosystem
    assert osv_scanner.ecosystem_of("src/My.App.deps.json") == "NuGet"
    assert osv_scanner.ecosystem_of("conan.lock") is None


# The runner.


def test_runner_skips_with_no_dependency_file_as_no_input(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake, {"README.md": "x"})
    assert result.status is base.RunnerStatus.SKIPPED
    assert result.no_input
    assert fake.calls == []


def test_runner_skips_without_the_grant_and_says_how_to_grant_it(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake, config=configuration.Configuration(raw={}))
    assert result.status is base.RunnerStatus.SKIPPED
    assert not result.no_input
    assert '[network] osv = "download"' in result.message
    assert fake.calls == []
    assert not (tmp_path / "out" / osv_scanner.DATABASE_FOLDER).exists()


def test_runner_skips_when_not_pinned(tmp_path: Path) -> None:
    target = _target(tmp_path)
    runner = osv_scanner.OsvScannerRunner(tool_lock.loads(""), _GRANTED, _FakeCommandRunner())
    result = runner.run(_context(target, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "not pinned" in result.message


def test_download_sees_only_seed_files_and_the_scan_has_no_network(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.RAN, result.message
    download, scan = fake.calls
    assert fake.seeds == {
        "Maven/gradle.lockfile": osv_scanner.SEEDS["Maven"][1],
        "npm/package-lock.json": osv_scanner.SEEDS["npm"][1],
    }
    assert "--network" not in download
    assert download[download.index("--download-offline-databases") - 3:][:3] == ["scan", "source", "--offline"]
    assert scan[scan.index("--network") + 1] == "none"
    assert "--download-offline-databases" not in scan
    assert "--offline" in scan
    assert fake.copies == ["app/pom.xml", "web/package-lock.json"]
    assert "--user" in scan and "--read-only" in scan and "--read-only" in download
    cache = str(tmp_path / "out" / osv_scanner.DATABASE_FOLDER)
    assert any(cache in item and "/cache" in item and "ro" in item for item in scan)
    assert any(cache in item and "/cache" in item for item in download)
    assert not (tmp_path / "out" / "run-1" / "scratch" / osv_scanner.TOOL_ID).exists()
    assert (tmp_path / "out" / osv_scanner.DATABASE_FOLDER / ".gitignore").read_text(encoding="utf-8") == "*\n"


def test_findings_carry_the_advisory_the_score_the_fix_and_the_line(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner())
    found = _by_id(result)
    redos = found["GHSA-29mw-wpgm-hmr9"]
    assert redos["ruleId"] == osv_scanner.RULE
    assert redos["level"] == "warning"
    assert redos["message"]["text"] == (
        "lodash 4.17.15 has a known vulnerability, GHSA-29mw-wpgm-hmr9, CVE-2020-28500, of CVSS score 5.3."
        " Regular Expression Denial of Service (ReDoS) in lodash. Fixed in 4.17.21."
    )
    location = redos["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "web/package-lock.json"
    assert location["region"]["startLine"] == 3
    assert redos["properties"]["forepass/row"] == "T02-01"
    assert found["GHSA-p6mc-m468-83gw"]["level"] == "error"


def test_an_open_range_says_that_one_range_has_no_fix() -> None:
    advisory = {"id": "GHSA-x", "affected": [
        {"package": {"name": "a:b"}, "ranges": [{"events": [{"introduced": "0"}]}]},
        {"package": {"name": "a:b"}, "ranges": [{"events": [{"introduced": "2.0"}, {"fixed": "2.4"}]}]},
    ]}
    package = _package("a:b", "9.0", "Maven", [{"ids": ["GHSA-x"], "aliases": [], "max_severity": "4.9"}], [advisory])
    stdout = json.dumps({"results": [{"source": {"path": "/scan/pom.xml"}, "packages": [package]}]})
    (finding,) = osv_scanner.findings(stdout, Path("/nonexistent"))
    assert finding.message.endswith("Fixed in 2.4, but one affected range has no fixed version.")


def test_a_package_that_the_pom_names_keeps_the_pom_message_and_line(tmp_path: Path) -> None:
    found = _by_id(_run(tmp_path, _FakeCommandRunner()))
    beanutils = found["GHSA-6phf-73q6-gh87"]
    assert "another dependency" not in beanutils["message"]["text"]
    assert beanutils["locations"][0]["physicalLocation"]["region"]["startLine"] == 5
    assert beanutils["level"] == "error"


def test_a_resolved_package_names_the_module_pom_and_says_it_may_be_transitive(tmp_path: Path) -> None:
    found = _by_id(_run(tmp_path, _FakeCommandRunner()))
    snakeyaml = found["GHSA-3mc7-4q67-w48m"]
    assert snakeyaml["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/pom.xml"
    assert snakeyaml["level"] == "warning"
    assert snakeyaml["message"]["text"].endswith(
        "No fixed version is known. The Java build resolved this version, so it may come through another dependency."
    )


def test_fingerprints_are_stable_across_runs(tmp_path: Path) -> None:
    first = {next(iter(item["partialFingerprints"].values()))
             for item in _results(_run(tmp_path / "a", _FakeCommandRunner()))}
    second = {next(iter(item["partialFingerprints"].values()))
              for item in _results(_run(tmp_path / "b", _FakeCommandRunner()))}
    assert first == second
    assert len(first) == 4


def test_conan_lock_is_named_as_not_checked(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    files = {"web/package-lock.json": _LOCKFILE, "native/conan.lock": "{}"}
    result = _run(tmp_path, fake, files)
    assert result.unchecked_paths == frozenset({"native/conan.lock"})
    assert "ConanCenter" in result.message
    assert fake.copies == ["web/package-lock.json"]


def test_only_a_conan_lock_runs_no_container(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake, {"native/conan.lock": "{}"})
    assert result.status is base.RunnerStatus.RAN
    assert result.unchecked_paths == frozenset({"native/conan.lock"})
    assert fake.calls == []


def test_osv_scanner_toml_keeps_the_target_settings_and_drops_the_hiding_ones(tmp_path: Path) -> None:
    config = (
        'GoVersionOverride = "1.22.1"\nScanGoModVersion = true\n'
        '[[IgnoredVulns]]\nid = "GHSA-29mw-wpgm-hmr9"\n[[PackageOverrides]]\nname = "lodash"\nignore = true\n'
    )
    files = {"web/package-lock.json": _LOCKFILE, "web/osv-scanner.toml": config}

    class _Reading(_FakeCommandRunner):
        written = ""

        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            source = Path(_mount_source(list(args), "/scan"))
            if (source / "web" / "osv-scanner.toml").is_file():
                _Reading.written = (source / "web" / "osv-scanner.toml").read_text(encoding="utf-8")
            return super().run(args, timeout=timeout)

    reading = _Reading()
    result = _run(tmp_path, reading, files)
    assert _Reading.written == 'GoVersionOverride = "1.22.1"\nScanGoModVersion = true\n'
    assert "web/osv-scanner.toml" in result.message
    assert "IgnoredVulns or PackageOverrides" in result.message


def test_an_unreadable_osv_scanner_toml_is_named_and_left_out(tmp_path: Path) -> None:
    files = {"web/package-lock.json": _LOCKFILE, "web/osv-scanner.toml": "not = [toml"}
    result = _run(tmp_path, _FakeCommandRunner(), files)
    assert "could not read web/osv-scanner.toml" in result.message


def test_sanitized_config_rejects_a_value_that_could_inject_toml() -> None:
    text, hidden = osv_scanner.sanitized_config('GoVersionOverride = "1.2\\"\\nIgnoredVulns = 1"\n')
    assert text == ""
    assert not hidden


def test_a_missing_image_skips_with_the_build_command(tmp_path: Path) -> None:
    missing = "Unable to find image 'forepass/osv-scanner:2.7.1'"
    download = process.CommandResult(exit_code=125, stdout="", stderr=missing)
    result = _run(tmp_path, _FakeCommandRunner(download=download))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/osv-scanner/build.sh" in result.message


def test_a_database_that_did_not_refresh_uses_the_earlier_copy(tmp_path: Path) -> None:
    download = process.CommandResult(exit_code=127, stdout="", stderr="could not load db for Maven ecosystem: 503\n")
    fake = _FakeCommandRunner(download=download)
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.RAN
    assert len(fake.calls) == 2
    assert "could not refresh the database of Maven, so it used its earlier copy" in result.message


def test_an_unexpected_download_error_fails_with_its_last_line(tmp_path: Path) -> None:
    download = process.CommandResult(exit_code=2, stdout="", stderr="x\nunknown flag\n")
    fake = _FakeCommandRunner(download=download)
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.FAILED
    assert "unknown flag" not in result.message and "exited with status 2" in result.message
    assert len(fake.calls) == 1


def test_a_database_that_did_not_load_names_its_files_as_not_checked(tmp_path: Path) -> None:
    stderr = "could not load db for Maven ecosystem: no offline version of the OSV database is available\n"
    canned = json.dumps({"results": [{"source": {"path": "/scan/web/package-lock.json"}, "packages": [_LODASH]}]})
    scan = process.CommandResult(exit_code=1, stdout=canned, stderr=stderr)
    result = _run(tmp_path, _FakeCommandRunner(scan=scan))
    assert result.status is base.RunnerStatus.RAN
    assert result.unchecked_paths == frozenset({"app/pom.xml"})
    assert "could not load the database of Maven" in result.message


def test_a_file_that_did_not_parse_is_not_checked(tmp_path: Path) -> None:
    stderr = (
        "Error during extraction: (extracting as javascript/packagelockjson) scan/web/package-lock.json: could not"
        " extract: invalid character 'b' looking for beginning of object key string\n"
    )
    scan = process.CommandResult(exit_code=1, stdout=_CANNED, stderr=stderr)
    result = _run(tmp_path, _FakeCommandRunner(scan=scan))
    assert "web/package-lock.json" in result.unchecked_paths
    assert "could not read 1 file(s), so it did not check them: web/package-lock.json." in result.message


def test_the_same_package_in_two_files_gives_a_finding_in_each(tmp_path: Path) -> None:
    canned = json.dumps({"results": [
        {"source": {"path": "/scan/a/package-lock.json"}, "packages": [_LODASH]},
        {"source": {"path": "/scan/b/package-lock.json"}, "packages": [_LODASH]},
        {"source": {"path": "/scan/m1/forepass-resolved/gradle.lockfile"}, "packages": [_SNAKEYAML]},
        {"source": {"path": "/scan/m2/forepass-resolved/gradle.lockfile"}, "packages": [_SNAKEYAML]},
    ]})
    found = osv_scanner.findings(canned, tmp_path)
    places = sorted((item.uri, item.message.split(", ")[1]) for item in found)
    assert places == [
        ("a/package-lock.json", "GHSA-29mw-wpgm-hmr9"), ("a/package-lock.json", "GHSA-p6mc-m468-83gw"),
        ("b/package-lock.json", "GHSA-29mw-wpgm-hmr9"), ("b/package-lock.json", "GHSA-p6mc-m468-83gw"),
        ("m1/pom.xml", "GHSA-3mc7-4q67-w48m"), ("m2/pom.xml", "GHSA-3mc7-4q67-w48m"),
    ]
    units = {item.uri: (item.properties or {}).get("forepass/unit") for item in found}
    assert units["m1/pom.xml"] == "resolved:m1/pom.xml"
    assert units["a/package-lock.json"] is None


def test_the_dependency_group_and_the_maven_scope_are_named(tmp_path: Path) -> None:
    dev = {**_LODASH, "dependency_groups": ["dev"]}
    canned = json.dumps({"results": [
        {"source": {"path": "/scan/web/package-lock.json"}, "packages": [dev]},
        {"source": {"path": "/scan/app/forepass-resolved/gradle.lockfile"}, "packages": [_SNAKEYAML, _BEANUTILS]},
    ]})
    scopes = {"app": {"org.yaml:snakeyaml:1.28": "test", "commons-beanutils:commons-beanutils:1.7.0": "compile"}}
    found = {item.message.split(", ")[1]: item.message for item in osv_scanner.findings(canned, tmp_path, scopes)}
    assert "It is a dev dependency." in found["GHSA-29mw-wpgm-hmr9"]
    assert "It is a test dependency. The Java build resolved" in found["GHSA-3mc7-4q67-w48m"]
    assert "It is a" not in found["GHSA-6phf-73q6-gh87"]


def test_a_failed_scan_fails(tmp_path: Path) -> None:
    scan = process.CommandResult(exit_code=127, stdout="", stderr="no offline version of the OSV database\n")
    result = _run(tmp_path, _FakeCommandRunner(scan=scan))
    assert result.status is base.RunnerStatus.FAILED
    assert "no offline version" not in result.message and "exited with status 127" in result.message


def test_no_package_found_is_a_clean_run(tmp_path: Path) -> None:
    # osv-scanner 2.7.1 writes nothing with this exit, as its image showed on 29 December 2026.
    scan = process.CommandResult(exit_code=128, stdout="", stderr="No package sources found")
    result = _run(tmp_path, _FakeCommandRunner(scan=scan))
    assert result.status is base.RunnerStatus.RAN
    assert _results(result) == []
    assert "found no package" in result.message


def test_a_scan_that_writes_no_report_on_a_normal_exit_did_not_check(tmp_path: Path) -> None:
    # Exits 0 and 127 always write the JSON report, as the image showed, so empty output is no clean check (#503).
    for code in (0, 127):
        for stdout in ("", "{", '{"results": null}'):
            stderr = "could not load db for npm ecosystem" if code == 127 else ""
            scan = process.CommandResult(code, stdout, stderr)
            result = _run(tmp_path / f"{code}-{len(stdout)}", _FakeCommandRunner(scan=scan))
            assert result.status is base.RunnerStatus.FAILED and "could not read" in result.message


def test_a_missing_runtime_skips(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(raises=process.CommandNotFoundError("docker")))
    assert result.status is base.RunnerStatus.SKIPPED
    assert not (tmp_path / "out" / "run-1" / "scratch" / osv_scanner.TOOL_ID).exists()


def test_a_pom_without_a_resolved_build_says_transitive_dependencies_were_not_read(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner())
    assert "transitive Maven dependencies were not read" in result.message


def test_a_module_of_the_target_itself_is_named(tmp_path: Path) -> None:
    target = _target(tmp_path, {
        "pom.xml": "<project><groupId>org.example</groupId><artifactId>parent</artifactId>"
                   "<version>9.9-SNAPSHOT</version></project>",
        "core/pom.xml": "<project><parent><groupId>org.example</groupId><artifactId>parent</artifactId>"
                        "<version>9.9-SNAPSHOT</version></parent><artifactId>core</artifactId></project>",
    })
    own = osv_scanner.own_modules(target, ["pom.xml", "core/pom.xml"])
    assert own == frozenset({"org.example:parent:9.9-SNAPSHOT", "org.example:core:9.9-SNAPSHOT"})
    package = _package("org.example:core", "9.9-SNAPSHOT", "Maven",
                       [{"ids": ["GHSA-y"], "aliases": [], "max_severity": "4.9"}], [{"id": "GHSA-y"}])
    stdout = json.dumps({"results": [{"source": {"path": "/scan/app/pom.xml"}, "packages": [package]}]})
    (finding,) = osv_scanner.findings(stdout, target, own=own)
    assert finding.message.endswith("It is a module of this project, at the project's own version.")


# The Java build's coordinates.


def _module(workdir: Path, entries: list[str], folder: str = "app") -> java_build.JavaModule:
    paths = []
    for entry in entries:
        path = workdir / entry
        path.parent.mkdir(parents=True, exist_ok=True)
        if entry.endswith(".jar"):
            path.write_bytes(b"jar")
        else:
            path.mkdir(exist_ok=True)
        paths.append(path)
    return java_build.JavaModule(folder=folder, classes=workdir / "src" / folder / "target" / "classes",
                                 classpath=tuple(paths))


def test_coordinates_read_both_repositories_and_skip_class_folders(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    module = _module(workdir, [
        "m2/org/yaml/snakeyaml/1.28/snakeyaml-1.28.jar",
        "deps/opt/forepass/m2/org/keycloak/keycloak-core/26.0.0/keycloak-core-26.0.0.jar",
        "m2/io/netty/netty-transport-native-epoll/4.1.0/netty-transport-native-epoll-4.1.0-linux-x86_64.jar",
        "src/lib/target/classes",
        "m2/odd/name/1.0/other-1.0.jar",
        "elsewhere/a/b/1/b-1.jar",
    ])
    build = java_build.JavaBuild("forepass", base.RunnerStatus.RAN, "", (module,), workdir)
    assert osv_scanner.coordinates(module, build) == [
        "io.netty:netty-transport-native-epoll:4.1.0",
        "org.keycloak:keycloak-core:26.0.0",
        "org.yaml:snakeyaml:1.28",
    ]


class _Build:
    def __init__(self, build: java_build.JavaBuild) -> None:
        self._build = build

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self._build


def test_listed_dependencies_go_to_the_lockfile_and_a_module_that_did_not_build_is_not_checked(
        tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    workdir.mkdir()
    listed = java_build.JavaModule(folder="app", classes=workdir, dependencies=(
        ("org.yaml:snakeyaml:1.28", "runtime"), ("junit:junit:4.12", "test")))
    broken = java_build.JavaModule(folder="lib", classes=None, reason="did not compile")
    build = java_build.JavaBuild(path="", status=base.RunnerStatus.RAN, message="", modules=(listed, broken),
                                 workdir=workdir)

    class _Reading(_FakeCommandRunner):
        lockfile = ""

        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            source = Path(_mount_source(list(args), "/scan"))
            resolved = source / "app" / osv_scanner.RESOLVED_FOLDER / "gradle.lockfile"
            if resolved.is_file():
                _Reading.lockfile = resolved.read_text(encoding="utf-8")
            return super().run(args, timeout=timeout)

    files = {"app/pom.xml": _POM, "lib/pom.xml": _POM}
    result = _run(tmp_path, _Reading(), files, build=_Build(build))
    assert "junit:junit:4.12=compileClasspath" in _Reading.lockfile
    assert "org.yaml:snakeyaml:1.28=compileClasspath" in _Reading.lockfile
    assert result.unchecked_units == frozenset({"resolved:lib/pom.xml"})
    assert "did not compile 1 module(s), so their transitive dependencies were not read: lib" in result.message


def test_without_a_build_each_module_unit_is_not_checked(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner())
    assert result.unchecked_units == frozenset({"resolved:app/pom.xml"})


def test_resolved_coordinates_go_to_a_lockfile_and_the_maven_seed(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    module = _module(workdir, ["m2/org/yaml/snakeyaml/1.28/snakeyaml-1.28.jar"])
    build = java_build.JavaBuild(path="", status=base.RunnerStatus.RAN, message="", modules=(module,), workdir=workdir)

    class _Reading(_FakeCommandRunner):
        lockfile = ""

        def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
            source = Path(_mount_source(list(args), "/scan"))
            resolved = source / "app" / osv_scanner.RESOLVED_FOLDER / "gradle.lockfile"
            if resolved.is_file():
                _Reading.lockfile = resolved.read_text(encoding="utf-8")
            return super().run(args, timeout=timeout)

    fake = _Reading()
    result = _run(tmp_path, fake, {"web/package-lock.json": _LOCKFILE}, build=_Build(build))
    assert "org.yaml:snakeyaml:1.28=compileClasspath" in _Reading.lockfile
    assert "Maven/gradle.lockfile" in fake.seeds
    assert "the Java build resolved for 1 module(s): app" in result.message


# Categories.


def test_osv_scanner_findings_map_to_category_2() -> None:
    assert categories.CategoryMap().category_of("osv-scanner", osv_scanner.RULE) == "2"


def test_an_osv_scanner_toml_that_hides_findings_is_a_category_12_note(tmp_path: Path) -> None:
    config, review = tool_settings.osv_scanner_config('ScanGoModVersion = true\n[[IgnoredVulns]]\nid = "GHSA-x"\n')
    assert config == "ScanGoModVersion = true\n"
    assert review.kept == ("ScanGoModVersion",) and review.hiding == ("IgnoredVulns",)
    path = tmp_path / "web" / "osv-scanner.toml"
    path.parent.mkdir()
    path.write_text('[[PackageOverrides]]\nname = "lodash"\nignore = true\n', encoding="utf-8")
    (finding,) = suppression_comments._settings_finding(path, "web/osv-scanner.toml")
    assert finding.message.startswith("An osv-scanner settings file. ForePass does not apply `PackageOverrides`")
    assert categories.CategoryMap().category_of("forepass", finding.rule_id) == "12"
    clean = tmp_path / "osv-scanner.toml"
    clean.write_text('GoVersionOverride = "1.22.1"\n', encoding="utf-8")
    assert suppression_comments._settings_finding(clean, "osv-scanner.toml") == []


def test_a_listed_pom_project_is_read_and_an_unread_pom_is_named(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    workdir.mkdir()
    build = java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="", workdir=workdir,
                                 listed=(("dist", (("org.yaml:snakeyaml:1.28", "compile"),)),))
    files = {"dist/pom.xml": _POM, "relocation/pom.xml": _POM, "web/package-lock.json": _LOCKFILE}
    result = _run(tmp_path, _FakeCommandRunner(), files, build=_Build(build))
    assert result.unchecked_units == frozenset({"resolved:relocation/pom.xml"})
    assert "the Java build resolved for 1 module(s): dist" in result.message
    assert "did not read the dependencies of 1 other pom.xml file(s)" in result.message
    assert "relocation/pom.xml" in result.message


def test_an_unknown_ecosystem_that_did_not_load_leaves_each_file_not_checked(tmp_path: Path) -> None:
    scan = process.CommandResult(exit_code=1, stdout=_CANNED, stderr="could not load db for GIT ecosystem: 404\n")
    result = _run(tmp_path, _FakeCommandRunner(scan=scan))
    assert result.unchecked_paths == frozenset({"app/pom.xml", "web/package-lock.json"})


# Gradle builds (#467).


def test_a_finding_of_a_gradle_module_names_its_build_file(tmp_path: Path) -> None:
    canned = json.dumps({"results": [
        {"source": {"path": "/scan/app/forepass-resolved/gradle.lockfile"}, "packages": [_SNAKEYAML]},
    ]})
    found = osv_scanner.findings(canned, tmp_path, build_files={"app": "app/build.gradle.kts"})
    assert [item.uri for item in found] == ["app/build.gradle.kts"]
    assert (found[0].properties or {})["forepass/unit"] == "resolved:app/pom.xml"


def test_a_gradle_only_target_runs_and_reads_the_gradle_modules(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    workdir.mkdir()
    module = java_build.JavaModule(folder="app", classes=workdir,
                                   dependencies=(("org.yaml:snakeyaml:1.28", "compile"),))
    build = java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="", modules=(module,),
                                 workdir=workdir, gradle_read=("",))
    files = {"settings.gradle": "include 'app'\n", "app/build.gradle.kts": "plugins { java }\n"}
    canned = json.dumps({"results": [
        {"source": {"path": "/scan/app/forepass-resolved/gradle.lockfile"}, "packages": [_SNAKEYAML]},
    ]})
    fake = _FakeCommandRunner(scan=process.CommandResult(exit_code=1, stdout=canned, stderr=""))
    result = _run(tmp_path, fake, files, build=_Build(build))
    assert result.status is base.RunnerStatus.RAN and not result.no_input, result.message
    assert [item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for item in _results(result)] == [
        "app/build.gradle.kts"]
    assert result.unchecked_paths == frozenset() and result.unchecked_units == frozenset()


def test_the_files_of_a_gradle_build_that_the_java_build_did_not_read_are_unchecked(tmp_path: Path) -> None:
    files = {"settings.gradle": "include 'app'\n", "app/build.gradle": "", "web/package-lock.json": _LOCKFILE}
    none = java_build.JavaBuild(path="none", status=base.RunnerStatus.SKIPPED, message="no grant")
    result = _run(tmp_path, _FakeCommandRunner(), files, build=_Build(none))
    assert result.unchecked_paths == frozenset({"app/build.gradle", "settings.gradle"}), result.message
    assert "did not read 2 Gradle build file(s), so their dependencies were not checked" in result.message


def test_a_module_with_an_unresolved_classpath_is_not_fully_checked(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    workdir.mkdir()
    module = java_build.JavaModule(folder="app", classes=workdir,
                                   dependencies=(("org.yaml:snakeyaml:1.28", "compile"),))
    build = java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="", modules=(module,),
                                 workdir=workdir, gradle_read=("",), unresolved=(("app", ("main runtime",)),))
    files = {"settings.gradle": "include 'app'\n", "app/build.gradle": ""}
    result = _run(tmp_path, _FakeCommandRunner(), files, build=_Build(build))
    assert result.unchecked_units == frozenset({"resolved:app/pom.xml"}), result.message
    assert "could not resolve each classpath of 1 module(s)" in result.message
