# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 89f58b80-1d44-4248-a8bc-1cd693494f15
# Created: 2026

"""Tests for the Dependency-Check runner (#458).

The canned report follows real Dependency-Check 13.1.0 JSON output for snakeyaml 1.28 and log4j-core 2.14.1, trimmed
to the fields that the converter reads.
"""

import datetime as dt
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import configuration, container, output_layout, process, sarif, tool_lock
from forepass.core.errors import ForePassError
from forepass.core.risk_register import RiskEntry, RiskRegister
from forepass.normalizer import categories
from forepass.normalizer import core as normalizer
from forepass.runners import base, scan_scope, suppression_comments
from forepass.runners.code_security import dependency_check, java_build, osv_scanner

_LOCK = tool_lock.loads(
    '[tools.dependency-check]\nversion = "13.1.0"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/dependency-check:13.1.0"\n'
)
_GRANTED = configuration.Configuration(raw={"network": {"nvd": "download"}})
_SNAKEYAML_JAR = "m2/org/yaml/snakeyaml/1.28/snakeyaml-1.28.jar"
_LOG4J_JAR = "m2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar"
_POM = (
    "<project>\n  <dependencies>\n    <dependency>\n      <groupId>org.yaml</groupId>\n"
    "      <artifactId>snakeyaml</artifactId>\n      <version>1.28</version>\n    </dependency>\n"
    "  </dependencies>\n</project>\n"
)


def _software(cpe: str, end: str | None = None, matched: bool = True, including: str | None = None) -> dict:
    software: dict = {"id": cpe}
    if matched:
        software["vulnerabilityIdMatched"] = "true"
    if end:
        software["versionEndExcluding"] = end
    if including:
        software["versionEndIncluding"] = including
    return {"software": software}


_SNAKEYAML_VULNS = [
    {"source": "NVD", "name": "CVE-2022-1471", "severity": "CRITICAL", "cvssv3": {"baseScore": 9.8},
     "description": "SnakeYaml's Constructor() class does not restrict types which can be instantiated.",
     "vulnerableSoftware": [_software("cpe:2.3:a:snakeyaml_project:snakeyaml:*:*:*:*:*:*:*:*", "2.0")]},
    {"source": "NVD", "name": "CVE-2022-38750", "severity": "MEDIUM", "cvssv3": {"baseScore": 5.5},
     "description": "Using snakeYAML to parse untrusted YAML files may be vulnerable to Denial of Service attacks.",
     "vulnerableSoftware": [_software("cpe:2.3:a:snakeyaml_project:snakeyaml:*:*:*:*:*:*:*:*", "1.31")]},
]
_LOG4J_VULNS = [
    {"source": "NVD", "name": "CVE-2021-44228", "severity": "CRITICAL", "cvssv2": {"score": 9.3},
     "cvssv3": {"baseScore": 10.0}, "knownExploitedVulnerability": {"Name": "Apache Log4j2 Remote Code Execution"},
     "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints.",
     "vulnerableSoftware": [_software("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "2.3.1", matched=False),
                            _software("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "2.15.0")]},
    {"source": "NVD", "name": "CVE-2026-34479", "severity": "MEDIUM", "cvssv3": {"baseScore": 7.5},
     "cvssv4": {"baseScore": 6.9}, "description": "A flaw.",
     "vulnerableSoftware": [_software("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", including="2.25.3")]},
]


def _report(work_jars: dict[str, list[dict]], archives: dict[str, list[dict]] | None = None) -> dict:
    dependencies = []
    for relative, vulns in work_jars.items():
        name = relative.rsplit("/", 1)[-1]
        parts = relative.split("/")
        purl = f"pkg:maven/{'.'.join(parts[1:-3])}/{parts[-3]}@{parts[-2]}"
        product = "snakeyaml_project:snakeyaml" if "snakeyaml" in name else "apache:log4j"
        dependencies.append({
            "fileName": name, "filePath": f"/work/{relative}", "packages": [{"id": purl, "confidence": "HIGH"}],
            "vulnerabilityIds": [{"id": f"cpe:2.3:a:{product}:{parts[-2]}:*:*:*:*:*:*:*", "confidence": "HIGHEST"}],
            "vulnerabilities": vulns,
        })
    for relative, vulns in (archives or {}).items():
        dependencies.append({"fileName": relative.rsplit("/", 1)[-1], "filePath": f"/archives/{relative}",
                             "vulnerabilities": vulns})
    return {"scanInfo": {"engineVersion": "13.1.0", "dataSource": [
        {"name": "NVD Cache Last Modified", "timestamp": "2026-12-23T17:40:28Z"}]}, "dependencies": dependencies}


class _FakeCommandRunner:
    """Records each command, plays the refresh, and answers the scan with a canned report."""

    def __init__(self, report: dict | None = None, update_exit: int = 0, scan_exit: int = 0, scan_log: str = "",
                 update_stderr: str = "", raises: Exception | None = None, leave_lock: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.scanned_data: list[str] = []
        self._report = report if report is not None else _report({_SNAKEYAML_JAR: _SNAKEYAML_VULNS})
        self._update_exit = update_exit
        self._scan_exit = scan_exit
        self._scan_log = scan_log
        self._update_stderr = update_stderr
        self._raises = raises
        self._leave_lock = leave_lock

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        argv = list(args)
        self.calls.append(argv)
        if self._raises is not None:
            raise self._raises
        data = Path(_mount_source(argv, "/data"))
        if "--updateonly" in argv:
            if self._leave_lock:
                (data / "odc.update.lock").write_text("lock", encoding="utf-8")
            if self._update_exit == 0:
                (data / dependency_check.DATABASE_FILE).write_text("new data", encoding="utf-8")
            return process.CommandResult(exit_code=self._update_exit, stdout="", stderr=self._update_stderr)
        self.scanned_data = sorted(path.name for path in data.iterdir())
        out = Path(_mount_source(argv, "/out"))
        if self._scan_exit in (0, 14):
            (out / "dependency-check-report.json").write_text(json.dumps(self._report), encoding="utf-8")
        return process.CommandResult(exit_code=self._scan_exit, stdout=self._scan_log, stderr="")

    def update(self) -> list[str]:
        return next(call for call in self.calls if "--updateonly" in call)

    def scan(self) -> list[str]:
        return next(call for call in self.calls if "--noupdate" in call)


def _mount_source(argv: list[str], target: str) -> str:
    for index, item in enumerate(argv):
        if item == "--volume" and argv[index + 1].split(":")[1] == target:
            return argv[index + 1].split(":")[0]
    raise AssertionError(f"no mount of {target} in {argv}")


def _mounts(argv: list[str]) -> list[str]:
    return [argv[index + 1].split(":")[1] for index, item in enumerate(argv) if item == "--volume"]


class _Build:
    def __init__(self, build: java_build.JavaBuild) -> None:
        self._build = build

    def result(self, context: base.RunnerContext) -> java_build.JavaBuild:
        return self._build


def _work(tmp_path: Path, jars: Sequence[str] = (_SNAKEYAML_JAR, _LOG4J_JAR)) -> Path:
    workdir = tmp_path / "work"
    for relative in jars:
        path = workdir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"PK")
    return workdir


def _built(workdir: Path, modules: Sequence[java_build.JavaModule] = (),
           listed: tuple = (("app", (("org.yaml:snakeyaml:1.28", "compile"),
                                     ("org.apache.logging.log4j:log4j-core:2.14.1", "test"))),)) -> _Build:
    if not modules:
        modules = (java_build.JavaModule(folder="app", classes=workdir / "classes",
                                         classpath=(workdir / _SNAKEYAML_JAR, workdir / _LOG4J_JAR)),)
    return _Build(java_build.JavaBuild(path="forepass", status=base.RunnerStatus.RAN, message="", modules=modules,
                                       workdir=workdir, listed=listed))


def _target(tmp_path: Path, files: dict[str, str | bytes] | None = None) -> Path:
    target = tmp_path / "target"
    planted = files if files is not None else {"app/pom.xml": _POM, "app/src/main/java/A.java": "class A {}\n"}
    for relative, content in planted.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return target


def _context(target: Path, tmp_path: Path) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(target_path=target, layout=layout, scope=scan_scope.ScanScope())


def _run(tmp_path: Path, fake: _FakeCommandRunner, files: dict[str, str | bytes] | None = None,
         config: configuration.Configuration = _GRANTED, build: object | None = None,
         environ: dict[str, str] | None = None, lock: tool_lock.ToolLock = _LOCK) -> base.RunnerResult:
    target = _target(tmp_path, files)
    if build is None:
        build = _built(_work(tmp_path))
    runner = dependency_check.DependencyCheckRunner(lock, config, fake, build=build,  # type: ignore[arg-type]
                                                    environ=environ or {})
    return runner.run(_context(target, tmp_path))


def _results(result: base.RunnerResult) -> list[dict]:
    assert result.sarif is not None
    return result.sarif["runs"][0]["results"]


def test_runner_skips_with_no_pom_and_no_archive_as_no_input(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake, files={"README.md": "hi\n"})
    assert result.status is base.RunnerStatus.SKIPPED
    assert result.no_input
    assert fake.calls == []


def test_runner_skips_without_the_grant_and_says_how_to_grant_it(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake, config=configuration.Configuration(raw={"network": {"osv": "download"}}))
    assert result.status is base.RunnerStatus.SKIPPED
    assert '[network] nvd = "download"' in result.message
    assert fake.calls == []
    assert base.awaits_setting(result)
    declined = _run(tmp_path, fake, config=configuration.Configuration(raw={"network": {"nvd": "none"}}))
    assert declined.declined and not base.awaits_setting(declined)


def test_an_unknown_source_stops_before_a_command_and_names_the_values(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    with pytest.raises(ForePassError, match='It takes "download", "nvd-feeds", "nvd-api", "none"'):
        _run(tmp_path, fake, config=configuration.Configuration(raw={"network": {"nvd": "elsewhere"}}))
    assert fake.calls == []
    # Each source of the configuration is a source of the runner.
    assert set(configuration.NETWORK_MODES["nvd"]) == set(dependency_check.SOURCES)


def test_the_refresh_sees_only_the_data_and_the_scan_has_no_network(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.RAN
    update, scan = fake.update(), fake.scan()
    assert _mounts(update) == ["/data"]
    assert "--network" not in update
    assert dependency_check.MIRROR_FEED in update
    assert scan[scan.index("--network") + 1] == "none"
    assert "/work" in _mounts(scan)
    assert "--disableCentral" in scan and "--disableOssIndex" in scan
    assert "--scan" in scan and "/work/" + _SNAKEYAML_JAR in scan
    assert str(tmp_path / "target") not in " ".join(scan)


def test_nvd_feeds_choose_the_nvd_feed(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    _run(tmp_path, fake, config=configuration.Configuration(raw={"network": {"nvd": "nvd-feeds"}}))
    assert dependency_check.NVD_FEED in fake.update()


def test_the_nvd_api_needs_its_key_in_the_environment(tmp_path: Path) -> None:
    config = configuration.Configuration(raw={"network": {"nvd": "nvd-api"}})
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake, config=config)
    assert result.status is base.RunnerStatus.SKIPPED
    assert "NVD_API_KEY" in result.message
    assert fake.calls == []


def test_the_nvd_api_key_passes_by_name_and_never_shows_in_a_command(tmp_path: Path) -> None:
    config = configuration.Configuration(raw={"network": {"nvd": "nvd-api"}})
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake, config=config, environ={"NVD_API_KEY": "secret-value-1234"})
    assert result.status is base.RunnerStatus.RAN
    update = fake.update()
    assert update[update.index("NVD_API_KEY") - 1] == "-e"
    assert "--nvdDatafeed" not in update
    assert all("secret-value-1234" not in item for call in fake.calls for item in call)
    assert "secret-value-1234" not in result.message
    assert "NVD_API_KEY" not in fake.scan()


def test_the_message_names_the_version_that_tools_lock_pins(tmp_path: Path) -> None:
    lock = tool_lock.loads(
        '[tools.dependency-check]\nversion = "13.9.9"\ndigest = "self-built"\nlicense_class = "A"\n'
        'source = "forepass/dependency-check:13.1.0"\n'
    )
    result = _run(tmp_path, _FakeCommandRunner(), lock=lock)
    assert result.status is base.RunnerStatus.RAN
    assert result.message.startswith("Dependency-Check 13.9.9 scanned "), result.message


def test_a_refresh_that_finishes_replaces_the_cached_database(tmp_path: Path) -> None:
    cache = tmp_path / "out" / dependency_check.DATABASE_FOLDER
    cache.mkdir(parents=True)
    (cache / dependency_check.DATABASE_FILE).write_text("old data", encoding="utf-8")
    _run(tmp_path, _FakeCommandRunner())
    assert (cache / dependency_check.DATABASE_FILE).read_text(encoding="utf-8") == "new data"
    assert (cache / ".gitignore").read_text(encoding="utf-8") == "*\n"


def test_a_failed_refresh_keeps_the_earlier_database_and_leaves_no_lock(tmp_path: Path) -> None:
    cache = tmp_path / "out" / dependency_check.DATABASE_FOLDER
    cache.mkdir(parents=True)
    (cache / dependency_check.DATABASE_FILE).write_text("old data", encoding="utf-8")
    fake = _FakeCommandRunner(update_exit=8, leave_lock=True)
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.RAN
    assert "refresh of the NVD data failed, so it used the earlier copy" in result.message
    assert (cache / dependency_check.DATABASE_FILE).read_text(encoding="utf-8") == "old data"
    assert not (cache / "odc.update.lock").exists()
    assert "odc.update.lock" not in fake.scanned_data
    assert not (tmp_path / "out" / "run-1" / "scratch" / dependency_check.TOOL_ID).exists()


def test_a_failed_first_download_fails(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(update_exit=8))
    assert result.status is base.RunnerStatus.FAILED
    assert "no earlier copy exists" in result.message


def test_a_missing_image_skips_with_the_build_command(tmp_path: Path) -> None:
    fake = _FakeCommandRunner(update_exit=125, update_stderr="Unable to find image 'forepass/dependency-check:13.1.0'")
    result = _run(tmp_path, fake)
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/dependency-check/build.sh" in result.message


def test_a_missing_runtime_skips(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(raises=process.CommandNotFoundError("docker")))
    assert result.status is base.RunnerStatus.SKIPPED


def test_a_fatal_scan_fails(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner(scan_exit=13, scan_log="[ERROR] One or more fatal errors occurred\n"))
    assert result.status is base.RunnerStatus.FAILED
    assert "fatal errors" not in result.message and "exited with status 13" in result.message


def test_findings_name_the_module_pom_the_line_the_fix_and_the_score(tmp_path: Path) -> None:
    result = _run(tmp_path, _FakeCommandRunner())
    results = _results(result)
    assert len(results) == 2
    first = next(item for item in results if "CVE-2022-1471" in item["message"]["text"])
    text = first["message"]["text"]
    # By default, only a CVE in the CISA catalog is an error, since most of Dependency-Check's matches are noise.
    assert first["level"] == "warning"
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/pom.xml"
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] == 5
    assert text.startswith("org.yaml:snakeyaml 1.28 has a known vulnerability, CVE-2022-1471, of CVSS score 9.8.")
    assert "Fixed in 2.0." in text
    assert "matched the jar to the NVD product snakeyaml_project:snakeyaml, with highest confidence" in text
    assert "The Java build resolved this version" in text
    assert first["properties"]["forepass/unit"] == "resolved:app/pom.xml"
    assert first["properties"]["forepass/issue"] == "maven:org.yaml:snakeyaml@1.28#CVE-2022-1471"
    second = next(item for item in results if "CVE-2022-38750" in item["message"]["text"])
    assert second["level"] == "warning"
    assert "The NVD data was last modified on 2026-12-23, UTC." in result.message


def test_a_known_exploited_vulnerability_is_an_error_and_the_scope_is_named(tmp_path: Path) -> None:
    report = _report({_LOG4J_JAR: _LOG4J_VULNS})
    results = _results(_run(tmp_path, _FakeCommandRunner(report=report)))
    assert {item["level"] for item in results if "CVE-2026-34479" in item["message"]["text"]} == {"warning"}
    exploited = next(item for item in results if "CVE-2021-44228" in item["message"]["text"])
    assert exploited["level"] == "error"
    assert "CISA lists it as exploited in the wild." in exploited["message"]["text"]
    assert "It is a test dependency." in exploited["message"]["text"]
    assert "of CVSS score 10." in exploited["message"]["text"]
    assert "Fixed in 2.15.0." in exploited["message"]["text"]
    highest = next(item for item in results if "CVE-2026-34479" in item["message"]["text"])
    assert "The NVD record names no fixed version." in highest["message"]["text"]


def test_the_score_level_makes_a_cvss_score_of_seven_an_error(tmp_path: Path) -> None:
    config = configuration.Configuration(raw={"network": {"nvd": "download"}, "dependency_check_level": "score"})
    report = _report({_LOG4J_JAR: _LOG4J_VULNS, _SNAKEYAML_JAR: _SNAKEYAML_VULNS})
    results = _results(_run(tmp_path, _FakeCommandRunner(report=report), config=config))
    levels = {item["message"]["text"].split(", ")[1]: item["level"] for item in results}
    # The highest score of the versions decides the level, not the severity word: v3 7.5 against v4 6.9.
    assert levels == {"CVE-2021-44228": "error", "CVE-2026-34479": "error", "CVE-2022-1471": "error",
                      "CVE-2022-38750": "warning"}


def test_an_unknown_level_fails_the_configuration() -> None:
    with pytest.raises(ForePassError):
        configuration.Configuration(raw={"dependency_check_level": "loud"}).dependency_check_level()


def test_a_jar_on_two_modules_gives_a_finding_in_each(tmp_path: Path) -> None:
    workdir = _work(tmp_path)
    listed = (("app", (("org.yaml:snakeyaml:1.28", "compile"),)), ("lib", (("org.yaml:snakeyaml:1.28", "runtime"),)))
    files = {"app/pom.xml": _POM, "lib/pom.xml": _POM}
    results = _results(_run(tmp_path, _FakeCommandRunner(), files, build=_built(workdir, listed=listed)))
    uris = sorted({item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for item in results})
    assert uris == ["app/pom.xml", "lib/pom.xml"]
    assert any("It is a runtime dependency." in item["message"]["text"] for item in results)


def test_an_archive_of_the_target_is_copied_and_named(tmp_path: Path) -> None:
    report = _report({}, archives={"lib/old.jar": _SNAKEYAML_VULNS})
    fake = _FakeCommandRunner(report=report)
    files: dict[str, str | bytes] = {"lib/old.jar": b"PK", "README.md": "hi\n"}
    none = java_build.JavaBuild(path="none", status=base.RunnerStatus.SKIPPED, message="")
    result = _run(tmp_path, fake, files, build=_Build(none))
    assert result.status is base.RunnerStatus.RAN
    assert "/archives/lib/old.jar" in fake.scan()
    uris = {item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for item in _results(result)}
    assert uris == {"lib/old.jar"}
    assert "/work" not in _mounts(fake.scan())


def test_a_file_that_dependency_check_could_not_read_is_not_checked(tmp_path: Path) -> None:
    log = ("[WARN] An error occurred while analyzing '/archives/lib/old.jar' (Archive Analyzer): EOF\n"
           f"[WARN] An error occurred while analyzing '/work/{_LOG4J_JAR}' (Jar Analyzer): bad\n")
    files: dict[str, str | bytes] = {"app/pom.xml": _POM, "lib/old.jar": b"PK"}
    result = _run(tmp_path, _FakeCommandRunner(scan_exit=14, scan_log=log), files)
    assert result.status is base.RunnerStatus.RAN
    assert result.unchecked_paths == frozenset({"lib/old.jar"})
    assert result.unchecked_units == frozenset({"resolved:app/pom.xml"})
    assert "could not read 2 file(s), so it did not check them: lib/old.jar, " in result.message
    assert "org.apache.logging.log4j:log4j-core:2.14.1" in result.message
    assert "/archives/" not in result.message


def test_a_module_that_did_not_build_and_an_unread_pom_are_not_checked(tmp_path: Path) -> None:
    workdir = _work(tmp_path)
    module = java_build.JavaModule(folder="app", classes=workdir / "classes", classpath=(workdir / _SNAKEYAML_JAR,))
    broken = java_build.JavaModule(folder="lib", classes=None, reason="did not compile")
    files = {"app/pom.xml": _POM, "lib/pom.xml": _POM, "other/pom.xml": _POM}
    result = _run(tmp_path, _FakeCommandRunner(), files, build=_built(workdir, (module, broken), listed=()))
    assert result.unchecked_units == frozenset({"resolved:lib/pom.xml", "resolved:other/pom.xml"})
    assert "did not compile 1 module(s)" in result.message
    assert "did not read the dependencies of 1 other pom.xml file(s)" in result.message
    assert "did not list the scopes of 1 module(s)" in result.message


def test_without_a_build_each_pom_is_not_checked_and_no_container_runs(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    build = _Build(java_build.JavaBuild(path="none", status=base.RunnerStatus.SKIPPED,
                                        message="The Java build needs the grant maven = \"resolve\"."))
    result = _run(tmp_path, fake, build=build)
    assert result.status is base.RunnerStatus.RAN
    assert result.unchecked_units == frozenset({"resolved:app/pom.xml"})
    assert "resolved no module" in result.message and 'maven = "resolve"' in result.message
    assert fake.calls == []


_HINTS = (
    '<?xml version="1.0"?>\n<hints xmlns="https://jeremylong.github.io/DependencyCheck/dependency-hint.1.3.xsd">\n'
    '  <hint>\n    <given><fileName contains="internal-yaml"/></given>\n'
    '    <add><evidence type="product" source="hint" name="product" value="snakeyaml" confidence="HIGHEST"/></add>\n'
    '    <remove><evidence type="vendor" source="pom" name="groupid" value="org.yaml" confidence="HIGHEST"/>'
    '</remove>\n  </hint>\n</hints>\n'
)


def test_hints_keep_the_add_entries_and_drop_the_remove_entries(tmp_path: Path) -> None:
    target = _target(tmp_path, {"config/hints.xml": _HINTS, "bad.xml": '<!DOCTYPE x [<!ENTITY a "b">]><hints '
                                'xmlns="https://jeremylong.github.io/DependencyCheck/dependency-hint.1.4.xsd"/>'})
    merged = dependency_check.hints(target, ["bad.xml", "config/hints.xml"])
    assert merged.used == ("config/hints.xml",)
    assert merged.removed == ("config/hints.xml",)
    assert merged.unreadable == ("bad.xml",)
    assert "remove" not in merged.text and "add" in merged.text
    assert dependency_check.HINTS_NAMESPACE in merged.text


def test_the_scan_gets_the_merged_hints(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _run(tmp_path, fake, {"app/pom.xml": _POM, "config/hints.xml": _HINTS})
    scan = fake.scan()
    assert scan[scan.index("--hints") + 1] == "/hints/hints.xml"
    assert "It used the hints of config/hints.xml." in result.message
    assert "did not use the remove entries of config/hints.xml" in result.message


def test_a_suppression_file_and_a_hints_remove_are_category_12_notes(tmp_path: Path) -> None:
    target = _target(tmp_path, {
        "owasp-suppressions.xml": '<?xml version="1.0"?>\n<suppressions xmlns="https://jeremylong.github.io/'
                                  'DependencyCheck/dependency-suppression.1.3.xsd">\n</suppressions>\n',
        "config/hints.xml": _HINTS,
    })
    runner = suppression_comments.SuppressionCommentRunner()
    result = runner.run(_context(target, tmp_path))
    notes = {item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: item["message"]["text"]
             for item in _results(result)}
    assert notes["owasp-suppressions.xml"].startswith("A Dependency-Check ignore file.")
    assert "does not apply `remove`, which would hide findings" in notes["config/hints.xml"]


def test_dependency_check_findings_map_to_category_2() -> None:
    assert categories.CategoryMap().category_of("dependency-check", dependency_check.RULE) == "2"


def _finding(tool: str, rule: str, issue: str, line: int = 5) -> sarif.Finding:
    return sarif.Finding(rule_id=rule, message=issue, uri="app/pom.xml", start_line=line, level="warning",
                         fingerprint_key=issue, properties={"forepass/issue": issue})


def _tool_result(tool: str, findings: list[sarif.Finding]) -> base.RunnerResult:
    return base.RunnerResult(tool_id=tool, status=base.RunnerStatus.RAN, sarif=sarif.build_log(tool, findings),
                             message="")


def test_the_merged_view_joins_the_two_tools_only_on_the_same_advisory() -> None:
    osv = [_finding("osv-scanner", osv_scanner.RULE, "maven:org.yaml:snakeyaml@1.28#CVE-2022-25857"),
           _finding("osv-scanner", osv_scanner.RULE, "maven:org.yaml:snakeyaml@1.28#CVE-2022-1471")]
    odc = [_finding("dependency-check", dependency_check.RULE, "maven:org.yaml:snakeyaml@1.28#CVE-2022-1471"),
           _finding("dependency-check", dependency_check.RULE, "maven:org.yaml:snakeyaml@1.28#CVE-2022-38750")]
    report = normalizer.normalize([_tool_result("osv-scanner", osv), _tool_result("dependency-check", odc)])
    merged = report.merged()
    assert len(merged) == 3
    both = [item for item in merged if len(item.tools) == 2]
    assert len(both) == 1


def test_an_accepted_advisory_covers_only_its_twin_from_the_other_tool() -> None:
    accepted = _finding("osv-scanner", osv_scanner.RULE, "maven:org.yaml:snakeyaml@1.28#CVE-2022-1471")
    twin = _finding("dependency-check", dependency_check.RULE, "maven:org.yaml:snakeyaml@1.28#CVE-2022-1471")
    other = _finding("dependency-check", dependency_check.RULE, "maven:org.yaml:snakeyaml@1.28#CVE-2022-38750")
    register = RiskRegister(entries=(RiskEntry(sarif.fingerprint("osv-scanner", accepted), "Known.",
                                               dt.date(2027, 1, 1)),))
    report = normalizer.normalize([_tool_result("osv-scanner", [accepted]),
                                   _tool_result("dependency-check", [twin, other])], risks=register,
                                  run_date=dt.date(2026, 12, 24))
    accepted_keys = {finding.result["properties"]["forepass/issue"] for finding, _entry in report.accepted_risks}
    assert accepted_keys == {"maven:org.yaml:snakeyaml@1.28#CVE-2022-1471"}
    assert len(report.accepted_risks) == 2


def test_pass_env_passes_a_name_without_its_value() -> None:
    argv = container.build_run_command(runtime="docker", image="forepass/x:1", command=[], pass_env=("NVD_API_KEY",))
    assert argv[argv.index("NVD_API_KEY") - 1] == "-e"
    with pytest.raises(ForePassError):
        container.build_run_command(runtime="docker", image="forepass/x:1", command=[], pass_env=("A=b",))


def test_network_mode_reads_the_grant_value() -> None:
    config = configuration.Configuration(raw={"network": {"nvd": "nvd-feeds", "maven": "none"}})
    assert config.network_mode("nvd") == "nvd-feeds"
    assert config.network_mode("maven") == ""
    assert config.network_mode("absent") == ""


# Gradle builds (#467).

_GRADLE_JAR = "gh/caches/modules-2/files-2.1/org.yaml/snakeyaml/1.28/7cae037c/snakeyaml-1.28.jar"


def test_a_jar_of_the_gradle_build_gets_its_listed_coordinates_and_build_file(tmp_path: Path) -> None:
    workdir = _work(tmp_path, (_GRADLE_JAR,))
    module = java_build.JavaModule(folder="app", classes=workdir / "classes", classpath=(workdir / _GRADLE_JAR,),
                                   dependencies=(("org.yaml:snakeyaml:1.28", "runtime"),))
    build = _Build(java_build.JavaBuild(
        path="forepass", status=base.RunnerStatus.RAN, message="", modules=(module,), workdir=workdir,
        listed=(("app", module.dependencies),), artifacts=((f"/work/{_GRADLE_JAR}", "org.yaml:snakeyaml:1.28"),),
        gradle_read=("",)))
    report = _report({})
    report["dependencies"].append({
        "fileName": "snakeyaml-1.28.jar", "filePath": f"/work/{_GRADLE_JAR}",
        "packages": [{"id": "pkg:maven/org.yaml/snakeyaml@1.28", "confidence": "HIGH"}],
        "vulnerabilities": _SNAKEYAML_VULNS,
    })
    files = {"settings.gradle.kts": "include(\"app\")\n", "app/build.gradle.kts": "plugins { java }\n"}
    result = _run(tmp_path, _FakeCommandRunner(report=report), files, build=build)
    assert result.status is base.RunnerStatus.RAN and not result.no_input, result.message
    results = _results(result)
    assert {item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for item in results} == {
        "app/build.gradle.kts"}
    assert all(item["message"]["text"].startswith("org.yaml:snakeyaml 1.28") for item in results)
    assert all("It is a runtime dependency." in item["message"]["text"] for item in results)
    assert result.unchecked_paths == frozenset() and result.unchecked_units == frozenset()


def test_without_the_gradle_build_its_files_are_not_checked(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    none = _Build(java_build.JavaBuild(path="none", status=base.RunnerStatus.SKIPPED,
                                       message='The Java build needs the grant gradle = "resolve".'))
    files = {"settings.gradle": "include 'app'\n", "app/build.gradle": ""}
    result = _run(tmp_path, fake, files, build=none)
    assert result.status is base.RunnerStatus.RAN and not result.no_input
    assert result.unchecked_paths == frozenset({"app/build.gradle", "settings.gradle"})
    assert "no Gradle dependency was checked" in result.message and 'gradle = "resolve"' in result.message
    assert fake.calls == []


def test_a_module_with_an_unresolved_classpath_is_not_fully_checked(tmp_path: Path) -> None:
    workdir = _work(tmp_path, (_GRADLE_JAR,))
    module = java_build.JavaModule(folder="app", classes=workdir / "classes", classpath=(workdir / _GRADLE_JAR,),
                                   dependencies=(("org.yaml:snakeyaml:1.28", "compile"),))
    build = _Build(java_build.JavaBuild(
        path="forepass", status=base.RunnerStatus.RAN, message="", modules=(module,), workdir=workdir,
        listed=(("app", module.dependencies),), artifacts=((f"/work/{_GRADLE_JAR}", "org.yaml:snakeyaml:1.28"),),
        gradle_read=("",), unresolved=(("app", ("test runtime",)),)))
    files = {"settings.gradle": "include 'app'\n", "app/build.gradle": ""}
    result = _run(tmp_path, _FakeCommandRunner(report=_report({})), files, build=build)
    assert result.unchecked_units == frozenset({"resolved:app/pom.xml"}), result.message
    assert "could not resolve each classpath of 1 module(s)" in result.message
