# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5a641098-3ebb-4f1c-b012-e0779f1c816c
# Created: 2026

# COMPONENT: ForePassTestVmLiveTests
# PURPOSE: Runs `forepass mutate` in the real test VM on a planted Testcontainers project, and the VM's probe with
#   and without the grant (#466).
# RELATES: [[ForePassTestVmHost]] [[ForePassTestVmHelper]] [[ForePassPitRunner]]
# SECURITY: Runs only when FOREPASS_VM_TESTS=1 and FOREPASS_NETWORK_TESTS=1, on a VM that `forepass init` made.
#           The planted project's build downloads JUnit and Testcontainers from Maven Central under its grant, and
#           its tests download postgres:16-alpine through the VM's read-only mirror.

import os
from pathlib import Path

import pytest

from forepass.core import process, test_vm, tool_lock
from forepass.core.configuration import Configuration
from forepass.runners import base
from forepass.runners.code_security import jazzer
from forepass.tracks import fuzz, mutate

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_VM_TESTS") != "1" or os.environ.get("FOREPASS_NETWORK_TESTS") != "1",
    reason="Set FOREPASS_VM_TESTS=1 and FOREPASS_NETWORK_TESTS=1, after forepass init, to run the test VM tests.",
)

_LOCK = tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")
_POM = """<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<groupId>demo</groupId><artifactId>tc</artifactId><version>1</version>
<properties><maven.compiler.release>17</maven.compiler.release></properties>
<dependencies>
<dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.7.4</version></dependency>
<dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId><version>5.11.4</version>
<scope>test</scope></dependency>
<dependency><groupId>org.testcontainers</groupId><artifactId>postgresql</artifactId><version>1.21.3</version>
<scope>test</scope></dependency>
<dependency><groupId>org.testcontainers</groupId><artifactId>junit-jupiter</artifactId><version>1.21.3</version>
<scope>test</scope></dependency>
</dependencies>
</project>
"""
_STORE = """package demo;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class Store {
    public static int count(String url, String user, String password) throws SQLException {
        try (Connection connection = DriverManager.getConnection(url, user, password);
             Statement statement = connection.createStatement()) {
            statement.execute("create table if not exists items (id int)");
            statement.execute("insert into items values (1), (2)");
            try (ResultSet rows = statement.executeQuery("select count(*) from items")) {
                rows.next();
                return rows.getInt(1);
            }
        }
    }
}
"""
# One test talks to its container from the test, and one reaches a container by its alias on a network of its own.
_TESTS = {
    "StoreTest.java": """package demo;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
class StoreTest {
    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @Test
    void counts() throws Exception {
        assertEquals(2, Store.count(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword()));
    }
}
""",
    "NetTest.java": """package demo;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;

class NetTest {
    @Test
    void reachesItsPeerByAlias() throws Exception {
        try (Network network = Network.newNetwork();
             GenericContainer<?> db = new GenericContainer<>("postgres:16-alpine")
                 .withEnv("POSTGRES_PASSWORD", "x").withNetwork(network).withNetworkAliases("db")
                 .withExposedPorts(5432)
                 .waitingFor(Wait.forLogMessage(".*ready to accept connections.*\\\\s", 2));
             GenericContainer<?> client = new GenericContainer<>("postgres:16-alpine")
                 .withEnv("POSTGRES_PASSWORD", "x").withNetwork(network)
                 .waitingFor(Wait.forLogMessage(".*ready to accept connections.*\\\\s", 2))) {
            db.start();
            client.start();
            ExecResult result = client.execInContainer("pg_isready", "-h", "db", "-p", "5432");
            assertEquals(0, result.getExitCode(), result.getStdout() + result.getStderr());
            String url = "jdbc:postgresql://" + db.getHost() + ":" + db.getMappedPort(5432) + "/postgres";
            assertEquals(2, Store.count(url, "postgres", "x"));
        }
    }
}
""",
}


def _plant(root: Path) -> Path:
    target = root / "planted"
    (target / "src/main/java/demo").mkdir(parents=True)
    (target / "src/test/java/demo").mkdir(parents=True)
    (target / "pom.xml").write_text(_POM, encoding="utf-8")
    (target / "src/main/java/demo/Store.java").write_text(_STORE, encoding="utf-8")
    for name, text in _TESTS.items():
        (target / "src/test/java/demo" / name).write_text(text, encoding="utf-8")
    return target


def test_testcontainers_tests_run_in_the_vm_and_pit_kills_the_mutant(tmp_path: Path) -> None:
    config = Configuration(raw={"test_vm": True, "network": {"maven": "resolve", "testcontainers": "pull"}})
    outcome = mutate.run_mutate_track(target=str(_plant(tmp_path)), output_root=str(tmp_path / "out"), lock=_LOCK,
                                      config=config)
    result = next(item for item in outcome.results if item.tool_id == "pit")
    assert result.status is base.RunnerStatus.RAN, result.message
    assert "1 KILLED" in result.message and "skipped" not in result.message
    assert "ForePass's test VM, forepass-tests" in result.message and "each was closed" in result.message
    assert "docker.io/library/postgres:16-alpine (sha256:" in result.message


# A fuzz test that starts its own container, and fails on one planted input (#481).
_FUZZ_POM = _POM.replace("<dependencies>", """<dependencyManagement><dependencies>
<dependency><groupId>org.junit</groupId><artifactId>junit-bom</artifactId><version>5.11.4</version><type>pom</type>
<scope>import</scope></dependency></dependencies></dependencyManagement>
<dependencies>
<dependency><groupId>com.code-intelligence</groupId><artifactId>jazzer-junit</artifactId><version>0.29.1</version>
<scope>test</scope></dependency>""", 1)
# The BOM gives JUnit's version, so jazzer-junit's own JUnit does not mix in.
_FUZZ_POM = _FUZZ_POM.replace("<version>5.11.4</version>\n<scope>test</scope>", "\n<scope>test</scope>", 1)
# Jazzer reports each network connection that a fuzz test makes once it runs, unless the test allows it, as its
# BugDetectors API says. A project that talks to its own container allows that one address.
_FUZZ_TEST = """package demo;

import com.code_intelligence.jazzer.api.BugDetectors;
import com.code_intelligence.jazzer.api.SilentCloseable;
import com.code_intelligence.jazzer.junit.FuzzTest;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
class StoreFuzzTest {
    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @FuzzTest
    void counts(byte[] data) throws Exception {
        if (data.length == 0) {
            store();
        }
        if (data.length > 3 && data[0] == 'F' && data[1] == 'U' && data[2] == 'Z' && data[3] == 'Z') {
            throw new IllegalStateException("planted crash");
        }
    }

    // libFuzzer runs the empty input first, so the fuzz test uses its container once, and fuzzes at full speed.
    private static void store() throws Exception {
        String host = postgres.getHost();
        int port = postgres.getMappedPort(5432);
        try (SilentCloseable allowed = BugDetectors.allowNetworkConnections(
                (to, at) -> to.equals(host) && at == port)) {
            if (Store.count(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword()) < 2) {
                throw new AssertionError("no rows");
            }
        }
    }
}
"""


def _plant_fuzz(root: Path, allow: bool = True) -> Path:
    target = root / "fuzzed"
    (target / "src/main/java/demo").mkdir(parents=True)
    (target / "src/test/java/demo").mkdir(parents=True)
    (target / "pom.xml").write_text(_FUZZ_POM, encoding="utf-8")
    (target / "src/main/java/demo/Store.java").write_text(_STORE, encoding="utf-8")
    text = _FUZZ_TEST
    if not allow:
        allowance = "BugDetectors.allowNetworkConnections(\n                (to, at) -> to.equals(host) && at == port)"
        text = text.replace(allowance, "() -> { }")
    (target / "src/test/java/demo/StoreFuzzTest.java").write_text(text, encoding="utf-8")
    return target


def _fuzz(target: Path, out: Path, vm: bool):
    config = Configuration(raw={"test_vm": vm, "fuzz_minutes": 1, "fuzz_input_seconds": 30,
                                "network": {"maven": "resolve", "testcontainers": "pull"}})
    outcome = fuzz.run_fuzz_track(target=str(target), output_root=str(out), lock=_LOCK, config=config,
                                  force_success=True)
    return next(item for item in outcome.results if item.tool_id == "jazzer")


def test_a_fuzz_test_that_starts_a_container_runs_in_the_vm_and_its_state_comes_back(tmp_path: Path) -> None:
    target = _plant_fuzz(tmp_path)
    first = _fuzz(target, tmp_path / "out", vm=True)
    assert first.status is base.RunnerStatus.RAN, first.message
    rules = {item["ruleId"] for item in first.sarif["runs"][0]["results"]}
    assert jazzer.RULE_CRASH in rules, first.message
    assert "Jazzer ran the tests in ForePass's test VM, forepass-tests" in first.message
    assert "docker.io/library/postgres:16-alpine (sha256:" in first.message
    state = tmp_path / "out" / "fuzz" / "state"
    stored = list((state / "inputs").rglob("crash-*"))
    corpus = [path for path in (state / "corpus").rglob("*") if path.is_file()]
    assert stored and corpus, first.message
    # The next run replays the stored input in the VM, with the corpus that came back.
    second = _fuzz(target, tmp_path / "out", vm=True)
    assert jazzer.RULE_CRASH in {item["ruleId"] for item in second.sarif["runs"][0]["results"]}, second.message


def test_a_connection_that_the_fuzz_test_does_not_allow_is_reported(tmp_path: Path) -> None:
    result = _fuzz(_plant_fuzz(tmp_path, allow=False), tmp_path / "out", vm=True)
    messages = [item["message"]["text"] for item in result.sarif["runs"][0]["results"]]
    assert any("Server Side Request Forgery" in message for message in messages), result.message


def test_without_the_vm_the_fuzz_test_cannot_start_its_container(tmp_path: Path) -> None:
    result = _fuzz(_plant_fuzz(tmp_path), tmp_path / "out", vm=False)
    assert jazzer.RULE_CRASH not in {item["ruleId"] for item in (result.sarif or {"runs": [{"results": []}]})[
        "runs"][0]["results"]}, result.message


def test_without_the_grant_the_probe_finds_the_mirrors_closed(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    locked = _LOCK.get("pit")
    session = test_vm.Session(runner=process.SubprocessRunner(), runtime="docker", pull=False, scratch=tmp_path)
    try:
        session.open(locked.source or locked.digest, work)
    finally:
        session.close()
    # Three kinds of container each tried the host, the internet, DNS, sshd, and the three mirror ports.
    assert session.probe.checks >= 27
    assert session.probe.control in ("open", "none")
