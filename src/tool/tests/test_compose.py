# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 6312fb2e-23d1-4cb5-a562-eac97b60d04f
# Created: 2026

# COMPONENT: ForePassComposeTests
# PURPOSE: Verifies the Docker Compose runner, its project discovery, its converter, and the port check.
# RELATES: [[ForePassComposeRunner]] [[ForePassComposeConverter]]
# FLOW: pytest -> ComposeRunner.run with a fake command runner -> RunnerResult

"""Tests for the Docker Compose runner and its converter.

The canned messages are the ones that Docker Compose v5.8.1 wrote for planted
files in a real run.
"""

import ipaddress
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.runners import base, scan_scope
from forepass.runners.code_security import compose, compose_report

_LOCK = tool_lock.loads(
    '[tools.compose]\nversion = "5.8.1"\ndigest = "self-built"\nlicense_class = "A"\n'
    'source = "forepass/compose:5.8.1"\n'
)

# Built at run time, so a scan of ForePass itself does not report the test data.
_ANY_IPV4 = str(ipaddress.IPv4Address(0))
_PLANTED_KEY = "AKIA" + "Z7Q4KX2M9TPLWR3N"

_WEB = "services:\n  web:\n    image: nginx:1.27\n    depends_on: [db]\n    ports:\n      - \"8080:80\"\n"


class _FakeCommandRunner:
    """Returns one output and records each command."""

    def __init__(self, stdout: str = "", stderr: str = "", exit_code: int = 0) -> None:
        self._result = process.CommandResult(exit_code=exit_code, stdout=stdout, stderr=stderr)
        self.calls: list[list[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        return self._result


def _context(target: Path, tmp_path: Path) -> base.RunnerContext:
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    return base.RunnerContext(
        target_path=target, layout=layout, inline_suppressions="always", scope=scan_scope.ScanScope()
    )


def _runner(fake: _FakeCommandRunner) -> compose.ComposeRunner:
    return compose.ComposeRunner(lock=_LOCK, config=Configuration(raw={}), command_runner=fake)


def _write(root: Path, files: dict[str, str]) -> Path:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


# Project discovery.


def test_a_default_file_uses_discovery_and_each_other_file_joins_it(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "compose.yaml": _WEB,
            "compose.override.yaml": "services: {}\n",
            "compose.prod.yaml": "services: {}\n",
            "tools/docker-compose.ci.yml": "services: {}\n",
            "node_modules/x/compose.yaml": _WEB,
            "notes/compose.md": "x",
        },
    )
    projects = compose.compose_projects(root, scan_scope.ScanScope())
    assert projects == [
        compose_report.Project(".", (), ("compose.override.yaml", "compose.yaml")),
        compose_report.Project(".", ("compose.yaml", "compose.prod.yaml"), ("compose.prod.yaml", "compose.yaml")),
        compose_report.Project("tools", ("docker-compose.ci.yml",), ("tools/docker-compose.ci.yml",)),
    ]


def test_a_compose_file_out_of_the_scope_is_left_out(tmp_path: Path) -> None:
    root = _write(tmp_path, {"compose.yaml": _WEB, "vendor2/compose.yaml": _WEB})
    projects = compose.compose_projects(root, scan_scope.ScanScope(pattern_paths=("vendor2",)))
    assert [project.folder for project in projects] == ["."]


# The runner.


def test_a_target_without_a_compose_file_skips(tmp_path: Path) -> None:
    fake = _FakeCommandRunner()
    result = _runner(fake).run(_context(tmp_path, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert fake.calls == []


def test_the_container_is_offline_read_only_and_has_no_docker_socket(tmp_path: Path) -> None:
    root = _write(tmp_path / "t", {"compose.yaml": _WEB})
    fake = _FakeCommandRunner("@@project\t1\t0\n")
    result = _runner(fake).run(_context(root, tmp_path))
    assert result.status is base.RunnerStatus.RAN
    (argv,) = fake.calls
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--user") + 1].split(":")[0] != "0"
    assert argv[argv.index("--pull") + 1] == "never"
    assert "--read-only" in argv
    assert f"{root.resolve()}:/scan:ro" in argv
    assert not any("docker.sock" in item for item in argv)
    script = argv[argv.index("-c") + 1]
    assert "--profile '*' config --format json --no-env-resolution" in script
    listing = (tmp_path / "out" / "run-1" / "scan-inputs" / "compose-projects.txt").read_text(encoding="utf-8")
    assert listing == ".\n"


def test_a_missing_image_says_how_to_build_it(tmp_path: Path) -> None:
    root = _write(tmp_path / "t", {"compose.yaml": _WEB})
    fake = _FakeCommandRunner(stderr="Error response from daemon: No such image: forepass/compose:5.8.1", exit_code=125)
    result = _runner(fake).run(_context(root, tmp_path))
    assert result.status is base.RunnerStatus.SKIPPED
    assert "containers/compose/build.sh" in result.message


def test_a_rejected_project_is_an_error_at_the_line_that_names_the_reference(tmp_path: Path) -> None:
    root = _write(tmp_path / "t", {"compose.yaml": _WEB})
    stdout = (
        '@@stderr\t1\tservice "web" depends on undefined service "db": invalid compose project\n'
        "@@project\t1\t1\n"
    )
    result = _runner(_FakeCommandRunner(stdout)).run(_context(root, tmp_path))
    (finding,) = result.sarif["runs"][0]["results"]
    assert finding["ruleId"] == "compose.undefined-service"
    assert finding["level"] == "error"
    assert finding["locations"][0]["physicalLocation"]["region"]["startLine"] == 4
    assert "rejected 1 project(s)" in result.message


# The converter.


@pytest.mark.parametrize(
    ("message", "rule"),
    [
        ('service "web" depends on undefined service "db": invalid compose project', "compose.undefined-service"),
        ("service \"web\" refers to undefined network backend: invalid compose project", "compose.undefined-network"),
        ("validating /scan/b/compose.yaml: services.web.enviroment false schema", "compose.unknown-key"),
        (
            'failed to parse /scan/c/compose.yaml: yaml: construct errors: line 1: line 4: mapping key "image" already'
            " defined at line 3",
            "compose.duplicate-key",
        ),
        ('services.b: container name "same" is already in use by service {}"', "compose.duplicate-container-name"),
        (
            "validating /scan/g/compose.yaml: services.web.healthcheck.interval must be a string",
            "compose.invalid-value",
        ),
        ("yaml: line 4: did not find expected ',' or ']'", "compose.yaml-syntax"),
        ("something new", "compose.invalid-project"),
    ],
)
def test_each_compose_error_has_a_rule(message: str, rule: str) -> None:
    assert compose_report.error_rule(message) == rule


def test_the_parser_reads_only_marked_lines() -> None:
    stdout = 'noise\n@@stderr\t1\tboom\n@@json\t1\t{"services": {}}\n@@project\t1\t0\n@@x\t2\t1\n'
    results = compose_report.parse(stdout)
    assert results == {1: compose_report.ProjectResult(1, 0, ("boom",), {"services": {}})}


def _ports_only(findings: list) -> list:
    return [finding for finding in findings if finding.rule_id == compose_report.DUPLICATE_PORT_RULE]


def _model(services: dict) -> str:
    return json.dumps({"services": services})


def _ports(*items: dict) -> list[dict]:
    return [{"mode": "ingress", "protocol": "tcp", **item} for item in items]


@pytest.mark.parametrize(
    ("first", "second", "conflict"),
    [
        ({"published": "8080", "target": 80}, {"published": "8080", "target": 81}, True),
        ({"published": "8080", "target": 80}, {"published": "8081", "target": 80}, False),
        ({"published": "53", "target": 53, "protocol": "udp"}, {"published": "53", "target": 53}, False),
        ({"published": "8443", "host_ip": "127.0.0.1"}, {"published": "8443", "host_ip": "127.0.0.1"}, True),
        ({"published": "8443", "host_ip": "127.0.0.1"}, {"published": "8443", "host_ip": "10.0.0.1"}, False),
        ({"published": "8443", "host_ip": "127.0.0.1"}, {"published": "8443"}, True),
        ({"published": "8443", "host_ip": _ANY_IPV4}, {"published": "8443", "host_ip": "127.0.0.1"}, True),
        ({"published": "8443", "host_ip": "::"}, {"published": "8443", "host_ip": "::1"}, True),
        ({"published": "8443", "host_ip": _ANY_IPV4}, {"published": "8443", "host_ip": "::1"}, False),
        ({"target": 80}, {"target": 80}, False),
    ],
)
def test_the_port_check_finds_two_services_on_one_host_port(first: dict, second: dict, conflict: bool) -> None:
    model = _model({"a": {"ports": _ports(first)}, "b": {"ports": _ports(second)}})
    results = compose_report.parse(f"@@json\t1\t{model}\n@@project\t1\t0\n")
    project = compose_report.Project(".", (), ())
    findings = _ports_only(compose_report.to_findings([project], results, source_root=Path("/nonexistent")))
    assert [finding.rule_id for finding in findings] == ([compose_report.DUPLICATE_PORT_RULE] if conflict else [])


def test_services_in_profiles_that_share_none_conflict_only_when_both_are_on() -> None:
    model = _model(
        {
            "a": {"profiles": ["debug"], "ports": _ports({"published": "8080"})},
            "b": {"profiles": ["prod"], "ports": _ports({"published": "8080"})},
            "c": {"profiles": ["debug"], "ports": _ports({"published": "9090"})},
            "d": {"ports": _ports({"published": "9090"})},
        }
    )
    results = compose_report.parse(f"@@json\t1\t{model}\n@@project\t1\t0\n")
    project = compose_report.Project(".", (), ())
    findings = _ports_only(compose_report.to_findings([project], results, source_root=Path("/none")))
    assert [(finding.level, finding.message) for finding in findings] == [
        (
            "warning",
            "The services a and b both publish host port 8080/tcp when the profiles debug and prod are both on,"
            " so the second one to start fails.",
        ),
        ("error", "The services c and d both publish host port 9090/tcp, so the second one to start fails."),
    ]


def test_a_service_without_a_resource_limit_is_a_note_at_its_line(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": "services:\n  a:\n    image: x:1\n  b:\n    image: x:1\n  c:\n    image: x:1\n"})
    model = _model(
        {
            "a": {"mem_limit": "268435456", "cpus": 0.5, "pids_limit": 100},
            "b": {"deploy": {"resources": {"limits": {"memory": "134217728", "cpus": 0.25}}}, "pids_limit": -1},
            "c": {"mem_limit": "67108864"},
        }
    )
    results = compose_report.parse(f"@@json\t1\t{model}\n@@project\t1\t0\n")
    project = compose_report.Project(".", (), ("compose.yaml",))
    findings = compose_report.to_findings([project], results, source_root=tmp_path)
    assert [(item.message.split(" limit")[0], item.start_line, item.level) for item in findings] == [
        ("The service b has no process", 4, "note"),
        ("The service c has no CPU or process", 6, "note"),
    ]
    assert categories.CategoryMap().category_of("compose", compose_report.RESOURCE_LIMIT_RULE) == "8"
    required = compose_report.to_findings([project], results, source_root=tmp_path, limits_level="warning")
    assert {item.level for item in required} == {"warning"}
    _write(tmp_path, {"compose.override.yaml": "services:\n  c:\n    mem_limit: 64m\n"})
    merged = compose_report.Project(".", (), ("compose.override.yaml", "compose.yaml"))
    located = compose_report.to_findings([merged], results, source_root=tmp_path)
    assert {(item.uri, item.start_line) for item in located} == {("compose.yaml", 4), ("compose.yaml", 6)}


def test_an_unset_variable_is_a_warning_at_its_use(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": "services:\n  web:\n    image: nginx:${TAG}\n    user: ${USER_ID:-1000}\n"})
    stdout = (
        '@@stderr\t1\ttime="2026-12-17T16:11:09Z" level=warning msg="The \\"TAG\\" variable is not set.'
        ' Defaulting to a blank string."\n@@project\t1\t0\n'
    )
    results = compose_report.parse(stdout)
    findings = compose_report.to_findings(
        [compose_report.Project(".", (), ("compose.yaml",))], results, source_root=tmp_path
    )
    assert [(item.rule_id, item.start_line, item.level) for item in findings] == [
        (compose_report.UNSET_VARIABLE_RULE, 3, "warning")
    ]


def test_a_duplicate_key_points_at_the_repeat_and_a_value_is_masked(tmp_path: Path) -> None:
    _write(tmp_path, {"compose.yaml": "services:\n  web:\n    image: a\n    image: b\n"})
    stdout = (
        '@@stderr\t1\tfailed to parse /scan/compose.yaml: yaml: construct errors: line 1: line 4: mapping key "image"'
        f" already defined at line 3 {_PLANTED_KEY}\n@@project\t1\t1\n"
    )
    findings = compose_report.to_findings(
        [compose_report.Project(".", (), ("compose.yaml",))], compose_report.parse(stdout), source_root=tmp_path
    )
    (finding,) = findings
    assert finding.start_line == 4
    assert _PLANTED_KEY not in finding.message and "/scan/" not in finding.message


def test_every_compose_rule_is_category_19() -> None:
    assert categories.CategoryMap().category_of("compose", "compose.duplicate-published-port") == "19"
