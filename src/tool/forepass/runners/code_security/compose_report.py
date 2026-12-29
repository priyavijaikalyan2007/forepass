# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b810e11c-7732-43b6-a537-5f3ff8771906
# Created: 2026

# COMPONENT: ForePassComposeConverter
# PURPOSE: Turns the output of `docker compose config` into findings, and checks the model for host port conflicts.
# RELATES: [[ForePassComposeRunner]] [[ForePassSarif]] [[ForePassMasking]]
# FLOW: container stdout -> parse -> Project results -> to_findings -> findings
# SECURITY: Compose interpolates values from the target's .env file, so each message is masked.
#           The parser reads only its own marked lines.

"""The converter for the Docker Compose runner.

The container script runs `docker compose config` once for each Compose
project and writes marked lines:

- `@@project <n> <exit code>` when the run of project n ends.
- `@@stderr <n> <line>` for each line that Compose wrote to its error output.
- `@@json <n> <model>` with the project's resolved model, on one line.

Compose stops at the first error of a project, so a project gives at most one
error finding. A warning, such as a variable with no value, gives one finding
each. When the project is valid, ForePass checks its model for two services
that publish the same host port, which Compose does not check and which fails
when the second service starts.
"""

import ipaddress
import json
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from forepass.core import line_keys, sarif

RULE_PREFIX = "compose."
DUPLICATE_PORT_RULE = f"{RULE_PREFIX}duplicate-published-port"
UNSET_VARIABLE_RULE = f"{RULE_PREFIX}unset-variable"
RESOURCE_LIMIT_RULE = f"{RULE_PREFIX}no-resource-limit"
# Each resource limit: its name in a message, its key on the service, and its key in deploy.resources.limits.
_LIMIT_KEYS = (("memory", "mem_limit", "memory"), ("CPU", "cpus", "cpus"), ("process", "pids_limit", "pids"))

_MAX_TEXT = 500
_WARNING = re.compile(r'level=warning msg="(?P<msg>(?:[^"\\]|\\.)*)"')
_UNSET = re.compile(r'The \\?"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\\?" variable is not set')
_LINE = re.compile(r"\bline (\d+)\b")
_REPEATED_KEY_LINE = re.compile(r"\bline (\d+): mapping key")
_CONTAINER_NAME_CONFLICT = re.compile(r'container name "(?P<value>[^"]+)" is already in use')
_PORTS_KEY = re.compile(r"^\s*ports\s*:")
_UNDEFINED_REFERENCE = re.compile(
    r'service "(?P<service>[^"]+)" (?:depends on undefined service|refers to undefined \w+) "?(?P<name>[^":\s]+)"?'
)
_SCAN_PATH = re.compile(r"/scan/(?P<path>[^\s:'\"]+\.ya?ml)")
_PATH_IN_ERROR = re.compile(r"\b((?:services|networks|volumes|secrets|configs)(?:\.[\w.-]+)+)")

# Each kind of error that `docker compose config` reports, with its rule.
# The first pattern that matches names the rule.
_ERROR_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"depends on undefined service"), "undefined-service"),
    (re.compile(r"refers to undefined network"), "undefined-network"),
    (re.compile(r"refers to undefined volume"), "undefined-volume"),
    (re.compile(r"refers to undefined secret"), "undefined-secret"),
    (re.compile(r"refers to undefined config"), "undefined-config"),
    (re.compile(r"mapping key .* already defined"), "duplicate-key"),
    (re.compile(r"container name .* is already in use"), "duplicate-container-name"),
    (re.compile(r"additional propert(?:y|ies) .* not allowed|false schema"), "unknown-key"),
    # A YAML error, such as "yaml: line 4: did not find expected ','". The space
    # before "yaml:" keeps a file name, such as "compose.yaml:", from matching.
    (re.compile(r"(?:^|\s)yaml:"), "yaml-syntax"),
    (re.compile(r"must be |is invalid|does not match|invalid type|expected"), "invalid-value"),
    (re.compile(r"circular|cycle"), "dependency-cycle"),
)
_DEFAULT_ERROR_RULE = "invalid-project"
# ForePass's own text for each rule. Compose's error line can quote a value of the target, such as an interpolated
# variable, so no report repeats it (#513).
_ERROR_TEXT = {
    "undefined-service": "A service depends on a service that the project does not define.",
    "undefined-network": "A service refers to a network that the project does not define.",
    "undefined-volume": "A service refers to a volume that the project does not define.",
    "undefined-secret": "A service refers to a secret that the project does not define.",
    "undefined-config": "A service refers to a config that the project does not define.",
    "duplicate-key": "A mapping defines the same key twice.",
    "duplicate-container-name": "Two services use the same container_name.",
    "unknown-key": "The project has a key that the Compose specification does not allow.",
    "yaml-syntax": "A Compose file is not valid YAML.",
    "invalid-value": "A value has a type or a form that the Compose specification does not allow.",
    "dependency-cycle": "The services depend on each other in a cycle.",
    _DEFAULT_ERROR_RULE: "docker compose config rejected the project.",
}
# A name or a key path from an error, which ForePass repeats only when it has this plain form.
_PLAIN_NAME = re.compile(r"^[A-Za-z0-9][\w.-]{0,120}$")


@dataclass(frozen=True)
class ProjectResult:
    """The output of `docker compose config` for one project."""

    index: int
    exit_code: int | None = None
    stderr: tuple[str, ...] = ()
    model: dict | None = None


@dataclass(frozen=True)
class Project:
    """A Compose project: the files that one `docker compose config` run reads.

    Attributes:
        folder: The project folder, relative to the target root, "." for the root.
        files: The files passed with -f, relative to the folder. Empty means
            Compose's own discovery, which adds the override file.
        sources: Every Compose file of the project, relative to the target
            root, the one read last first.
    """

    folder: str
    files: tuple[str, ...] = ()
    sources: tuple[str, ...] = field(default=())


def parse(stdout: str) -> dict[int, ProjectResult]:
    """Parses the container output into one result for each project."""
    exits: dict[int, int] = {}
    stderr: dict[int, list[str]] = {}
    models: dict[int, dict] = {}
    for line in stdout.splitlines():
        marker, _, rest = line.partition("\t")
        index_text, _, value = rest.partition("\t")
        if not index_text.isdigit():
            continue
        index = int(index_text)
        if marker == "@@project" and value.strip().isdigit():
            exits[index] = int(value.strip())
        elif marker == "@@stderr":
            stderr.setdefault(index, []).append(value[:2000])
        elif marker == "@@json":
            try:
                model = json.loads(value)
            except json.JSONDecodeError:
                continue
            if isinstance(model, dict):
                models[index] = model
    indexes = set(exits) | set(stderr) | set(models)
    return {
        index: ProjectResult(index, exits.get(index), tuple(stderr.get(index, [])), models.get(index))
        for index in sorted(indexes)
    }


def error_rule(message: str) -> str:
    """Returns the rule of an error that `docker compose config` reported."""
    for pattern, rule in _ERROR_RULES:
        if pattern.search(message):
            return f"{RULE_PREFIX}{rule}"
    return f"{RULE_PREFIX}{_DEFAULT_ERROR_RULE}"


def to_findings(
    projects: Sequence[Project],
    results: dict[int, ProjectResult],
    *,
    source_root: Path,
    limits_level: str = "note",
) -> list[sarif.Finding]:
    """Converts each project's result into findings.

    Args:
        projects: The projects, in the order the script ran them, from 1.
        results: The parsed results, by project number.
        source_root: The target root, to read each Compose file and locate a line.
        limits_level: The level of a service without a resource limit, row T08-13.
    """
    findings: list[sarif.Finding] = []
    texts: dict[str, str] = {}
    for index, project in enumerate(projects, start=1):
        result = results.get(index)
        if result is None:
            continue
        sources = [(uri, read_text(source_root, uri, texts)) for uri in project.sources]
        findings += _warning_findings(result, sources)
        if result.exit_code not in (None, 0):
            findings.append(_error_finding(result, sources))
        elif result.model is not None:
            findings += _port_findings(result.model, sources)
            findings += _limit_findings(result.model, sources, limits_level)
    unique: dict[tuple, sarif.Finding] = {}
    for finding in findings:
        unique.setdefault((finding.rule_id, finding.uri, finding.start_line, finding.message), finding)
    return line_keys.with_line_keys(list(unique.values()), source_root)


def _warning_findings(result: ProjectResult, sources: list[tuple[str, str]]) -> Iterator[sarif.Finding]:
    """Yields a finding for each variable that has no value and no default."""
    for line in result.stderr:
        warning = _WARNING.search(line)
        unset = _UNSET.search(warning.group("msg")) if warning else None
        if unset is None:
            continue
        name = unset.group("name")
        uri, number = _locate_pattern(sources, re.compile(rf"\$\{{?{re.escape(name)}\b(?![:?-])"))
        yield sarif.Finding(
            rule_id=UNSET_VARIABLE_RULE,
            message=(
                f"The variable {name} has no value and no default, so Compose uses an empty string."
                f" Give it a default, such as ${{{name}:-value}}, or require it with ${{{name}:?message}}."
            ),
            uri=uri,
            start_line=number,
            level="warning",
        )


def _error_finding(result: ProjectResult, sources: list[tuple[str, str]]) -> sarif.Finding:
    """Builds the finding of the error that stopped `docker compose config`."""
    lines = [line for line in result.stderr if not _WARNING.search(line) and line.strip()]
    message = lines[-1].strip() if lines else f"docker compose config exited with code {result.exit_code}"
    rule = error_rule(message)
    uri, number = _locate_error(message, sources)
    text = _ERROR_TEXT[rule.removeprefix(RULE_PREFIX)]
    reference = _UNDEFINED_REFERENCE.search(message)
    path = _PATH_IN_ERROR.search(message)
    if reference is not None and all(_PLAIN_NAME.fullmatch(reference.group(key)) for key in ("service", "name")):
        text += f" The service {reference.group('service')} names {reference.group('name')}."
    elif path is not None and _PLAIN_NAME.fullmatch(path.group(1)):
        text += f" The key is {path.group(1)}."
    return sarif.Finding(
        rule_id=rule,
        message=f"Compose rejects this project: {text} Run docker compose config on the project to see its error.",
        uri=uri,
        start_line=number,
        level="error",
    )


def _port_findings(model: dict, sources: list[tuple[str, str]]) -> list[sarif.Finding]:
    """Finds two services that can run together and publish the same host port.

    Two bindings conflict when they share the protocol and the published port,
    and their host addresses overlap, per `port_conflict`.
    """
    services = model.get("services")
    if not isinstance(services, dict):
        return []
    bindings: list[tuple[str, str, str, str, frozenset[str]]] = []
    for name, service in sorted(services.items()):
        if not isinstance(service, dict):
            continue
        profiles = frozenset(str(item) for item in service.get("profiles") or [] if isinstance(item, str))
        for port in service.get("ports") or []:
            if not isinstance(port, dict) or not port.get("published"):
                continue
            published = str(port["published"])
            protocol = str(port.get("protocol") or "tcp")
            host = str(port.get("host_ip") or "")
            bindings.append((str(name), published, protocol, host, profiles))
    findings = []
    reported: set[tuple[str, str]] = set()
    # The second service is the later one in the base file, where dclint reports the same issue.
    order = service_spans(sources[-1][1]) if sources else {}
    for first, second in _pairs(bindings):
        if order.get(first[0], (0,))[0] > order.get(second[0], (0,))[0]:
            first, second = second, first
        name_a, published, protocol, host_a, profiles_a = first
        name_b, _, _, host_b, profiles_b = second
        if name_a == name_b or (name_b, published) in reported:
            continue
        conflict = port_conflict(profiles_a, host_a, profiles_b, host_b)
        if conflict is None:
            continue
        level, when = conflict
        reported.add((name_b, published))
        uri, number = _locate_port(sources, name_b, published)
        findings.append(
            sarif.Finding(
                rule_id=DUPLICATE_PORT_RULE,
                message=(
                    f"The services {name_a} and {name_b} both publish host port {published}/{protocol}"
                    f"{' on ' + (host_a or host_b) if (host_a or host_b) else ''}{when},"
                    " so the second one to start fails."
                ),
                uri=uri,
                start_line=number,
                level=level,
            )
        )
    return findings


def port_conflict(
    profiles_a: frozenset[str], host_a: str, profiles_b: frozenset[str], host_b: str
) -> tuple[str, str] | None:
    """Returns the level of a conflict between two bindings of one port and protocol, and when it happens.

    Bindings whose host addresses cannot overlap do not conflict. Services in
    profiles that share none conflict only when the user turns on a profile of
    each, so that is a warning. Any other pair is an error.
    """
    if not hosts_overlap(host_a, host_b):
        return None
    if profiles_a and profiles_b and not profiles_a & profiles_b:
        names = " and ".join(sorted(profiles_a | profiles_b))
        return "warning", f" when the profiles {names} are both on"
    return "error", ""


def service_bindings(service: object) -> list[tuple[str, str, str]]:
    """Returns the published ports of a service as one Compose file writes them: (port, protocol, host).

    It reads the short syntax, such as `127.0.0.1:8080:80/udp` or `[::1]:8080:80`,
    and the long syntax. A range, such as `9000-9001:9000-9001`, gives each of
    its first 1000 ports. A port that only names the container side is not published.
    """
    if not isinstance(service, dict) or not isinstance(service.get("ports"), list):
        return []
    bindings: list[tuple[str, str, str]] = []
    for port in service["ports"]:
        if isinstance(port, dict):
            if port.get("published") is not None:
                for published in _port_range(str(port["published"])):
                    bindings.append((published, str(port.get("protocol") or "tcp"), str(port.get("host_ip") or "")))
            continue
        text, _, protocol = str(port).partition("/")
        parts = _split_short_port(text.strip())
        if len(parts) not in (2, 3) or not parts[-2]:
            continue
        host = parts[0].strip("[]") if len(parts) == 3 else ""
        for published in _port_range(parts[-2]):
            bindings.append((published, protocol or "tcp", host))
    return bindings


def _split_short_port(text: str) -> list[str]:
    """Splits a short port, such as `[::1]:8443:443`, at its colons, keeping a bracketed address whole."""
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return []
        rest = text[end + 1 :]
        return [text[: end + 1], *rest.lstrip(":").split(":")] if rest.startswith(":") else []
    return text.split(":")


def _port_range(text: str) -> list[str]:
    """Returns the ports of a value such as `8080` or `9000-9001`, or the value when it is not a number."""
    first, _, last = text.partition("-")
    if first.isdigit() and last.isdigit() and int(first) <= int(last):
        return [str(port) for port in range(int(first), min(int(last), int(first) + 999) + 1)]
    return [text]


def hosts_overlap(first: str, second: str) -> bool:
    """Returns whether two host addresses of published ports can take the same port.

    An empty address means every address. `0.0.0.0` means every IPv4 address,
    and `::` every IPv6 address. A value that is not an address, such as a
    variable that Compose left as it is, overlaps only the same value.
    """
    first, second = first.strip("[]"), second.strip("[]")
    if not first or not second or first == second:
        return True
    try:
        address_a, address_b = ipaddress.ip_address(first), ipaddress.ip_address(second)
    except ValueError:
        return False
    if address_a.version != address_b.version:
        return False
    return address_a.is_unspecified or address_b.is_unspecified


def _limit_findings(model: dict, sources: list[tuple[str, str]], level: str) -> list[sarif.Finding]:
    """Finds each service of the resolved project that has no memory, CPU, or process limit.

    Compose puts `mem_limit`, `cpus`, and `pids_limit` on the service, and
    `deploy.resources.limits` holds `memory`, `cpus`, and `pids`. The resolved
    project has the override files applied, so a limit that one of them sets counts.
    """
    services = model.get("services")
    if not isinstance(services, dict):
        return []
    findings = []
    for name, service in sorted(services.items()):
        if not isinstance(service, dict):
            continue
        deploy = service.get("deploy") if isinstance(service.get("deploy"), dict) else {}
        resources = deploy.get("resources") if isinstance(deploy.get("resources"), dict) else {}
        limits = resources.get("limits") if isinstance(resources.get("limits"), dict) else {}
        missing = [
            label
            for label, own, nested in _LIMIT_KEYS
            if not _limited(service.get(own)) and not _limited(limits.get(nested))
        ]
        if not missing:
            continue
        # The base file, read first, defines the service, so a missing limit points there.
        uri, number = _locate_in_service(list(reversed(sources)), str(name), re.compile(r"(?!)"))
        findings.append(
            sarif.Finding(
                rule_id=RESOURCE_LIMIT_RULE,
                message=(
                    f"The service {name} has no {_join(missing)} limit, so one container can take what the host"
                    " has. Set `mem_limit`, `cpus`, and `pids_limit`, or `deploy.resources.limits`."
                ),
                uri=uri,
                start_line=number,
                level=level,
            )
        )
    return findings


def _limited(value: object) -> bool:
    """Returns whether a limit value sets a limit. Zero and -1 mean no limit."""
    if value is None or isinstance(value, bool):
        return False
    try:
        return float(str(value)) > 0
    except ValueError:
        return bool(str(value).strip())


def _join(words: list[str]) -> str:
    """Joins words as a list in a sentence, such as "memory, CPU, or process"."""
    if len(words) <= 2:
        return " or ".join(words)
    return ", ".join(words[:-1]) + f", or {words[-1]}"


def _pairs(bindings: list) -> Iterator[tuple]:
    """Yields each pair of bindings with the same published port and protocol."""
    for position, first in enumerate(bindings):
        for second in bindings[position + 1 :]:
            if first[1] == second[1] and first[2] == second[2]:
                yield first, second


def _locate_error(message: str, sources: list[tuple[str, str]]) -> tuple[str, int | None]:
    """Returns the file and the line of an error: the file it names, and its line or key."""
    conflict = _CONTAINER_NAME_CONFLICT.search(message)
    if conflict is not None:
        # The last `container_name:` with the value, where dclint reports the same issue.
        found = _locate_last_container_name(sources, conflict.group("value"))
        if found is not None:
            return found
    reference = _UNDEFINED_REFERENCE.search(message)
    if reference is not None:
        name = re.escape(reference.group("name"))
        return _locate_in_service(sources, reference.group("service"), re.compile(rf"(?<![\w-]){name}(?![\w-])"))
    named = _SCAN_PATH.search(message)
    candidates = sources
    if named is not None:
        candidates = [item for item in sources if item[0].endswith(named.group("path"))] or sources
    # A duplicate key names the line of the repeat before the line of the first.
    repeat = _REPEATED_KEY_LINE.search(message)
    line = [repeat.group(1)] if repeat else _LINE.findall(message)
    if line and candidates:
        return candidates[0][0], int(line[-1])
    path = _PATH_IN_ERROR.search(message)
    if path is not None:
        keys = [key for key in path.group(1).split(".")[1:] if key]
        for uri, text in candidates:
            number = _key_line(text, keys)
            if number is not None:
                return uri, number
    service = re.search(r'service "([^"]+)"', message)
    if service is not None:
        for uri, text in candidates:
            number = _key_line(text, [service.group(1)])
            if number is not None:
                return uri, number
    return (candidates[0][0], None) if candidates else ("", None)


def _key_line(text: str, keys: list[str]) -> int | None:
    """Returns the line of the deepest key of a path that the text holds, such as web, then environment."""
    best = None
    start = 0
    lines = text.splitlines()
    for key in keys:
        pattern = re.compile(rf"^\s*-?\s*[\"']?{re.escape(key)}[\"']?\s*:")
        for number in range(start, len(lines)):
            if pattern.match(lines[number]):
                best, start = number + 1, number + 1
                break
        else:
            break
    return best


_SERVICES_KEY = re.compile(r"^services\s*:\s*(#.*)?$")
_KEY = re.compile(r"^(?P<indent>\s*)[\"']?(?P<name>[^\"'#:\s][^\"'#:]*?)[\"']?\s*:(?:\s|$)")


def service_spans(text: str) -> dict[str, tuple[int, int, int]]:
    """Returns each service of a Compose file: its line, the line after its block, and its indent.

    Lines count from 1. Only the direct children of the top-level `services:` key
    count, so a key of the same name deeper in a service is not taken for it.
    """
    lines = text.splitlines()
    start = next((index for index, line in enumerate(lines) if _SERVICES_KEY.match(line)), None)
    if start is None:
        return {}
    spans: dict[str, tuple[int, int, int]] = {}
    child_indent: int | None = None
    current: str | None = None
    for index in range(start + 1, len(lines) + 1):
        line = lines[index] if index < len(lines) else ""
        body = line.strip()
        if index < len(lines) and (not body or body.startswith("#")):
            continue
        indent = len(line) - len(line.lstrip())
        if index == len(lines) or indent == 0:
            if current is not None:
                spans[current] = (spans[current][0], index + 1, spans[current][2])
            break
        if child_indent is None:
            child_indent = indent
        match = _KEY.match(line)
        if indent == child_indent and match is not None:
            if current is not None:
                spans[current] = (spans[current][0], index + 1, spans[current][2])
            current = match.group("name")
            spans.setdefault(current, (index + 1, len(lines) + 1, indent))
    return spans


def service_key_line(text: str, service: str, key: str | None = None) -> int | None:
    """Returns the line of a service, or of a key in its block, such as `ports`, in one Compose file."""
    span = service_spans(text).get(service)
    if span is None:
        return None
    first, end, indent = span
    if key is None:
        return first
    lines = text.splitlines()
    pattern = re.compile(rf"^\s*[\"']?{re.escape(key)}[\"']?\s*:")
    for number in range(first + 1, min(end, len(lines) + 1)):
        line = lines[number - 1]
        if len(line) - len(line.lstrip()) > indent and pattern.match(line):
            return number
    return None


def anchored_line(
    root: Path | None, uri: str, service: str, key: str | None, cache: dict[str, str]
) -> int | None:
    """Returns the line where each Compose tool reports an issue of a service, so their findings merge.

    A port issue is at the service's `ports:` key, a container name at its
    `container_name:` key, and a missing limit at the service. A tool's own line
    can differ, such as dclint's line for `ports: [...]` written on one line.
    """
    if root is None or not service:
        return None
    return service_key_line(read_text(root, uri, cache), service, key)


def _locate_in_service(
    sources: list[tuple[str, str]], service: str, wanted: re.Pattern[str]
) -> tuple[str, int | None]:
    """Returns the line in a service's block that matches a pattern, or the service's line."""
    fallback: tuple[str, int | None] | None = None
    for uri, text in sources:
        span = service_spans(text).get(service)
        if span is None:
            continue
        first, end, _ = span
        fallback = fallback or (uri, first)
        lines = text.splitlines()
        for number in range(first + 1, min(end, len(lines) + 1)):
            if wanted.search(lines[number - 1]):
                return uri, number
    if fallback is not None:
        return fallback
    return (sources[0][0], None) if sources else ("", None)


def _locate_port(sources: list[tuple[str, str]], service: str, published: str) -> tuple[str, int | None]:
    """Returns the `ports:` key of a service in the file that names a published port.

    dclint reports a port issue at that key, so the two findings merge. When no
    file names the port, such as a port from a range, the first `ports:` key counts.
    """
    number_pattern = re.compile(rf"(?<![\d.]){re.escape(published)}(?!\d)")
    for uri, text in sources:
        span = service_spans(text).get(service)
        if span is None:
            continue
        lines = text.splitlines()
        if any(number_pattern.search(lines[number - 1]) for number in range(span[0], min(span[1], len(lines) + 1))):
            line = service_key_line(text, service, "ports")
            if line is not None:
                return uri, line
    return _locate_in_service(sources, service, _PORTS_KEY)


def _locate_last_container_name(sources: list[tuple[str, str]], value: str) -> tuple[str, int | None] | None:
    """Returns the last `container_name:` line with a value, in the base file first, as dclint reports it."""
    pattern = re.compile(rf"^\s*container_name\s*:\s*[\"']?{re.escape(value)}[\"']?\s*(#.*)?$")
    for uri, text in reversed(sources):
        numbers = [number for number, line in enumerate(text.splitlines(), start=1) if pattern.match(line)]
        if numbers:
            return uri, numbers[-1]
    return None


def _locate_pattern(sources: list[tuple[str, str]], pattern: re.Pattern[str]) -> tuple[str, int | None]:
    """Returns the first file and line that match a pattern."""
    for uri, text in sources:
        for number, line in enumerate(text.splitlines(), start=1):
            if pattern.search(line):
                return uri, number
    return (sources[0][0], None) if sources else ("", None)


def read_text(root: Path, uri: str, cache: dict[str, str]) -> str:
    """Reads a Compose file of at most 2 MB once, or returns an empty string."""
    if uri not in cache:
        path = root / uri
        try:
            ok = path.is_file() and not path.is_symlink() and path.stat().st_size <= 2 * 1024 * 1024
            cache[uri] = path.read_text(encoding="utf-8", errors="replace") if ok else ""
        except OSError:
            cache[uri] = ""
    return cache[uri]

