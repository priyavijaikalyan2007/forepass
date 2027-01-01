# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 5d9ccf5d-69da-4395-8bf4-61415acfc9d0
# Created: 2026

# COMPONENT: ForePassCorpusInventory
# PURPOSE: Lists the rules that each tool enables, in ForePass's form, so the corpus report names each rule with no
#          case (#301).
# RELATES: [[ForePassFixtureCorpus]] [[ForePassBanditRunner]] [[ForePassEslintRunner]] [[ForePassRuffRunner]]
#          [[ForePassSuppressionComments]] [[ForePassCorpusTrufflehog]]
# FLOW: corpus run -> inventory(language, tool) -> the pinned image's own list, or ForePass's rule files
# SECURITY: Each image runs offline and read-only, as the user. Only TruffleHog gets a mount: the folder of draws,
#           read-only.

"""The rules that each tool enables.

A tool's own image lists its rules where it can, so the list follows the
pinned version: Bandit's `--help` names its tests, and ESLint prints the
resolved config of ForePass. Ruff runs the rules of `ruff.LOGIC_RULES`, and
Opengrep runs the rule files under `rules/opengrep`. ForePass's own finder of
suppressions has two rules, one for a comment and one for a file.

TruffleHog's binary cannot list its detectors, so a table derived from its
source lists them. The table counts only when its version is the pinned one,
and the image's own `--version` says so too. A tool with no inventory gives
None, and the report says so.
"""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from forepass.core import configuration, container, process, resources, safe_yaml, tool_lock
from forepass.runners import base, suppression_comments
from forepass.runners.code_security import dotnet, dotnet_sarif, ruff, ruff_json
from forepass.runners.secrets import detect_secrets_sarif, trufflehog
from forepass.tracks import corpus_gitleaks, corpus_trufflehog

# The Opengrep languages of each corpus folder.
_OPENGREP_LANGUAGES = {
    "python": {"python", "py"},
    "typescript": {"typescript", "ts", "javascript", "js"},
    "csharp": {"csharp", "c#"},
}
# Prints the default config of gitleaks from its binary: the text from the config's first line, which a NUL byte ends.
_GITLEAKS_CONFIG = f"sed -n '/^{corpus_gitleaks.CONFIG_START}$/,$p' /usr/bin/gitleaks | head -c 400000"
# Prints the secret type of each plugin that the image holds.
_DETECT_SECRETS_TYPES = (
    "import json\n"
    "from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class as types\n"
    "print(json.dumps(sorted(types())))\n"
)
_BANDIT_TEST = re.compile(r"^\s+(B\d{3})\s", re.MULTILINE)
_TIMEOUT = 120
# A scan of the draws: about a thousand small files.
_SCAN_TIMEOUT = 900
_SCAN_MOUNT = "/scan"
# The scans of one folder of draws, when TruffleHog reads fewer bytes than the folder holds. On macOS, a container can
# see a folder as empty for a moment when the host deleted it and made it again at the same path (#533). Each corpus
# run gives its draws new paths, and the count still proves that TruffleHog read each file.
_SCAN_TRIES = 5
# A project with no packages of its own, which builds with the network off, so its log describes each analyzer rule.
_DOTNET_STUB = (
    '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework>'
    "<OutputType>Library</OutputType></PropertyGroup></Project>\n"
)
_DOTNET_TIMEOUT = 600


class Inventory:
    """Lists and caches the rules of each tool, from the tools of one lock.

    Args:
        lock: The tools whose rules to list.
        command_runner: The subprocess boundary.
        runtime: The container runtime.
    """

    def __init__(self, lock: tool_lock.ToolLock, command_runner: process.CommandRunner, runtime: str,
                 trufflehog_table: Path | None = None) -> None:
        self._lock = lock
        self._runner = command_runner
        self._runtime = runtime
        self._cache: dict[tuple[str, str], frozenset[str] | None] = {}
        self._gitleaks: dict | None = None
        self._gitleaks_read = False
        self._trufflehog_path = trufflehog_table
        self._trufflehog: dict | None = None
        self._trufflehog_read = False

    def __call__(self, language: str, tool: str) -> frozenset[str] | None:
        """Returns the rules that a tool enables for a language folder, or None when no inventory lists them."""
        key = (language, tool)
        if key not in self._cache:
            if tool in ("bandit", "ruff") and language != "python":
                # A Python tool has no rule for another language's files.
                self._cache[key] = frozenset()
            elif tool == "bandit":
                self._cache[key] = self._bandit()
            elif tool == "eslint":
                self._cache[key] = self._eslint(language)
            elif tool == "dotnet":
                # The .NET analyzers read C# alone, in the build of a project.
                self._cache[key] = self._dotnet() if language == "csharp" else frozenset()
            elif tool == "ruff":
                self._cache[key] = frozenset(
                    [f"ruff.{code}" for code in ruff.LOGIC_RULES] + [ruff_json.UNSUPPORTED_SYNTAX_RULE])
            elif tool == "opengrep":
                self._cache[key] = opengrep_rules(language)
            elif tool == "gitleaks":
                config = self.gitleaks_config()
                self._cache[key] = None if config is None else corpus_gitleaks.rule_ids(config)
            elif tool == "detect-secrets":
                self._cache[key] = self._detect_secrets()
            elif tool == "trufflehog":
                table = self.trufflehog_table()
                self._cache[key] = None if table is None else corpus_trufflehog.rule_ids(table)
            elif tool == suppression_comments.TOOL_ID:
                # ForePass's own finder reads each file of each language, for a comment or a file that hides findings.
                self._cache[key] = frozenset({suppression_comments.RULE_ID, suppression_comments.FILE_RULE_ID})
            else:
                self._cache[key] = None
        return self._cache[key]

    def _image_output(self, tool: str, command: list[str], entrypoint: str | None = None) -> str:
        locked = self._lock.get(tool)
        argv = container.build_run_command(
            runtime=self._runtime, image=locked.source or locked.digest, command=command,
            network=container.NETWORK_NONE, entrypoint=entrypoint,
        )
        result = self._runner.run(argv, timeout=_TIMEOUT)
        return result.stdout if result.exit_code == 0 else ""

    def _bandit(self) -> frozenset[str] | None:
        """Returns Bandit's tests, from the `--help` of its image."""
        tests = _BANDIT_TEST.findall(self._image_output("bandit", ["--help"], entrypoint="bandit"))
        return frozenset(f"bandit.{test}" for test in tests) or None

    def gitleaks_config(self) -> dict | None:
        """Returns the default config that the pinned gitleaks compiles into its binary, or None when it cannot."""
        if not self._gitleaks_read:
            self._gitleaks_read = True
            text = self._image_output("gitleaks", ["-c", _GITLEAKS_CONFIG], entrypoint="sh")
            self._gitleaks = corpus_gitleaks.read_config(text)
        return self._gitleaks

    def trufflehog_table(self) -> dict | None:
        """Returns the table of TruffleHog's detectors, or None when it is missing or lists another version."""
        if not self._trufflehog_read:
            self._trufflehog_read = True
            table = None if self._trufflehog_path is None else corpus_trufflehog.read_table(self._trufflehog_path)
            version = self._lock.get("trufflehog").version
            reported = self._image_output("trufflehog", ["--version"]) if table is not None else ""
            # The image prints its version as "trufflehog 3.100.1".
            if table is not None and table.get("version") == version and reported.split() == ["trufflehog", version]:
                self._trufflehog = table
        return self._trufflehog

    def trufflehog_findings(self, folder: Path, files: dict[str, str]) -> list[corpus_trufflehog.Finding] | None:
        """Writes the files into an empty folder, scans it with the pinned TruffleHog, and returns its findings.

        The scan runs offline, with no verification, and keeps the findings that TruffleHog's word lists would drop,
        as ForePass's own run of TruffleHog does with its default settings.

        Returns:
            The name of the detector, the file, and the line of each finding, or None when the scan failed.
        """
        folder.mkdir(parents=True, exist_ok=False)
        for name, text in files.items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        locked = self._lock.get("trufflehog")
        argv = container.build_run_command(
            runtime=self._runtime, image=locked.source or locked.digest,
            command=["filesystem", _SCAN_MOUNT, "--json", "--no-update", "--no-verification",
                     trufflehog.KEEP_FILTERED_RESULTS],
            mounts=[container.Mount(source=folder.resolve(), target=_SCAN_MOUNT, read_only=True)],
            network=container.NETWORK_NONE,
        )
        written = sum(len(text.encode("utf-8")) for text in files.values())
        for _ in range(_SCAN_TRIES):
            result = self._runner.run(argv, timeout=_SCAN_TIMEOUT)
            if result.exit_code != 0:
                return None
            scanned = scanned_bytes(result.stderr)
            if scanned is None or scanned >= written:
                return read_trufflehog_findings(result.stdout)
        return None

    def _dotnet(self) -> frozenset[str] | None:
        """Returns the rules that the .NET build reports and ForePass reports, from the log of a stub project's build.

        The build runs as the .NET runner's does under the grant "offline", with the network off throughout. The
        image's table of each rule's default severity drops a rule that is Hidden by default (#540).
        """
        try:
            defaults = dotnet_sarif.read_rule_defaults(
                self._image_output("dotnet", [dotnet.RULE_DEFAULTS], entrypoint="cat"))
        except base.UnreadableOutput:
            return None
        locked = self._lock.get("dotnet")
        with tempfile.TemporaryDirectory(prefix="forepass-dotnet-") as name:
            work = Path(name)
            for folder in ("src", "out", "nuget"):
                (work / folder).mkdir()
            (work / "src" / "Stub.csproj").write_text(_DOTNET_STUB, encoding="utf-8")
            (work / "src" / "Stub.cs").write_text("namespace Stub;\n", encoding="utf-8")
            project = f"{dotnet.WORK_MOUNT}/src/Stub.csproj"
            for command in (["restore", project, *dotnet.SCAN_ARGS],
                            [*dotnet.BUILD_COMMAND, project, *dotnet.SCAN_ARGS]):
                argv = container.build_run_command(
                    runtime=self._runtime, image=locked.source or locked.digest, command=command,
                    mounts=[container.Mount(source=work.resolve(), target=dotnet.WORK_MOUNT, read_only=False)],
                    network=container.NETWORK_NONE, workdir=f"{dotnet.WORK_MOUNT}/src", env=dotnet.BUILD_ENV,
                )
                if self._runner.run(argv, timeout=_DOTNET_TIMEOUT).exit_code != 0:
                    return None
            logs = [path for path, _ in dotnet_sarif.logs_with_projects(work / "out", None)]
            if len(logs) != 1:
                return None
            try:
                return dotnet_sarif.enabled_rules(logs[0].read_text(encoding="utf-8"), defaults) | {
                    "dotnet.analyzer-disabled", "dotnet.analyzer-failed", "dotnet.generated-code"}
            except base.UnreadableOutput:
                return None

    def _detect_secrets(self) -> frozenset[str] | None:
        """Returns the rule of each plugin of detect-secrets, from the secret types of its image.

        A scan with no baseline enables each plugin, and ForePass names a rule by the slug of its secret type.
        """
        text = self._image_output("detect-secrets", ["-c", _DETECT_SECRETS_TYPES], entrypoint="python")
        try:
            types = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(types, list) or not types:
            return None
        return frozenset(detect_secrets_sarif.rule_id(str(name)) for name in types)

    def _eslint(self, language: str) -> frozenset[str] | None:
        """Returns each rule that ESLint's resolved config turns to warn or error, for a file of the language."""
        if language != "typescript":
            # ESLint reads JavaScript and TypeScript only, and the TypeScript folder holds both.
            return frozenset()
        enabled: set[str] = set()
        for suffix in ("ts", "js"):
            enabled |= self._eslint_file(suffix)
        return frozenset(enabled) or None

    def _eslint_file(self, suffix: str) -> set[str]:
        """Returns the rules that ESLint's resolved config turns to warn or error for a file with the suffix."""
        text = self._image_output("eslint", ["-c", "/forepass/eslint.config.mjs", "--print-config",
                                             f"/forepass/corpus.{suffix}"])
        try:
            rules = json.loads(text).get("rules", {})
        except (json.JSONDecodeError, AttributeError):
            return set()
        return {name for name, value in rules.items()
                if (value[0] if isinstance(value, list) and value else value) not in (0, "off")}


def opengrep_rules(language: str, folder: Path | None = None) -> frozenset[str] | None:
    """Returns the identifier of each Opengrep rule of ForePass's rule files that runs on the language."""
    names = _OPENGREP_LANGUAGES.get(language)
    if names is None:
        return None
    root = folder or resources.root() / "rules" / "opengrep"
    found = set()
    for path in sorted([*root.rglob("*.yaml"), *root.rglob("*.yml")]):
        document = safe_yaml.load(path.read_text(encoding="utf-8"))
        rules = document.get("rules", []) if isinstance(document, dict) else []
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict):
                continue
            languages = {str(item).lower() for item in rule.get("languages", []) or []}
            if languages & names and isinstance(rule.get("id"), str):
                found.add(rule["id"])
    return frozenset(found)


def scanned_bytes(stderr: str) -> int | None:
    """Returns the bytes that TruffleHog's last "finished scanning" log line counts, or None when none counts them."""
    count = None
    for line in stderr.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict) or record.get("msg") != "finished scanning":
            continue
        if isinstance(record.get("bytes"), int):
            count = record["bytes"]
    return count


def read_trufflehog_findings(stdout: str) -> list[corpus_trufflehog.Finding]:
    """Returns the detector's name, the file under the scanned folder, and the line of each finding of a JSON scan."""
    found = []
    for line in stdout.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue  # TruffleHog writes its log lines to the same stream.
        source = (((record.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}) \
            if isinstance(record, dict) else {}
        if "DetectorName" not in record or "file" not in source:
            continue
        path = str(source["file"]).removeprefix(_SCAN_MOUNT).lstrip("/")
        found.append((str(record["DetectorName"]), path, int(source.get("line") or 0)))
    return found


def for_lock(lock: tool_lock.ToolLock, command_runner: process.CommandRunner,
             trufflehog_table: Path | None = None) -> Inventory:
    """Returns the inventory of a lock, with the container runtime of the global settings."""
    runtime = configuration.Configuration(raw={}).container_runtime()
    return Inventory(lock, command_runner, runtime, trufflehog_table)
