# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 00f4ae80-f44c-4010-835d-b4c654f40eb5
# Created: 2026

# COMPONENT: ForePassDotnetRunner
# PURPOSE: Runs the .NET analyzers against a C# target in a build and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassDotnetConverter]] [[ForePassDotnetSuppressions]]
# FLOW: code track -> DotnetRunner.run -> copy -> restore -> build -> ErrorLog SARIF -> converter -> SARIF
# SECURITY: The target stays read-only. The runner copies it to a scratch, restores with the network once, then
#           builds offline. Under the grant "offline", the restore runs offline too.

"""The .NET code-security runner.

The .NET analyzers do not scan files from the outside. They run inside the
target's own build, so the runner builds the target and reads the diagnostics
the compiler emits through its SARIF ErrorLog. This runner is unlike the others
for three reasons.

First, a build writes to the tree, so the runner copies the target to a writable
scratch and builds the copy. The target itself stays read-only and unchanged.

Second, a build runs the target's own code, and a restore needs the network to
fetch the target's own packages. The per-target configuration grants both, and
the default is to skip. The grant "restore" restores with the network once. The
grant "offline" restores with the network off, so it finds only the packages in
the image. Either way, the build then runs with the network off.

Third, the analyzers run inside the build, so a target can disable a rule. The
runner reports anything it finds disabled or suppressed, through a static read
of the target configuration, so the report shows every suppression.

A target that is not a .NET project, or that cannot build on the Linux SDK, such
as a .NET Framework target, is skipped with a clear reason.
"""

import os
import posixpath
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.runners import base, exclusions
from forepass.runners.code_security import dotnet_sarif, dotnet_suppressions
from forepass.runners.scan_scope import ScanScope


# Directory names a copy and a discovery skip.
_SKIP_DIRS = frozenset(exclusions.DEFAULT_EXCLUDE_DIRS) | {".forepass"}

# The project and solution suffixes the runner can build.
_SOLUTION_SUFFIX = ".sln"
_PROJECT_SUFFIXES = (".csproj", ".vbproj", ".fsproj")


# The writable mount of a build: the copy under src, the SARIF logs under out, and the package cache under nuget.
WORK_MOUNT = "/work"
# The MSBuild switches of each restore and build, from the image's response file (#542). MSBuild refuses
# -noAutoResponse inside a response file, so it comes first, and it stops MSBuild from reading a Directory.Build.rsp
# of the target.
SCAN_ARGS = ("-noAutoResponse", "@/forepass/scan.rsp")
# The image's table of each analyzer rule's default severity, which the image build writes (#540).
RULE_DEFAULTS = "/forepass/rule-defaults.tsv"
# The log of the image's own stub build, which shows each rule that ForePass's configuration reports (#541).
BASELINE = "/forepass/baseline.sarif"
# The build of each target. A compile always runs, even when the target holds build output that looks current.
BUILD_COMMAND = ("build", "--no-restore", "--no-incremental")
# The switches of each restore and build of a file-based program, a C# file that `dotnet run app.cs` runs with no
# project (#548). The SDK refuses -noAutoResponse for such a file, and it reads no Directory.Build.rsp for one. Its
# virtual project sets PublishAot, which adds the AOT compiler's package to the restore. The scan builds and never
# publishes, and ForePass reports no rule of the AOT analyzers, so the switch turns it off in both network modes.
PROGRAM_ARGS = ("-p:PublishAot=false", "@/forepass/scan.rsp")
# The most of a C# file that the search for a file-based program reads: its directives come before any code.
_PROGRAM_HEAD_BYTES = 65536
# A directive of a file-based program, such as "#:package" or "#:include", and the "#!" line that starts one.
_PROGRAM_DIRECTIVE = re.compile(r"#:[A-Za-z]")
# The environment the build toolchain needs. The user is not in the image's
# passwd file and the root filesystem is read-only, so the home directory,
# the package cache, and the tool home all point at the writable work mount.
BUILD_ENV = {
    "HOME": WORK_MOUNT,
    "DOTNET_CLI_HOME": WORK_MOUNT,
    "NUGET_PACKAGES": f"{WORK_MOUNT}/nuget",
    "NUGET_FALLBACK_PACKAGES": "/forepass/fallback",
    "DOTNET_NOLOGO": "1",
    "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
    "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
    "MSBUILDDISABLENODEREUSE": "1",
}


class DotnetRunner:
    """Runs the .NET analyzers for the code-security concern, from a self-built image."""

    _TOOL_ID = "dotnet"
    _WORK_TARGET = WORK_MOUNT
    _SRC_TARGET = f"{WORK_MOUNT}/src"
    _INFO_URI = "https://learn.microsoft.com/dotnet/fundamentals/code-analysis/overview"
    _BUILD_HINT = "Build it with containers/dotnet/build.sh."
    _TIMEOUT_SECONDS = 3600.0

    _ENV = BUILD_ENV

    def __init__(
        self,
        lock: tool_lock.ToolLock,
        config: Configuration,
        command_runner: process.CommandRunner,
    ) -> None:
        self._lock = lock
        self._config = config
        self._command_runner = command_runner

    @property
    def name(self) -> str:
        """Returns the unique runner name, which is the tool identifier."""
        return self._TOOL_ID

    @property
    def tool_id(self) -> str:
        """Returns the pinned tool identifier."""
        return self._TOOL_ID

    def run(self, context: base.RunnerContext) -> base.RunnerResult:
        """Runs the .NET analyzers against the target and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"The .NET runner is not pinned in tools.lock: {error}")

        target = context.target_path.resolve()
        build_targets = _discover_targets(target, context.scope)
        try:
            programs, shadowed = _file_programs(target, context.scope, self._config.dotnet_file_programs())
        except ForePassError as error:
            return self._failed(str(error))
        if not build_targets and not programs and not shadowed:
            return base.no_input(self._skipped(
                "The target has no .NET project, solution, or file-based program, so the .NET runner did not run."
            ))

        mode = self._config.network_mode(self._TOOL_ID)
        if not mode:
            return base.optional(self._skipped(
                "The .NET runner builds the target's own code and restores its packages from the network, so it is "
                "off by default. Grant it in the per-target forepass.toml with network = { dotnet = \"restore\" }, "
                "or with network = { dotnet = \"offline\" } to build with the network off."
            ), declined=self._config.network_declined(self._TOOL_ID))

        workdir = context.layout.run_dir / "scratch" / "dotnet"
        output_root = context.layout.output_root
        try:
            honor = base.honors_tool_comments(context)
            check_generated = self._config.dotnet_generated_code() == "check"
            return self._scan(locked, target, build_targets, workdir, output_root, honor_in_source=honor,
                              online=mode == _ONLINE_MODE, check_generated=check_generated,
                              projects=_scan_files(target, context.scope)[1], programs=programs,
                              shadowed=shadowed)
        finally:
            # Remove this runner's folder, then the scratch folder when it is empty, so an empty scratch is not
            # left in the run history. Another stage, such as the Java build, can still be using the scratch
            # folder. The copy can hold target source, so a leftover is both clutter and a leak.
            shutil.rmtree(workdir, ignore_errors=True)
            try:
                workdir.parent.rmdir()
            except OSError:
                pass

    def _scan(
        self,
        locked: tool_lock.LockedTool,
        target: Path,
        build_targets: list[str],
        workdir: Path,
        output_root: Path,
        *,
        honor_in_source: bool = True,
        online: bool = True,
        check_generated: bool = True,
        projects: list[str] | None = None,
        programs: list[str] | None = None,
        shadowed: list[str] | None = None,
    ) -> base.RunnerResult:
        """Copies the target, restores and builds it, and converts the SARIF.

        Without `online`, the restore runs with the network off too, so it finds only the packages in the image.
        With `check_generated`, the copy's .editorconfig files say that no file is generated, so the analyzers that
        skip generated code check each file (#541). Each of `projects` that writes no log is named as not checked.
        Each of `programs` builds on its own after the projects, and each of `shadowed` is named as not checked (#548).
        """
        programs = programs or []
        out_dir = workdir / "out"
        if not self._prepare_scratch(target, workdir, output_root, check_generated=check_generated,
                                     projects=projects or []):
            return self._skipped(
                "The .NET runner could not copy the target to a writable scratch, so it did not run."
            )
        image = locked.source or locked.digest

        failed_targets: list[str] = []
        # The codes of the errors that failed a restore or a build, such as CS0101 or MSB3644.
        error_codes: set[str] = set()
        # The projects whose offline restore needed a package from the network.
        offline_targets: list[str] = []
        try:
            baseline = self._baseline(image)
            if isinstance(baseline, base.RunnerResult):
                return baseline
            dropped = dotnet_sarif.dropped_rules(baseline.defaults, taste=self._config.taste_rules(),
                                                 hidden=self._config.hidden_rules())
            for relative in build_targets:
                container_path = f"{self._SRC_TARGET}/{relative}"
                restore = self._invoke(image, workdir, ["restore", container_path, *SCAN_ARGS],
                                       network=None if online else container.NETWORK_NONE)
                image_skip = self._image_skip(restore)
                if image_skip is not None:
                    return image_skip
                if restore.exit_code != 0:
                    failed_targets.append(relative)
                    error_codes.update(_error_codes(restore.stdout))
                    if not online and _NO_SOURCE in restore.stdout:
                        offline_targets.append(relative)
                    continue
                build = self._invoke(
                    image,
                    workdir,
                    [*BUILD_COMMAND, container_path, *SCAN_ARGS],
                    network=container.NETWORK_NONE,
                )
                image_skip = self._image_skip(build)
                if image_skip is not None:
                    return image_skip
                if build.exit_code != 0:
                    failed_targets.append(relative)
                    error_codes.update(_error_codes(build.stdout))
            for relative in programs:
                # A file-based program builds through the SDK's virtual project, which writes its log to the folder
                # <program>.csproj, as a project's log goes to the folder that names its project file (#548).
                container_path = f"{self._SRC_TARGET}/{relative}"
                restore = self._invoke(image, workdir, ["restore", container_path, *PROGRAM_ARGS],
                                       network=None if online else container.NETWORK_NONE)
                image_skip = self._image_skip(restore)
                if image_skip is not None:
                    return image_skip
                if restore.exit_code != 0:
                    failed_targets.append(relative)
                    error_codes.update(_error_codes(restore.stdout))
                    if not online and _NO_SOURCE in restore.stdout:
                        offline_targets.append(relative)
                    continue
                build = self._invoke(image, workdir, [*BUILD_COMMAND, container_path, *PROGRAM_ARGS],
                                     network=container.NETWORK_NONE)
                image_skip = self._image_skip(build)
                if image_skip is not None:
                    return image_skip
                if build.exit_code != 0:
                    failed_targets.append(relative)
                    error_codes.update(_error_codes(build.stdout))
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        unreadable: list[str] = []
        logs = [path for path, _ in dotnet_sarif.logs_with_projects(out_dir, None)] if out_dir.is_dir() else []
        findings = dotnet_sarif.to_findings_from_dir(
            out_dir,
            mount_prefix=self._SRC_TARGET,
            honor_in_source=honor_in_source,
            source_root=target,
            note_categories=self._config.note_categories(),
            unreadable=unreadable,
            floors=baseline.floors,
            dropped=dropped,
        )
        static_notes = dotnet_suppressions.disabled_notes(target)
        check = _check_logs(out_dir, target, baseline, static_notes)
        # A note that a target hid a rule whose findings the settings drop names no lost finding (#546).
        hidden_notes = [note for note in static_notes + check.notes
                        if (note.fingerprint_key or "").split(":", 1)[0] not in dropped]
        findings += hidden_notes + dotnet_suppressions.generated_notes(target, check_generated)

        built = len(build_targets) + len(programs)
        if not findings and failed_targets and len(offline_targets) == built:
            # The user's grant keeps the network off, and each project needs a package from it.
            return base.optional(self._skipped(
                "Each .NET project needs packages from the network, and the grant \"offline\" keeps the network off, "
                'so the .NET runner could not analyze the target. Grant network = { dotnet = "restore" } to check it.'
            ))
        if not findings and failed_targets:
            return self._skipped(
                f"The .NET build did not complete, so the .NET runner could not analyze the target."
                f"{_errors_note(error_codes)}"
            )
        if len(unreadable) == len(logs) and len(failed_targets) < built:
            # Each project that builds writes a SARIF log, so none that ForePass can read means no check (#503).
            return base.unreadable(self._TOOL_ID, "The .NET build",
                                   base.UnreadableOutput("It wrote no SARIF log that ForePass can read."))
        message = f"The .NET runner reported {len(findings)} finding(s).{_failed_note(failed_targets)}"
        if failed_targets:
            message += _errors_note(error_codes)
        if offline_targets:
            message += (
                f" {len(offline_targets)} project(s) need packages from the network, and the grant \"offline\" keeps"
                ' the network off. Grant network = { dotnet = "restore" } to check them.'
            )
        # A project that did not build was not checked, so its earlier findings are not fixed (#503).
        unchecked = {_folder_of(relative) for relative in failed_targets}
        if check.not_run:
            # A project can keep the analyzers out of its build, such as with TreatAsLocalProperty (#541).
            message += (f" The analyzers did not run in full in {len(check.not_run)} project(s), so this scan did not"
                        f" check them: {', '.join(check.not_run[:5])}.")
            unchecked |= {_folder_of(project) for project in check.not_run}
        if check.failed:
            # A project where an analyzer failed was not checked in full, so its earlier findings are not fixed (#549).
            message += (f" An analyzer or a source generator failed in {len(check.failed)} project(s), so this scan"
                        f" did not check them in full: {', '.join(check.failed[:5])}.")
            unchecked |= {_folder_of(project) for project in check.failed}
        if shadowed:
            # A program beside a project file of the same name, such as app.cs beside app.cs.csproj, would share
            # that project's folder of logs, so it is not built (#548).
            message += (f" {len(shadowed)} file-based program(s) sit beside a project file of the same name, so this"
                        f" scan did not check them: {', '.join(shadowed[:5])}.")
            unchecked |= {_folder_of(program) for program in shadowed}
        no_log = [project for project in [*(projects or []), *programs] if project not in check.logged
                  and not any(_under(project, folder) for folder in unchecked)]
        if no_log:
            # A project outside each solution, an F# project, or a project that moved its log wrote none (#541).
            message += (f" {len(no_log)} project(s) wrote no SARIF log, so the analyzers did not check them:"
                        f" {', '.join(no_log[:5])}.")
            unchecked |= {_folder_of(project) for project in no_log}
        if unreadable:
            # A log's folder names its project, so only that project was not checked (#542). A log that names no
            # project of the target leaves ForePass unable to tell which code it held.
            projects = [dotnet_sarif.project_of_log(relative, target) for relative in unreadable]
            message += f" {len(unreadable)} SARIF log(s) did not parse, so the code they cover was not checked."
            unchecked |= {"/"} if None in projects else {_folder_of(project) for project in projects if project}
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message,
                                 unchecked_paths=frozenset(unchecked))

    def _prepare_scratch(self, target: Path, workdir: Path, output_root: Path, *, check_generated: bool = True,
                         projects: list[str] | None = None) -> bool:
        """Copies the target to a writable scratch and makes the build folders.

        Returns False when the copy cannot complete, such as an unreadable file,
        so the runner skips instead of crashing the whole track.
        """
        src = workdir / "src"
        workdir.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copytree(target, src, ignore=exclusions.build_copy_ignore(output_root), symlinks=True)
        except (shutil.Error, OSError):
            return False
        (workdir / "out").mkdir(parents=True, exist_ok=True)
        (workdir / "nuget").mkdir(parents=True, exist_ok=True)
        # A global.json in the copy would pin an SDK the image may not carry, so
        # the build would fail. The copy is scratch, so removing it is safe.
        global_json = src / "global.json"
        if global_json.is_file():
            global_json.unlink()
        if check_generated:
            try:
                _override_generated_markers(src, projects or [])
            except OSError:
                return False
        return True

    def _baseline(self, image: str) -> "_Baseline | base.RunnerResult":
        """Returns each rule that ForePass's configuration reports, with its level, from the image's baseline (#541).

        Returns a result instead when the image is missing or holds no readable baseline.
        """
        texts: list[str] = []
        for path in (RULE_DEFAULTS, BASELINE):
            argv = container.build_run_command(runtime=self._config.container_runtime(), image=image, command=[path],
                                               network=container.NETWORK_NONE, entrypoint="cat")
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
            image_skip = self._image_skip(result)
            if image_skip is not None:
                return image_skip
            if result.exit_code != 0:
                return self._failed(f"The .NET image holds no {path}, so it is out of date. {self._BUILD_HINT}")
            texts.append(result.stdout)
        try:
            defaults = dotnet_sarif.read_rule_defaults(texts[0])
            levels = dotnet_sarif.reported_levels(texts[1], defaults)
        except base.UnreadableOutput as error:
            return base.unreadable(self._TOOL_ID, "The .NET image's baseline", error)
        if not levels:
            return self._failed(f"The .NET image's baseline reports no rule, so it is out of date. {self._BUILD_HINT}")
        return _Baseline(levels=levels, defaults=defaults)

    def _invoke(
        self,
        image: str,
        workdir: Path,
        command: list[str],
        *,
        network: str | None,
    ) -> process.CommandResult:
        """Runs one hardened container command against the scratch mount."""
        mount = container.Mount(source=workdir, target=self._WORK_TARGET, read_only=False)
        argv = container.build_run_command(
            runtime=self._config.container_runtime(),
            image=image,
            command=command,
            mounts=[mount],
            network=network,
            workdir=self._SRC_TARGET,
            env=self._ENV,
        )
        return self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)

    def _image_skip(self, result: process.CommandResult) -> base.RunnerResult | None:
        """Returns a skip result when the runtime says the image is not built."""
        if result.exit_code != 0 and _image_is_missing(result.stderr):
            return self._skipped(f"The .NET image is not built. {self._BUILD_HINT}")
        return None

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


# The grant that lets the restore open the network. The grant "offline" consents to the build only (#537).
_ONLINE_MODE = "restore"
# NuGet's code for a package source that it cannot reach. An offline restore of an outside package prints it on
# standard output.
_NO_SOURCE = "NU1301"


def _discover_targets(root: Path, scope: ScanScope | None = None) -> list[str]:
    """Returns the build targets under a root, as paths relative to it.

    A solution builds every project it holds, so when a solution is present the
    runner builds the solutions. Otherwise it builds each project file. Build
    output, vendored directories, and paths out of the scan scope are skipped.
    The copy keeps every file, because a build can need an ignored file.
    """
    solutions, projects = _scan_files(root, scope)
    return solutions if solutions else projects


def _scan_files(root: Path, scope: ScanScope | None = None) -> tuple[list[str], list[str]]:
    """Returns the solution files and the project files under a root, in scope and outside build output."""
    solutions: list[str] = []
    projects: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in _SKIP_DIRS]
        base = Path(dirpath)
        for name in filenames:
            suffix = Path(name).suffix.lower()
            relative = (base / name).relative_to(root).as_posix()
            if scope is not None and scope.excludes(relative):
                continue
            if suffix == _SOLUTION_SUFFIX:
                solutions.append(relative)
            elif suffix in _PROJECT_SUFFIXES:
                projects.append(relative)
    return sorted(solutions), sorted(projects)


def _file_programs(root: Path, scope: ScanScope | None, named: tuple[str, ...]) -> tuple[list[str], list[str]]:
    """Returns the file-based programs under a root, and the ones beside a project file of the same name (#548).

    A file-based program is a C# file that `dotnet run app.cs` builds with no project. It is one with a #! line, or
    a #: directive before its first line of code, such as "#:package" or "#:include". The setting
    `dotnet_file_programs` names a program with neither. A program beside app.cs.csproj is returned apart, since its
    log would share that project's folder.

    Raises:
        ForePassError: If the setting names a file that the target does not hold.
    """
    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in _SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            relative = path.relative_to(root).as_posix()
            if name.lower().endswith(".cs") and not path.is_symlink() and path.is_file() \
                    and not (scope is not None and scope.excludes(relative)) and _is_program(path):
                found.add(relative)
    for relative in named:
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise ForePassError(f"The setting dotnet_file_programs names {relative}, which is no file of the target.")
        found.add(relative)
    shadowed = sorted(relative for relative in found if (root / f"{relative}.csproj").exists())
    return sorted(found - set(shadowed)), shadowed


def _is_program(path: Path) -> bool:
    """Returns whether a C# file starts with a #! line, or has a #: directive before its first line of code."""
    try:
        with path.open("rb") as stream:
            head = stream.read(_PROGRAM_HEAD_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return False
    head = head.removeprefix("\ufeff")
    if head.startswith("#!"):
        return True
    in_block = False
    for line in head.splitlines():
        text = line.strip()
        if in_block:
            in_block = "*/" not in text
            continue
        if not text or text.startswith("//"):
            continue
        if text.startswith("/*"):
            in_block = "*/" not in text[2:]
            continue
        return bool(_PROGRAM_DIRECTIVE.match(text))
    return False


def _under(relative: str, folder: str) -> bool:
    """Returns whether a target-relative path is in an unchecked folder, such as "Lib/", or "/" for the root."""
    return folder == "/" or relative.startswith(folder)


# The section that each .editorconfig of the copy ends with, when the setting dotnet_generated_code is "check". A
# later section wins, and the nearest .editorconfig wins, so no marker of a name, a header, or a target's own
# .editorconfig makes a file generated (#541). A global config cannot hold a section with a wildcard.
_CHECK_GENERATED = (
    "\n\n# ForePass: check code that a marker calls generated (#541).\n[*.{cs,vb}]\ngenerated_code = false\n"
)
# The section that the .editorconfig of each project's folder also ends with. A source generator writes its output
# under the project's own obj, where the copy holds no file of the target, so that output stays generated. A section
# relative to the project's folder leaves a folder named obj deeper in the project, which can hold code, checked.
_PROJECT_OUTPUT = "\n# ForePass: a source generator writes the code under obj.\n[obj/**]\ngenerated_code = true\n"


def _override_generated_markers(src: Path, projects: list[str]) -> None:
    """Ends each .editorconfig of the copy with a section that marks no file generated, and makes the missing ones.

    The root of the copy and the folder of each project get an .editorconfig when they have none. A project's folder
    also keeps its own obj generated.

    Raises:
        OSError: If a file of the copy cannot be written.
    """
    folders = {src} | {(src / project).parent for project in projects}
    for dirpath, _, filenames in os.walk(src):
        if ".editorconfig" in filenames:
            folders.add(Path(dirpath))
    project_folders = {(src / project).parent for project in projects}
    for folder in sorted(folders):
        path = folder / ".editorconfig"
        text = _CHECK_GENERATED + (_PROJECT_OUTPUT if folder in project_folders else "")
        if path.is_symlink():
            # A link in the copy can point outside the scratch, and ForePass never writes there.
            path.unlink()
        with path.open("a", encoding="utf-8") as stream:
            stream.write(text)


@dataclass(frozen=True)
class _Baseline:
    """The image's own view of its rules (#541).

    Attributes:
        levels: Each rule that ForePass's configuration reports, with its level.
        defaults: Each rule's default severity, from the image's table.
    """

    levels: dict[str, str]
    defaults: dict[str, frozenset[tuple[str, bool]]]

    @property
    def floors(self) -> dict[str, str]:
        """Returns the lowest level of each rule's findings, with the compiler's logic warnings, which have no
        descriptor."""
        return {**{rule: "warning" for rule in categories.DOTNET_LOGIC_RULES if rule.startswith("CS")}, **self.levels}


@dataclass(frozen=True)
class _LogCheck:
    """What the logs of a build show beyond their findings (#541).

    Attributes:
        notes: One note for each rule that a project's configuration hid, which no static note already names.
        not_run: Each project whose log lacks a rule that the baseline reports, so its analyzers did not run in full.
        logged: Each project that wrote a log.
        failed: Each project where an analyzer threw an exception, so its findings can be missing (#549).
    """

    notes: list[sarif.Finding]
    not_run: list[str]
    logged: frozenset[str]
    failed: list[str] = field(default_factory=list)


def _check_logs(out_dir: Path, target: Path, baseline: _Baseline,
                static_notes: list[sarif.Finding]) -> _LogCheck:
    """Compares each project's log with the image's baseline.

    A log that lacks a rule of the baseline comes from a build whose analyzers did not run in full. Roslynator reads
    only C#, so a Visual Basic project needs only the baseline's Security Code Scan rules and some CA rule. A rule of
    the baseline that the project's build reports at a lower level, or not at all, was lowered or hidden by the
    build's configuration. So was a rule that the log marks as hidden by an "external" source, such as by a warning
    level of 0. The log shows no trace of a compiler warning that the build hid, so the build's record of the
    compiler's inputs beside the log names those.
    """
    notes: dict[tuple[str, str], sarif.Finding] = {}
    not_run: set[str] = set()
    logged: set[str] = set()
    failed: set[str] = set()
    read = _build_file_reader(out_dir.parent)
    for path, project in dotnet_sarif.logs_with_projects(out_dir, target) if out_dir.is_dir() else []:
        if project is None:
            continue
        logged.add(project)
        try:
            text = path.read_text(encoding="utf-8")
            evidence = dotnet_sarif.log_evidence(text)
            levels = dotnet_sarif.reported_levels(text, baseline.defaults, known_only=True)
            failures = dotnet_sarif.analyzer_failures(text)
            warned = dotnet_sarif.tool_failure_gaps(text)
        except (OSError, UnicodeDecodeError, base.UnreadableOutput):
            # The converter already names an unreadable log as not checked.
            continue
        for failure in failures:
            # An analyzer that threw stops for a symbol or the whole project, so its findings can be missing (#549).
            # Only an analyzer with a rule that ForePass reports loses a finding of the scan, per decision D50 (#550).
            own = _reports_a_rule(failure)
            notes[(f"AD0001:{failure.analyzer}", project)] = _failure_note(failure, project, own=own)
            if own:
                failed.add(project)
        if warned:
            # The compiler's own warning already reports a tool that did not run, so it needs no note. It names no
            # rules, so a generator or an assembly of the image leaves the project not checked in full (#550).
            failed.add(project)
        if project.endswith((".csproj", ".cs")):
            missing = set(baseline.levels) - evidence.descriptors
        else:
            missing = {rule for rule in baseline.levels if rule.startswith("SCS")} - evidence.descriptors
            if not any(rule.startswith("CA") for rule in evidence.descriptors):
                missing.add("CA")
        if missing:
            not_run.add(project)
            continue
        lowered = {rule for rule, level in baseline.levels.items() if rule in evidence.descriptors
                   and _RANK[levels.get(rule, "none")] < _RANK[level]}
        try:
            record = path.with_suffix(".inputs").read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            # A compile that fails writes no record, and the build's failure is already in the result.
            record = ""
        compiler = dotnet_suppressions.compiler_input_rules(record, read,
                                                            csharp=project.endswith((".csproj", ".cs")))
        for rule in sorted((evidence.hidden & set(baseline.levels)) | lowered | compiler):
            if not _statically_noted(rule, project, static_notes):
                notes[(rule, project)] = _hidden_note(rule, project)
    return _LogCheck(notes=list(notes.values()), not_run=sorted(not_run), logged=frozenset(logged),
                     failed=sorted(failed))


# The most of a file of the build that the reader of the compiler's inputs reads.
_MAX_INPUT_BYTES = 1_000_000


def _build_file_reader(workdir: Path):
    """Returns a function that reads a file of the build by its path in the container, from the scratch (#541).

    Only the copy of the target and the package cache come from the target. Any other path is the image's own, such
    as ForePass's configuration, so it reads as missing. A path never leaves its folder of the scratch, even through
    a link.
    """
    root = workdir.resolve()

    def read(container_path: str) -> str | None:
        path = posixpath.normpath(container_path)
        for folder in ("src", "nuget"):
            mount = f"{WORK_MOUNT}/{folder}"
            if path != mount and not path.startswith(f"{mount}/"):
                continue
            try:
                host = (root / folder / path[len(mount):].lstrip("/")).resolve()
                if not host.is_relative_to(root / folder) or not host.is_file():
                    return None
                with host.open("rb") as stream:
                    return stream.read(_MAX_INPUT_BYTES).decode("utf-8", errors="replace")
            except OSError:
                return None
        return None

    return read


# The order of the levels, with "none" for a rule that the build does not report.
_RANK = {"none": -1, "note": 0, "warning": 1, "error": 2}


def _statically_noted(rule: str, project: str, static_notes: list[sarif.Finding]) -> bool:
    """Returns whether a static note already names a rule as off for a project, from its folder or one above it."""
    folder = PurePosixPath(project).parent
    for note in static_notes:
        noted_rule = (note.fingerprint_key or "").split(":", 1)[0]
        if noted_rule not in (rule, "all-analyzers"):
            continue
        source = PurePosixPath(note.uri)
        if source.as_posix() == project or source.parent == folder or source.parent in folder.parents:
            return True
    return False


def _hidden_note(rule: str, project: str) -> sarif.Finding:
    """Builds a note that records a rule, or the compiler's warning level, that a project's build configuration
    lowered or hid."""
    if rule.startswith(dotnet_suppressions.WARNING_LEVEL_MARK):
        level = rule.removeprefix(dotnet_suppressions.WARNING_LEVEL_MARK)
        message = (f"The build configuration of {project} sets the compiler's warning level to {level}, so this scan"
                   " may not report the compiler warnings above that level.")
    else:
        message = (f"The build configuration of {project} lowers or disables analyzer {rule}, so this scan may not"
                   " report all of its findings.")
    return sarif.Finding(
        rule_id=dotnet_suppressions.DISABLED_RULE_ID,
        message=message,
        uri=project,
        start_line=None,
        level="note",
        fingerprint_key=f"{rule}:{project}",
    )


def _reports_a_rule(failure: dotnet_sarif.AnalyzerFailure) -> bool:
    """Returns whether an analyzer that threw has a rule that ForePass reports, or lists no rules (#550)."""
    if failure.rules is None:
        return True
    category_map = categories.CategoryMap()
    return any(category_map.category_of("dotnet", rule) is not None for rule in failure.rules)


def _failure_note(failure: dotnet_sarif.AnalyzerFailure, project: str, *, own: bool) -> sarif.Finding:
    """Builds a note that records an analyzer that threw an exception while it checked a project (#549).

    The note names the analyzer and the type of its exception, and never the exception's message or stack trace. An
    analyzer whose rules ForePass never reports loses no finding of the scan, and its note says so (#550).
    """
    if failure.analyzer is None:
        head = f"An analyzer failed with an exception while it checked {project}"
    else:
        head = f"Analyzer {failure.analyzer} failed with {failure.exception} while it checked {project}"
    tail = (", so this scan may not report all of its findings." if own
            else ". ForePass reports none of its rules, so this scan lost no finding.")
    return sarif.Finding(
        rule_id=dotnet_suppressions.FAILED_RULE_ID,
        message=head + tail,
        uri=project,
        start_line=None,
        level="note",
        fingerprint_key=f"{failure.analyzer or 'analyzer'}:{project}",
    )


def _folder_of(relative: str) -> str:
    """Returns the folder of a project or solution file, as an unchecked path: "/" for the root."""
    parent = Path(relative).parent.as_posix()
    return "/" if parent in ("", ".") else f"{parent}/"


# An error of MSBuild's output, such as "Types.cs(148,14): error CS0101: ...". Only the code is kept, since the
# text of an error can quote the target's code.
_ERROR_CODE = re.compile(r"\berror ([A-Z]{2,}\d+)\s*:")
# The error of a project for the .NET Framework, whose reference assemblies the Linux SDK does not hold.
_FRAMEWORK_ERROR = "MSB3644"


def _error_codes(output: str) -> set[str]:
    """Returns the codes of the errors in the output of a restore or a build."""
    return set(_ERROR_CODE.findall(output))


def _errors_note(codes: set[str]) -> str:
    """Returns the part of a message that names the errors that failed the build, with a hint for each known cause."""
    if not codes:
        return ""
    names = ", ".join(sorted(codes)[:8])
    note = f" The errors were {names}."
    if _FRAMEWORK_ERROR in codes:
        note += " A .NET Framework project does not build on the Linux SDK."
    return note


def _failed_note(failed_targets: list[str]) -> str:
    """Returns the part of the message that names the projects whose restore or build failed."""
    if not failed_targets:
        return ""
    names = ", ".join(failed_targets[:5])
    return (
        f" The restore or build of {len(failed_targets)} project(s) did not complete, so the findings cover only"
        f" the code that compiled: {names}. A compile error, such as one in a Razor file, fails the build."
    )


def _image_is_missing(stderr: str) -> bool:
    """Returns whether the runtime error means the image was not built or found."""
    lowered = stderr.lower()
    return base.image_missing(lowered)
