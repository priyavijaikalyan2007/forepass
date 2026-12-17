# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: dc336581-fa9d-4362-a574-ff61aa45377f
# Created: 2026

# COMPONENT: ForePassRuffRunner
# PURPOSE: Runs the self-built Ruff image for the Python logic rules and returns SARIF.
# RELATES: [[ForePassRunner]] [[ForePassContainer]] [[ForePassRuffConverter]]
# FLOW: code track -> RuffRunner.run -> container -> CommandRunner -> converter -> SARIF
# SECURITY: Scans offline in a hardened container. The option --isolated stops Ruff reading any settings file from the target.

"""The Ruff runner for the Python logic rules.

Ruff checks Python source. ForePass runs it for taxonomy row T19-01, the likely
logic defects that a code pattern shows, such as a comparison of a value with
itself. Ruff has no image that ForePass pins, so ForePass runs a self-built
image whose Dockerfile is in `containers/ruff`. When that image is not built,
the runner reports a skip with a hint to build it, so the run continues.

The runner selects only the rules in LOGIC_RULES, each a stable rule listed
from the pinned image. The option `--isolated` stops Ruff reading a
`ruff.toml`, a `.ruff.toml`, or a `pyproject.toml` from the target, so a
target cannot turn a rule off. ForePass decides the scan scope, so Ruff does not
read `.gitignore` files itself.
"""

from forepass.core import container, process, sarif, tool_lock
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.runners import base, exclusions
from forepass.runners.code_security import ruff_json

# Markers in a runtime's error output that mean the image was not built or found.
_IMAGE_MISSING_MARKERS = (
    "unable to find image",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "image not known",
)

# The stable Ruff rules that find a likely logic defect, for row T19-01. Each
# was listed from `ruff rule --all` in the pinned image.
LOGIC_RULES: tuple[str, ...] = (
    # Pyflakes: a format string and its arguments that do not match, a key or a
    # starred target that repeats, a test that is always true, an `is` test on
    # a literal, a statement outside its block, and a name that is not defined.
    "F501", "F502", "F503", "F504", "F505", "F506", "F507", "F508", "F509",
    "F521", "F522", "F523", "F524", "F525",
    "F601", "F602", "F621", "F622", "F631", "F632", "F633", "F634",
    "F701", "F702", "F704", "F706", "F707",
    "F821", "F822", "F823", "F901",
    # flake8-bugbear: an operator or a call that does not do what it reads as,
    # a mutable default, a jump in `finally`, a useless comparison or
    # expression, and a closure that does not bind its loop variable.
    "B002", "B003", "B005", "B006", "B011", "B012", "B015", "B016", "B018",
    "B020", "B021", "B022", "B023", "B025", "B029", "B030", "B031", "B032",
    "B033", "B034", "B035", "B039",
    # flake8-pie: a class field or an enum value that repeats.
    "PIE794", "PIE796",
    # Pylint errors: a special method that returns the wrong type, a format or
    # a logging call with the wrong arguments, and a statement that cannot work.
    "PLE0100", "PLE0101", "PLE0115", "PLE0116", "PLE0117", "PLE0118",
    "PLE0237", "PLE0241", "PLE0302", "PLE0303", "PLE0304", "PLE0305",
    "PLE0307", "PLE0308", "PLE0309", "PLE0604", "PLE0605", "PLE0643",
    "PLE0704", "PLE1132", "PLE1142", "PLE1205", "PLE1206", "PLE1300",
    "PLE1307", "PLE1310", "PLE1507", "PLE1519", "PLE1520", "PLE1700",
    # Pylint warnings and refactors: a self-assignment, a comparison with
    # itself or of two constants, a NaN test with `==`, and an exception that
    # is built and never raised.
    "PLW0120", "PLW0127", "PLW0128", "PLW0129", "PLW0131", "PLW0133",
    "PLW0177", "PLW0245", "PLW0406", "PLW0642", "PLW0711", "PLW1501",
    "PLW1508",
    "PLR0124", "PLR0133", "PLR1704", "PLR1708",
    # Ruff: a mutable default, a wrong index or argument, a print or an
    # assignment inside an assert, a test on an empty collection, a file mode
    # that is not octal, and a path prefix compared by character.
    "RUF008", "RUF009", "RUF016", "RUF018", "RUF024", "RUF026", "RUF030",
    "RUF032", "RUF033", "RUF034", "RUF040", "RUF043", "RUF049", "RUF060",
    "RUF064", "RUF068", "RUF071",
    # flake8-2020: a version test that breaks on a later Python version.
    "YTT101", "YTT102", "YTT103", "YTT201", "YTT202", "YTT203", "YTT204",
    "YTT301", "YTT302", "YTT303",
)


class RuffRunner:
    """Runs Ruff for the Python logic rules, from a self-built image."""

    _TOOL_ID = "ruff"
    _MOUNT_TARGET = "/scan"
    _INFO_URI = "https://github.com/astral-sh/ruff"
    _BUILD_HINT = "Build it with containers/ruff/build.sh."
    _TIMEOUT_SECONDS = 1800.0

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
        """Runs Ruff against the target folder and returns the result."""
        try:
            locked = self._lock.get(self._TOOL_ID)
        except ForePassError as error:
            return self._skipped(f"Ruff is not pinned in tools.lock: {error}")

        argv = self._build_argv(locked, context)
        try:
            result = self._command_runner.run(argv, timeout=self._TIMEOUT_SECONDS)
        except process.CommandNotFoundError as error:
            return self._skipped(f"The container runtime is not available: {error}")
        except process.CommandTimeoutError as error:
            return self._failed(str(error))

        # The option --exit-zero makes a finding exit zero, so any other exit is a failure.
        if result.exit_code != 0:
            if _image_is_missing(result.stderr):
                return self._skipped(f"The Ruff image is not built. {self._BUILD_HINT}")
            detail = result.stderr.strip()[:200] or f"exit code {result.exit_code}"
            return self._failed(f"Ruff did not run: {detail}")

        findings = ruff_json.to_findings(
            result.stdout, mount_prefix=self._MOUNT_TARGET, source_root=context.target_path.resolve()
        )
        message = f"Ruff reported {len(findings)} logic finding(s)."
        unparsed = ruff_json.unparsed_files(result.stdout)
        if unparsed:
            message += f" Ruff could not parse {unparsed} file(s), so it did not check them."
        log = sarif.build_log(self._TOOL_ID, findings, information_uri=self._INFO_URI)
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.RAN, sarif=log, message=message)

    def _build_argv(self, locked: tool_lock.LockedTool, context: base.RunnerContext) -> list[str]:
        """Builds the hardened, offline container command for the scan."""
        mount = container.Mount(source=context.target_path.resolve(), target=self._MOUNT_TARGET, read_only=True)
        command = [
            "check",
            "--isolated",
            "--no-cache",
            "--exit-zero",
            "--no-respect-gitignore",
            "--output-format",
            "json",
            "--select",
            ",".join(LOGIC_RULES),
            "--extend-exclude",
            ",".join(exclusions.DEFAULT_EXCLUDE_DIRS),
        ]
        if not base.honors_tool_comments(context):
            # A stricter inline mode reports the lines that a noqa or a ruff comment hides.
            command.append("--ignore-noqa")
        command.append(self._MOUNT_TARGET)
        return container.build_run_command(
            runtime=self._config.container_runtime(),
            image=locked.source or locked.digest,
            command=command,
            mounts=[mount, *base.scope_masks(context, self._MOUNT_TARGET)],
            network=container.NETWORK_NONE,
        )

    def _skipped(self, message: str) -> base.RunnerResult:
        """Returns a skipped result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.SKIPPED, sarif=None, message=message)

    def _failed(self, message: str) -> base.RunnerResult:
        """Returns a failed result with no SARIF."""
        return base.RunnerResult(tool_id=self._TOOL_ID, status=base.RunnerStatus.FAILED, sarif=None, message=message)


def _image_is_missing(stderr: str) -> bool:
    """Returns whether the runtime error means the image was not built or found."""
    lowered = stderr.lower()
    return any(marker in lowered for marker in _IMAGE_MISSING_MARKERS)
