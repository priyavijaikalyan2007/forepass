# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d44cc691-3f67-412c-a3ed-53641ef04aac
# Created: 2026

# COMPONENT: ForePassCli
# PURPOSE: Parses the ForePass command line and dispatches to one track or operation.
# RELATES: [[ForePassPackage]]
# FLOW: Operation script -> cli.cli -> cli.main -> command handler
# SECURITY: Writes results to stdout and diagnostics to stderr. Holds no credential.

"""The ForePass command-line entry point.

This module is a thin command line. It parses arguments and dispatches to a
handler. The analysis logic lives in the track and runner modules, not here.
Each command is registered now and reports that it is not implemented until
its track is built, in the order that the brief's build order states.
"""

import argparse
import sys
from collections.abc import Callable, Sequence

from forepass import __version__
from forepass.core.errors import ForePassError
from forepass.reports import escape

# COMMANDS lists each command, its help line, and the positional names it takes.
# A command with no track yet still parses, so the interface is stable early.
_COMMANDS: dict[str, tuple[str, tuple[str, ...]]] = {
    "code": ("Run the code track against a folder", ("target",)),
    "mutate": ("Run PIT's mutation tests against a folder, or a slice of it", ("target",)),
    "fuzz": ("Run Jazzer's fuzz tests against a folder, or a slice of it", ("target",)),
    "live": ("Run the live track against a deployed service", ("target",)),
    "cloud": ("Run the cloud track against a cloud account", ("target",)),
    "artifact": ("Run the artifact track against a built package", ("target",)),
    "explore": ("Run AI exploration against a code folder or a staging URL", ("target",)),
    "diff": ("Compare two runs and report the change", ("previous", "current")),
    "tools": ("Check the pinned tools, or run the fixture corpus", ("action",)),
    "pack": ("Build the pre-engagement pack from the latest runs", ("target",)),
    "init": ("Create ForePass's test VM, where a target's tests may start their own containers", ()),
}

_NOT_IMPLEMENTED_EXIT = 2


# @entrypoint
def main(argv: Sequence[str] | None = None) -> int:
    """Parses arguments and runs one command.

    Args:
        argv: The argument list without the program name. None reads sys.argv.

    Returns:
        The process exit code. Zero means success. Two means a usage problem
        or a command whose track is not implemented yet.
    """
    parser = build_parser()

    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_signal:
        return _exit_code_of(exit_signal)

    handler: Callable[[argparse.Namespace], int] | None = getattr(args, "handler", None)
    if handler is None:
        parser.print_help(sys.stderr)
        return _NOT_IMPLEMENTED_EXIT
    problem = _exit_option_problem(args)
    if problem is not None:
        print(problem, file=sys.stderr)
        return _NOT_IMPLEMENTED_EXIT

    return handler(args)


def _exit_option_problem(args: argparse.Namespace) -> str | None:
    """Returns the error of the options that set the exit status, or None when they agree (#516)."""
    fail = getattr(args, "force_fail_on_findings", False)
    level = getattr(args, "finding_level", None)
    if fail and getattr(args, "force_success", False):
        return "Use --force-fail-on-findings or --force-success, not both: one fails the run, the other never does."
    if level not in (None, "high") and not fail:
        return (
            f"--finding-level {level} fails the run on more findings than the default, so it needs"
            " --force-fail-on-findings too."
        )
    return None


def _finding_level(args: argparse.Namespace) -> str:
    """Returns the lowest level of a new finding that fails the run, high unless --finding-level lowers it."""
    return args.finding_level or "high"


def build_parser() -> argparse.ArgumentParser:
    """Builds the argument parser with one subcommand for each ForePass command."""
    parser = argparse.ArgumentParser(
        prog="forepass",
        description="ForePass, the security pre-pass that runs before the expert pass.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"forepass {__version__}",
    )

    subcommands = parser.add_subparsers(dest="command", metavar="COMMAND")
    for name, (help_text, positionals) in _COMMANDS.items():
        subparser = subcommands.add_parser(name, help=help_text)
        for positional in positionals:
            subparser.add_argument(positional)
        if name in ("code", "mutate", "fuzz"):
            subparser.add_argument("--out", help="Write the run outside the target, in this folder")
            subparser.add_argument(
                "--baseline",
                help="A baseline run directory or findings file to compare against",
            )
            subparser.add_argument(
                "--force-success",
                action="store_true",
                help="Always exit with status zero, even when there is a finding",
            )
            subparser.add_argument(
                "--force-fail-on-findings",
                action="store_true",
                help="Fail the run on each new finding at the level of --finding-level or above",
            )
            subparser.add_argument(
                "--finding-level",
                choices=("high", "medium", "low"),
                help=(
                    "The lowest level of a new finding that fails the run: high (the default), medium, or low. "
                    "A level other than high needs --force-fail-on-findings"
                ),
            )
            subparser.add_argument(
                "--global-config",
                metavar="PATH",
                help=(
                    "The global configuration file. It replaces config/global.toml beside tools.lock. "
                    "The target's forepass.toml files still apply"
                ),
            )
            subparser.add_argument(
                "--allow-inline-suppressions",
                choices=("always", "forepass", "never"),
                help=(
                    "Which suppression comments in the target to honor: always (the default), "
                    "forepass, or never. The option can make the configured mode stricter, never looser"
                ),
            )
            if name == "code":
                subparser.add_argument(
                    "--path",
                    action="append",
                    default=[],
                    metavar="PATH",
                    help=(
                        "Check only this folder or file, relative to the target. Repeat it. It replaces the setting"
                        " paths for this run, and '.' checks the whole target"
                    ),
                )
            if name in ("mutate", "fuzz"):
                subparser.add_argument(
                    "--module",
                    action="append",
                    default=[],
                    metavar="FOLDER",
                    help="Run on this module folder only, relative to the target, or '.' for the root. Repeat it",
                )
                subparser.add_argument(
                    "--classes",
                    action="append",
                    default=[],
                    metavar="GLOB",
                    help=(
                        "Mutate only the classes that this PIT glob matches, such as 'org.example.parser.*'."
                        " Repeat it"
                        if name == "mutate"
                        else "Run only the fuzz tests whose class this glob matches, such as 'org.example.*'."
                        " Repeat it"
                    ),
                )
            subparser.set_defaults(handler={"code": _handle_code, "mutate": _handle_mutate, "fuzz": _handle_fuzz}[name])
        elif name == "init":
            subparser.add_argument("--cpus", type=int, default=None, help="The VM's processors. The default is 4")
            subparser.add_argument("--memory", type=int, default=None, metavar="GIB",
                                   help="The VM's memory in GiB. The default is 8")
            subparser.add_argument("--disk", type=int, default=None, metavar="GIB",
                                   help="The VM's disk in GiB, which holds the mirrors' downloads. The default is 40")
            subparser.add_argument("--replace", action="store_true",
                                   help="Delete the test VM first, with its mirrors' downloads, then create it again")
            subparser.add_argument("--global-config", metavar="PATH",
                                   help="The global configuration file, for the container runtime")
            subparser.set_defaults(handler=_handle_init)
        elif name == "tools":
            subparser.add_argument("--out", help="The output folder: of tools-check.md and tools-check.json for check,"
                                                 " or a new folder for corpus")
            subparser.add_argument("--source", action="append", default=[], metavar="NAME",
                                   help="Read only this source, such as 'ubuntu'. Repeat it. The default is each one")
            subparser.add_argument("--global-config", metavar="PATH",
                                   help="The global configuration file, which holds the settings of the command")
            subparser.add_argument("--set", dest="case_set", choices=("full", "common"), default="full",
                                   help="For corpus: each case (the default), or the cases of common providers only")
            subparser.add_argument("--language", action="append", default=[], metavar="NAME",
                                   help="For corpus: run only this language folder, such as 'python'. Repeat it")
            subparser.set_defaults(handler=_handle_tools)
        elif name == "diff":
            subparser.add_argument(
                "--out",
                help="Write diff.md and diff.sarif to this new folder, not beside the current run",
            )
            subparser.set_defaults(handler=_handle_diff)
        else:
            subparser.set_defaults(handler=_make_not_implemented_handler(name))

    return parser


def _handle_code(args: argparse.Namespace) -> int:
    """Runs the code track and reports where the run was written."""
    # The track is imported here so the command line stays light to load.
    from forepass.tracks import code

    try:
        outcome = code.run_code_track(
            target=args.target,
            output_root=args.out,
            baseline=args.baseline,
            force_success=args.force_success,
            finding_level=_finding_level(args),
            inline_suppressions=args.allow_inline_suppressions,
            global_config=args.global_config,
            progress=_print_progress,
            paths=args.path,
        )
    except ForePassError as error:
        print(escape.terminal(error), file=sys.stderr)
        return 1

    _print_code_outcome(outcome, _finding_level(args))
    return outcome.exit_code


def _handle_mutate(args: argparse.Namespace) -> int:
    """Runs the mutate track and reports where the run was written."""
    from forepass.tracks import mutate

    try:
        outcome = mutate.run_mutate_track(
            target=args.target,
            output_root=args.out,
            baseline=args.baseline,
            force_success=args.force_success,
            finding_level=_finding_level(args),
            inline_suppressions=args.allow_inline_suppressions,
            modules=args.module,
            classes=args.classes,
            global_config=args.global_config,
            progress=_print_progress,
        )
    except ForePassError as error:
        print(escape.terminal(error), file=sys.stderr)
        return 1

    _print_code_outcome(outcome, _finding_level(args))
    return outcome.exit_code


def _handle_fuzz(args: argparse.Namespace) -> int:
    """Runs the fuzz track and reports where the run was written."""
    from forepass.tracks import fuzz

    try:
        outcome = fuzz.run_fuzz_track(
            target=args.target,
            output_root=args.out,
            baseline=args.baseline,
            force_success=args.force_success,
            finding_level=_finding_level(args),
            inline_suppressions=args.allow_inline_suppressions,
            modules=args.module,
            classes=args.classes,
            global_config=args.global_config,
            progress=_print_progress,
        )
    except ForePassError as error:
        print(escape.terminal(error), file=sys.stderr)
        return 1

    _print_code_outcome(outcome, _finding_level(args))
    return outcome.exit_code


def _handle_tools(args: argparse.Namespace) -> int:
    """Runs `forepass tools check` or `forepass tools corpus`. `forepass tools upgrade` is not built yet."""
    if args.action == "corpus":
        return _handle_corpus(args)
    if args.action != "check":
        if args.action == "upgrade":
            print("forepass tools upgrade is not implemented yet.", file=sys.stderr)
            return _NOT_IMPLEMENTED_EXIT
        print(f"forepass tools has the actions check, corpus, and upgrade, not {escape.terminal(args.action)}.",
              file=sys.stderr)
        return _NOT_IMPLEMENTED_EXIT
    from forepass.tracks import tools_check

    try:
        outcome = tools_check.run_tools_check(out=args.out, global_config=args.global_config, sources=args.source)
    except ForePassError as error:
        print(escape.terminal(error), file=sys.stderr)
        return 1
    # The report quotes advisory text from the network, so no control or hidden character reaches the terminal.
    print(escape.terminal(outcome.report), end="")
    for path in outcome.written:
        print(f"Wrote {escape.terminal(path)}", file=sys.stderr)
    return outcome.exit_code


def _handle_corpus(args: argparse.Namespace) -> int:
    """Runs the fixture corpus with the pinned tools, and prints corpus.md."""
    from forepass.tracks import corpus

    if not args.out:
        print("forepass tools corpus needs --out, a new folder for the copies, the runs, and the report.",
              file=sys.stderr)
        return corpus.EXIT_ERROR
    try:
        outcome = corpus.run_corpus(out=args.out, languages=args.language, case_set=args.case_set)
    except ForePassError as error:
        print(escape.terminal(error), file=sys.stderr)
        return corpus.EXIT_ERROR
    print(escape.terminal(outcome.report), end="")
    for path in outcome.written:
        print(f"Wrote {escape.terminal(path)}", file=sys.stderr)
    return outcome.exit_code


def _handle_init(args: argparse.Namespace) -> int:
    """Creates ForePass's test VM, probes it, and stops it."""
    from forepass.tracks import test_vm_init

    try:
        message = test_vm_init.run_init(
            cpus=args.cpus,
            memory_gib=args.memory,
            disk_gib=args.disk,
            replace=args.replace,
            global_config=args.global_config,
            progress=lambda line: print(escape.terminal(line), file=sys.stderr, flush=True),
        )
    except ForePassError as error:
        print(escape.terminal(error), file=sys.stderr)
        return 1
    print(escape.terminal(message))
    return 0


def _handle_diff(args: argparse.Namespace) -> int:
    """Compares two finished runs and reports where the diff was written."""
    # The diff loads no track and no tool, so it imports only the diff writer.
    from forepass.reports import diff_command

    try:
        outcome = diff_command.run_diff(previous=args.previous, current=args.current, out=args.out)
    except ForePassError as error:
        print(escape.terminal(error), file=sys.stderr)
        return 1

    counts = outcome.counts()
    print(f"ForePass wrote the diff to {escape.terminal(outcome.out_dir)}")
    print(
        f"  new {counts['new']}, updated {counts['updated']}, "
        f"fixed {counts['fixed']}, unchanged {counts['unchanged']}"
    )
    return 0


def _print_progress(name: str) -> None:
    """Prints a progress line to stderr so a running scan shows activity."""
    # Diagnostics go to stderr, so stdout stays clean for results.
    print(f"Running {escape.terminal(name)} ...", file=sys.stderr, flush=True)


def _print_code_outcome(outcome: object, finding_level: str = "high") -> None:
    """Prints a short summary of a code-track run to stdout, and why it exits with a status other than 0."""
    run_dir = getattr(outcome, "layout").run_dir
    print(f"ForePass wrote the run to {escape.terminal(run_dir)}")
    for result in getattr(outcome, "results"):
        # A runner's message can name a file of the target, so no control or hidden character reaches the terminal.
        print(f"  {result.tool_id}: {result.status.name} - {escape.terminal(result.message)}")
    from forepass.tracks import code  # noqa: PLC0415

    if getattr(outcome, "exit_code") == 1:
        print(
            f"ForePass exits with status 1: a new finding is at the fail level, {finding_level}, or above, or the"
            " acceptance of such a finding ended. summary.md lists the findings."
        )
    elif getattr(outcome, "exit_code") == code.EXIT_INCOMPLETE:
        print(
            "ForePass exits with status 3: a check that the run needed did not complete, so the run cannot say the"
            " code is clean. not-tested.md names each check and each file that it did not read."
        )
    elif getattr(outcome, "exit_code") == code.EXIT_UNCONFIGURED:
        print(
            "ForePass exits with status 4: a check waits for a setting that forepass.toml does not have, such as a"
            " network grant. not-tested.md names each one and the setting it needs. To leave such checks off and"
            ' exit 0, set unconfigured_checks = "exit-0", or disable one check, such as with a grant of "none".'
        )


def _make_not_implemented_handler(command: str) -> Callable[[argparse.Namespace], int]:
    """Returns a handler that reports an unbuilt command without failing hard."""

    def handler(_args: argparse.Namespace) -> int:
        # LITERATE_ERRORS: Name the command and point to where the plan lives.
        print(
            f"The '{command}' command is not implemented yet. "
            "ForePass is still being built. "
            "See the build order in specs/design-brief.md for the sequence.",
            file=sys.stderr,
        )
        return _NOT_IMPLEMENTED_EXIT

    return handler


def _exit_code_of(exit_signal: SystemExit) -> int:
    """Converts a SystemExit raised by argparse into an integer exit code."""
    if exit_signal.code is None:
        return 0
    if isinstance(exit_signal.code, int):
        return exit_signal.code
    return _NOT_IMPLEMENTED_EXIT


def cli() -> None:
    """Runs ForePass as an installed console script and sets the process exit code."""
    sys.exit(main())
