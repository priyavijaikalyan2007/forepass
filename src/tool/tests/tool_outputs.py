# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 812507f3-0b6b-4df2-9a01-352ffb0de239
# Created: 2026

# COMPONENT: ForePassToolOutputsForTests
# PURPOSE: Gives tests of a whole track the output that each tool writes on a clean target, so that a test of one
#   tool's finding does not make every other runner fail to read its output (#503).
# RELATES: [[ForePassCodeTrackTests]] [[ForePassRunnerBase]]

"""What each pinned tool writes when it finds nothing, for tests of a whole track.

Each value was recorded from the tool's own image on a clean mixed target on 29 December 2026, except Opengrep's
SARIF, Bandit's report, and detect-secrets' report, which keep only the keys that ForePass reads.
"""

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from forepass.core import container, process, tool_lock

# The clean output of each tool, by a part of its image reference.
CLEAN: Mapping[str, str] = {
    "trufflehog": "",
    "gitleaks/gitleaks": "[]\n",
    "forepass/actionlint": "[]\n",
    "forepass/bandit": '{"errors": [], "metrics": {}, "results": []}\n',
    "zavoloklom/dclint": "[]\n",
    "forepass/detect-secrets": '{"version": "1.5.0", "plugins_used": [], "filters_used": [], "results": {}}\n',
    "forepass/eslint": "[]\n",
    "hadolint/hadolint": "[]",
    "forepass/opengrep": '{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "opengrep"}}, "results": []}]}\n',
    "forepass/ruff": "[]",
    "forepass/shellcheck": '{"comments":[]}\n',
    "sqlfluff/sqlfluff": "[]",
}


def full_lock() -> tool_lock.ToolLock:
    """Returns ForePass's own tools.lock, so that each runner is pinned."""
    return tool_lock.load(Path(__file__).resolve().parents[3] / "tools.lock")


def image_id(image: str) -> str:
    """Returns a made-up image ID for an image reference, as docker image inspect writes it."""
    return "sha256:" + hashlib.sha256(image.encode("utf-8")).hexdigest()


def image_answer(args: Sequence[str]) -> process.CommandResult | None:
    """Answers `<runtime> image inspect` as for an image on the machine, or returns None for another command (#512)."""
    if list(args[1:3]) == ["image", "inspect"]:
        if "{{json .Config.Labels}}" in args:
            return process.CommandResult(exit_code=0, stdout=built_labels(str(args[-1])), stderr="")
        return process.CommandResult(exit_code=0, stdout=image_id(str(args[-1])), stderr="")
    return None


def built_labels(image: str) -> str:
    """Answers `image inspect --format {{json .Config.Labels}}` for an image built from its current folder (#520)."""
    name = container.self_built_name(image)
    folder = container.build_folder(name) if name else None
    if folder is None:
        return "null"
    return json.dumps({container.BUILD_CONTEXT_LABEL: container.context_hash(folder)})


class RoutingRunner:
    """Answers each container command with its tool's output: an override, else the clean output.

    Attributes:
        overrides: The output of a tool, by a part of its image reference, such as {"trufflehog": "..."}.
        calls: Each command that the runner received.
    """

    def __init__(self, overrides: Mapping[str, str] | None = None) -> None:
        self.overrides = dict(overrides or {})
        self.calls: list[Sequence[str]] = []

    def run(self, args: Sequence[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(args)
        if (answer := image_answer(args)) is not None:
            # Each image is on the machine, with an ID made from its reference (#512).
            return answer
        if any("git " in arg or "ls-files" in arg for arg in args):
            # The scope's git commands, which run in a tool's image, list no file in a test.
            return process.CommandResult(exit_code=0, stdout="", stderr="")
        for table in (self.overrides, CLEAN):
            for part, stdout in table.items():
                if any(part in arg for arg in args):
                    return process.CommandResult(exit_code=0, stdout=stdout, stderr="")
        return process.CommandResult(exit_code=0, stdout="", stderr="")
