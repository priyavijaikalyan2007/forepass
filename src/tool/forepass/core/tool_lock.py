# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 633fb685-ee9e-4a52-af18-bef5e816190a
# Created: 2026

# COMPONENT: ForePassToolLock
# PURPOSE: Parses and validates tools.lock, which pins each tool's version, digest, and class.
# RELATES: [[ForePassPackage]] [[ForePassRunner]]
# FLOW: forepass tools -> tool_lock.load -> ToolLock -> a runner reads its pinned tool
# SECURITY: The lock pins a digest so a scan runs a known tool, not a moved tag.

"""The tools.lock format for ForePass.

The lock records the exact version, the checksum or image digest, and the
license class of each tool. A scan reads the lock and runs a pinned tool, never
a moving tag. This module reads and validates the lock. Writing the lock, which
the upgrade command does, comes later in the build order.
"""

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from forepass.core.errors import ForePassError


class LicenseClass(Enum):
    """The three license classes the brief defines.

    Class A is open source that the Open Source Initiative approves. Class B is
    free but proprietary or source-available. Class C is a paid product or
    service. The core of ForePass runs with class A tools only.
    """

    A = "A"
    B = "B"
    C = "C"


@dataclass(frozen=True)
class LockedTool:
    """One pinned tool from the lock.

    Attributes:
        tool_id: The tool identifier, unique within the lock.
        version: The exact pinned version.
        digest: The image digest or file checksum that identifies the artifact.
        license_class: The tool's license class.
        source: The pinned artifact reference, such as an image with its digest.
    """

    tool_id: str
    version: str
    digest: str
    license_class: LicenseClass
    source: str | None = None


@dataclass(frozen=True)
class ToolLock:
    """The parsed tools.lock, a mapping of tool identifier to pinned tool."""

    tools: Mapping[str, LockedTool]

    def get(self, tool_id: str) -> LockedTool:
        """Returns the pinned tool with the given identifier.

        Args:
            tool_id: The tool identifier to look up.

        Returns:
            The pinned tool.

        Raises:
            ForePassError: If the lock has no tool with that identifier.
        """
        locked = self.tools.get(tool_id)
        if locked is None:
            known = ", ".join(self.tool_ids()) or "none"
            raise ForePassError(
                f"The lock has no tool '{tool_id}'. The locked tools are: {known}."
            )
        return locked

    def tool_ids(self) -> list[str]:
        """Returns the locked tool identifiers in sorted order."""
        return sorted(self.tools)


def load(path: Path) -> ToolLock:
    """Reads and validates a tools.lock file.

    Args:
        path: The path of the lock file.

    Returns:
        The parsed and validated lock.

    Raises:
        ForePassError: If the file is malformed or a tool entry is invalid.
    """
    return loads(path.read_text(encoding="utf-8"))


def loads(text: str) -> ToolLock:
    """Parses and validates a tools.lock from its text.

    Args:
        text: The lock content in TOML.

    Returns:
        The parsed and validated lock.

    Raises:
        ForePassError: If the text is not valid TOML or a tool entry is invalid.
    """
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ForePassError(f"The lock is not valid TOML: {error}.") from error

    raw_tools = document.get("tools", {})
    tools: dict[str, LockedTool] = {}
    for tool_id, entry in raw_tools.items():
        tools[tool_id] = _read_tool(tool_id, entry)
    return ToolLock(tools=tools)


def _read_tool(tool_id: str, entry: object) -> LockedTool:
    """Validates one tool table and returns a LockedTool.

    Raises:
        ForePassError: If a required field is absent or the class is unknown.
    """
    if not isinstance(entry, dict):
        raise ForePassError(f"The lock entry for '{tool_id}' is not a table.")

    version = _require_field(tool_id, entry, "version")
    digest = _require_field(tool_id, entry, "digest")
    license_text = _require_field(tool_id, entry, "license_class")
    license_class = _read_license_class(tool_id, license_text)
    source = entry.get("source")

    return LockedTool(
        tool_id=tool_id,
        version=version,
        digest=digest,
        license_class=license_class,
        source=source,
    )


def _require_field(tool_id: str, entry: dict, field_name: str) -> str:
    """Returns a required non-empty string field, or raises a literate error."""
    value = entry.get(field_name)
    if not isinstance(value, str) or not value:
        raise ForePassError(
            f"The lock entry for '{tool_id}' needs a non-empty '{field_name}'."
        )
    return value


def _read_license_class(tool_id: str, value: str) -> LicenseClass:
    """Converts a license-class string to the enum, or raises a literate error."""
    try:
        return LicenseClass(value)
    except ValueError as error:
        allowed = ", ".join(member.value for member in LicenseClass)
        raise ForePassError(
            f"The lock entry for '{tool_id}' has an unknown license class '{value}'. "
            f"Use one of: {allowed}."
        ) from error
