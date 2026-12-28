# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 40891567-6d32-4052-b018-60cf322495a2
# Created: 2026

# COMPONENT: ForePassSafeYaml
# PURPOSE: Reads YAML from a target with PyYAML's safe loader, without its costly or failing integers (#496).
# RELATES: [[ForePassToolSettings]] [[ForePassDependabotCoverage]] [[ForePassDclint]] [[ForePassCloudRun]]
# FLOW: a target's YAML text -> load() -> Python values, with an overlong integer kept as its text
# SECURITY: A target is not trusted. PyYAML 6.0.4 builds a base-60 integer, such as 1:30:00, in time that grows
#   with the square of its groups (CVE-2026-142207), and it raises ValueError on a decimal of more than 4300
#   digits, which a caller that catches yaml.YAMLError does not expect. This loader keeps each such scalar as text.

"""ForePass's YAML loader for a target's files.

PyYAML's `SafeLoader` builds only plain values, but two of its integer forms
are a risk with a hostile file:

- A base-60 integer with many groups, such as `1:59:59:...`, takes time that
  grows with the square of its groups. A run of PyYAML 6.0.4 took 27 seconds
  for a 1 MiB scalar.
- A decimal integer of more than 4300 digits raises `ValueError`, from
  Python's limit on converting text to an integer.

This loader keeps a scalar of either form as its text. A setting that expects
an integer then sees a string, which each reader already rejects as a value of
the wrong type.
"""

from __future__ import annotations

import yaml

# The most groups of a base-60 integer that the loader builds. A time such as 1:30:00 has three.
MAX_BASE_60_GROUPS = 8
_INT_TAG = "tag:yaml.org,2002:int"


class Loader(yaml.SafeLoader):
    """PyYAML's safe loader, which keeps an overlong integer as its text."""


def _construct_int(loader: Loader, node: yaml.ScalarNode) -> int | str:
    text = loader.construct_scalar(node)
    if text.count(":") >= MAX_BASE_60_GROUPS:
        return text
    try:
        return yaml.SafeLoader.construct_yaml_int(loader, node)
    except ValueError:
        return text


Loader.add_constructor(_INT_TAG, _construct_int)


def load(text: str) -> object:
    """Returns the values of one YAML document, as `yaml.safe_load` does, with each overlong integer as text.

    Raises:
        yaml.YAMLError: When the text is not valid YAML.
    """
    # Loader is PyYAML's SafeLoader with one constructor replaced, so it builds no Python object.
    return yaml.load(text, Loader=Loader)


def compose_all(text: str) -> list[yaml.Node]:
    """Returns the node tree of each YAML document, which builds no values.

    Raises:
        yaml.YAMLError: When the text is not valid YAML.
    """
    return [node for node in yaml.compose_all(text, Loader=Loader) if node is not None]
