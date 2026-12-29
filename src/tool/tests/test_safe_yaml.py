# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: ef564317-a586-48ba-b28e-c9fbe80bfcd9
# Created: 2026

# COMPONENT: ForePassSafeYamlTests
# PURPOSE: Tests ForePass's YAML loader against the integer forms that stall or crash PyYAML's safe loader (#496).
# RELATES: [[ForePassSafeYaml]]

import re
import time
from pathlib import Path

import pytest
import yaml

from forepass.core import safe_yaml
from forepass.runners import tool_settings

_SOURCE = Path(__file__).resolve().parents[1] / "forepass"


def test_plain_values_load_as_safe_load_loads_them() -> None:
    text = "a: 1\nb: 1:30:00\nc: 0x1f\nd: -017\ne: [1.5, true, null, text]\nf: 2026-12-28\n"
    assert safe_yaml.load(text) == yaml.safe_load(text)
    assert safe_yaml.load(text)["b"] == 5400


def test_a_long_base_60_integer_stays_text_and_loads_at_once() -> None:
    # PyYAML 6.0.4 took 27 seconds for this scalar, from CVE-2026-142207.
    scalar = "1" + ":59" * 349_524
    started = time.perf_counter()
    document = safe_yaml.load(f"k: {scalar}\n")
    assert time.perf_counter() - started < 2.0
    assert document == {"k": scalar}


def test_an_integer_past_python_s_limit_stays_text_and_raises_nothing() -> None:
    digits = "1" * 5000
    with pytest.raises(ValueError, match="4300"):
        yaml.safe_load(f"k: {digits}\n")
    assert safe_yaml.load(f"k: {digits}\n") == {"k": digits}


@pytest.mark.parametrize("text", [
    "k: 1" + ":59" * 200 + ".0\n",
    "k: 2026-02-30\n",
    "[" * 10_000 + "]" * 10_000 + "\n",
])
def test_a_value_that_pyyaml_cannot_build_is_a_yaml_error(text: str) -> None:
    with pytest.raises((ValueError, OverflowError, RecursionError)):
        yaml.safe_load(text)
    with pytest.raises(yaml.YAMLError):
        safe_yaml.load(text)
    # The readers of a target's settings treat it as a file that does not parse.
    assert tool_settings._yaml_mapping(text) is None


def test_deep_nesting_is_a_yaml_error_when_composed_too() -> None:
    with pytest.raises(yaml.YAMLError):
        safe_yaml.compose_all("[" * 10_000 + "]" * 10_000 + "\n")


def test_the_loader_builds_no_python_object() -> None:
    with pytest.raises(yaml.YAMLError):
        safe_yaml.load("!!python/object/apply:os.system ['true']\n")


def test_a_settings_file_with_an_overlong_integer_is_read_as_text() -> None:
    assert tool_settings._yaml_mapping(f"ignored: [{'9' * 5000}]\n") == {"ignored": ["9" * 5000]}


def test_each_read_of_yaml_in_forepass_uses_its_own_loader() -> None:
    direct = re.compile(r"(?<![\w.])yaml\.(safe_load|safe_load_all|load|load_all|full_load|full_load_all|unsafe_load"
                        r"|unsafe_load_all|compose|compose_all|parse|scan)\("
                        r"|SafeLoader|CLoader|CSafeLoader")
    found = [f"{path.relative_to(_SOURCE)}:{number}"
             for path in sorted(_SOURCE.rglob("*.py")) if path.name != "safe_yaml.py"
             for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
             if direct.search(line)]
    assert found == []
