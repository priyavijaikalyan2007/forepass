# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 429a68b0-fad4-4d9e-b4db-84d96b20eca2
# Created: 2026

# COMPONENT: ForePassConfigurationTests
# PURPOSE: Verifies the layered configuration merge and the tightens-only safety rule.
# RELATES: [[ForePassConfiguration]]
# FLOW: pytest -> configuration.merge_layers and Configuration accessors

"""Tests for the ForePass configuration hierarchy.

The central property is the tightens-only rule. A global or per-folder file may
not grant a permission, and a later layer may only make a limit stricter.
"""

from pathlib import Path

import pytest

from forepass.core import configuration
from forepass.core.configuration import Layer
from forepass.core.errors import ForePassError


def _merge(*layers: tuple[Layer, dict]) -> dict:
    return configuration.merge_layers(list(layers))


# ---- Neutral settings: later layer overrides earlier ----

def test_neutral_scalar_later_layer_overrides_earlier() -> None:
    merged = _merge(
        (Layer.GLOBAL, {"output_folder": "global-out"}),
        (Layer.TARGET, {"output_folder": "target-out"}),
    )
    assert merged["output_folder"] == "target-out"


def test_rule_settings_merge_by_key() -> None:
    merged = _merge(
        (Layer.TARGET, {"rule_settings": {"a": 1, "b": 2}}),
        (Layer.FOLDER, {"rule_settings": {"b": 3}}),
    )
    assert merged["rule_settings"] == {"a": 1, "b": 3}


# ---- Permission settings: only the per-target layer may set them ----

def test_target_may_grant_a_permission() -> None:
    merged = _merge((Layer.TARGET, {"profiles": {"production": ["read-write"]}}))
    assert merged["profiles"] == {"production": ["read-write"]}


def test_global_may_not_grant_a_permission() -> None:
    with pytest.raises(ForePassError) as error:
        _merge((Layer.GLOBAL, {"profiles": {"production": ["read-write"]}}))
    message = str(error.value).lower()
    assert "global" in message
    assert "profiles" in message


def test_folder_may_not_grant_a_permission() -> None:
    with pytest.raises(ForePassError):
        _merge((Layer.FOLDER, {"network": {"trufflehog": "named-hosts"}}))


# ---- Limits: a later layer may only tighten ----

def test_ceiling_limit_takes_the_minimum() -> None:
    merged = _merge(
        (Layer.GLOBAL, {"budget": 1.0}),
        (Layer.TARGET, {"budget": 5.0}),
    )
    assert merged["budget"] == 1.0


def test_floor_limit_takes_the_maximum() -> None:
    merged = _merge(
        (Layer.GLOBAL, {"min_tool_age_days": 14}),
        (Layer.TARGET, {"min_tool_age_days": 7}),
    )
    assert merged["min_tool_age_days"] == 14


# ---- Folder layer: narrow only, and collections append ----

def test_suppressions_append_across_layers() -> None:
    merged = _merge(
        (Layer.TARGET, {"suppressions": [{"rule": "a"}]}),
        (Layer.FOLDER, {"suppressions": [{"rule": "b"}]}),
    )
    assert merged["suppressions"] == [{"rule": "a"}, {"rule": "b"}]


def test_exclude_paths_append_across_layers() -> None:
    merged = _merge(
        (Layer.TARGET, {"exclude_paths": ["vendor/"]}),
        (Layer.FOLDER, {"exclude_paths": ["generated/"]}),
    )
    assert merged["exclude_paths"] == ["vendor/", "generated/"]


def test_folder_may_not_set_a_non_allowed_neutral_key() -> None:
    with pytest.raises(ForePassError):
        _merge((Layer.FOLDER, {"output_folder": "folder-out"}))


# ---- Bounded parser: unknown keys are refused ----

def test_unknown_key_is_refused() -> None:
    with pytest.raises(ForePassError):
        _merge((Layer.TARGET, {"not_a_setting": 1}))


# ---- Accessors: the default lives in the accessor, not the merge ----

def test_merge_does_not_inject_the_budget_default() -> None:
    merged = _merge((Layer.TARGET, {"output_folder": "out"}))
    assert "budget" not in merged


def test_budget_accessor_returns_the_default_when_unset() -> None:
    config = configuration.Configuration(raw={})
    assert config.budget() == 2.50


def test_budget_accessor_returns_the_merged_value_when_set() -> None:
    config = configuration.Configuration(raw={"budget": 1.5})
    assert config.budget() == 1.5


def test_min_tool_age_days_accessor_defaults_to_seven() -> None:
    config = configuration.Configuration(raw={})
    assert config.min_tool_age_days() == 7


def test_container_runtime_defaults_to_docker() -> None:
    config = configuration.Configuration(raw={})
    assert config.container_runtime() == "docker"


def test_container_runtime_returns_a_supported_choice() -> None:
    config = configuration.Configuration(raw={"container_runtime": "podman"})
    assert config.container_runtime() == "podman"


def test_container_runtime_rejects_an_unsupported_choice() -> None:
    config = configuration.Configuration(raw={"container_runtime": "chroot"})
    with pytest.raises(ForePassError):
        config.container_runtime()


# ---- The network permission ----

def test_network_is_not_granted_by_default() -> None:
    config = configuration.Configuration(raw={})
    assert config.network_granted("dotnet") is False


def test_network_granted_when_the_tool_has_a_mode() -> None:
    config = configuration.Configuration(raw={"network": {"dotnet": "restore"}})
    assert config.network_granted("dotnet") is True
    assert config.network_granted("opengrep") is False


def test_network_none_mode_is_not_a_grant() -> None:
    config = configuration.Configuration(raw={"network": {"dotnet": "none"}})
    assert config.network_granted("dotnet") is False


def test_network_boolean_true_is_a_grant() -> None:
    config = configuration.Configuration(raw={"network": {"dotnet": True}})
    assert config.network_granted("dotnet") is True


# ---- Loading from files ----

def test_load_merges_global_target_and_folder_files(tmp_path: Path) -> None:
    # Arrange
    global_file = tmp_path / "global.toml"
    global_file.write_text("budget = 1.0\n", encoding="utf-8")
    target_file = tmp_path / "target.toml"
    target_file.write_text('output_folder = "out"\nbudget = 5.0\n', encoding="utf-8")
    folder_file = tmp_path / "folder.toml"
    folder_file.write_text('exclude_paths = ["generated/"]\n', encoding="utf-8")

    # Act
    config = configuration.load(
        global_path=global_file,
        target_path=target_file,
        folder_paths=[folder_file],
    )

    # Assert
    assert config.budget() == 1.0
    assert config.output_folder() == "out"
    assert config.raw["exclude_paths"] == ["generated/"]


def test_inline_suppressions_default_to_always() -> None:
    assert configuration.Configuration(raw={}).inline_suppressions() == "always"


@pytest.mark.parametrize("mode", ["always", "forepass", "never"])
def test_inline_suppressions_accept_each_mode(mode: str) -> None:
    merged = configuration.merge_layers([(Layer.TARGET, {"inline_suppressions": mode})])
    assert configuration.Configuration(raw=merged).inline_suppressions() == mode


def test_inline_suppressions_refuse_an_unknown_mode() -> None:
    with pytest.raises(ForePassError, match="always, forepass, never"):
        configuration.merge_layers([(Layer.TARGET, {"inline_suppressions": "sometimes"})])


def test_a_global_strict_mode_cannot_be_loosened_by_the_target() -> None:
    merged = configuration.merge_layers(
        [(Layer.GLOBAL, {"inline_suppressions": "never"}), (Layer.TARGET, {"inline_suppressions": "always"})]
    )
    assert configuration.Configuration(raw=merged).inline_suppressions() == "never"


def test_the_target_may_tighten_a_global_mode() -> None:
    merged = configuration.merge_layers(
        [(Layer.GLOBAL, {"inline_suppressions": "forepass"}), (Layer.TARGET, {"inline_suppressions": "never"})]
    )
    assert configuration.Configuration(raw=merged).inline_suppressions() == "never"


def test_a_folder_may_not_set_the_inline_suppression_mode() -> None:
    with pytest.raises(ForePassError, match="per-folder"):
        configuration.merge_layers([(Layer.FOLDER, {"inline_suppressions": "never"})])


@pytest.mark.parametrize(
    ("configured", "requested", "effective"),
    [
        ("always", None, "always"),
        ("always", "never", "never"),
        ("forepass", "always", "forepass"),
        ("never", "forepass", "never"),
    ],
)
def test_a_run_option_only_tightens_the_configured_mode(configured: str, requested: str | None, effective: str) -> None:
    assert configuration.stricter_inline_mode(configured, requested) == effective


def test_note_categories_default_to_maintainability_and_performance() -> None:
    assert configuration.Configuration(raw={}).note_categories() == frozenset({"6", "8"})


@pytest.mark.parametrize("value", [[], [6], ["8"], [6, 8]])
def test_note_categories_accept_a_subset_of_the_default(value: list) -> None:
    merged = configuration.merge_layers([(Layer.TARGET, {"note_categories": value})])
    assert configuration.Configuration(raw=merged).note_categories() == frozenset(str(item) for item in value)


@pytest.mark.parametrize("value", [[1], ["11"], [True], ["maintainability"], "6"])
def test_note_categories_refuse_any_other_category(value: object) -> None:
    # A note never fails a run, so a security category may never be quieted.
    with pytest.raises(ForePassError):
        configuration.merge_layers([(Layer.TARGET, {"note_categories": value})])


def test_a_target_cannot_quiet_a_category_that_the_global_file_made_fail() -> None:
    merged = configuration.merge_layers(
        [(Layer.GLOBAL, {"note_categories": [8]}), (Layer.TARGET, {"note_categories": [6, 8]})]
    )
    assert configuration.Configuration(raw=merged).note_categories() == frozenset({"8"})


def test_a_folder_may_not_set_the_note_categories() -> None:
    with pytest.raises(ForePassError):
        configuration.merge_layers([(Layer.FOLDER, {"note_categories": []})])
