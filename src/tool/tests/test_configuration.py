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

import re
from pathlib import Path

import pytest

from forepass.core import configuration
from forepass.core.configuration import Configuration, Layer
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


def test_target_may_grant_a_permission() -> None:
    merged = _merge((Layer.TARGET, {"profiles": {"production": ["read-write"]}}))
    assert merged["profiles"] == {"production": ["read-write"]}


def test_global_may_not_grant_a_permission() -> None:
    with pytest.raises(ForePassError) as error:
        _merge((Layer.GLOBAL, {"profiles": {"production": ["read-write"]}}))
    message = str(error.value).lower()
    assert "global" in message
    assert "profiles" in message


@pytest.mark.parametrize("layer", [Layer.GLOBAL, Layer.FOLDER])
def test_only_the_target_file_names_the_file_based_programs(layer: Layer) -> None:
    # A path names a file of one target, and a path that a target lacks stops the .NET runner (#548).
    with pytest.raises(ForePassError, match="dotnet_file_programs"):
        _merge((layer, {"dotnet_file_programs": ["tools/report.cs"]}))
    assert _merge((Layer.TARGET, {"dotnet_file_programs": ["tools/report.cs"]}))["dotnet_file_programs"] == (
        "tools/report.cs",)


def test_folder_may_not_grant_a_permission() -> None:
    with pytest.raises(ForePassError):
        _merge((Layer.FOLDER, {"network": {"trufflehog": "named-hosts"}}))


# ---- Limits: the target decides some, and the tightest value holds for the rest ----

@pytest.mark.parametrize(("global_budget", "target_budget"), [(1.0, 5.0), (5.0, 1.0)])
def test_the_target_budget_replaces_the_global_budget(global_budget: float, target_budget: float) -> None:
    merged = _merge((Layer.GLOBAL, {"budget": global_budget}), (Layer.TARGET, {"budget": target_budget}))
    assert merged["budget"] == target_budget


def test_the_global_budget_holds_when_the_target_sets_none() -> None:
    assert _merge((Layer.GLOBAL, {"budget": 1.0}), (Layer.TARGET, {}))["budget"] == 1.0


def test_a_budget_that_is_not_a_number_is_refused() -> None:
    with pytest.raises(ForePassError):
        _merge((Layer.TARGET, {"budget": "lots"}))


def test_ceiling_limit_takes_the_minimum() -> None:
    merged = _merge(
        (Layer.GLOBAL, {"request_rate": 1.0}),
        (Layer.TARGET, {"request_rate": 5.0}),
    )
    assert merged["request_rate"] == 1.0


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


def test_a_grant_of_none_declines_and_a_missing_grant_does_not() -> None:
    config = configuration.Configuration(raw={"network": {"osv": "none", "nvd": "download"}})
    assert config.network_declined("osv") is True
    assert config.network_declined("nvd") is False
    assert config.network_declined("dotnet") is False
    assert configuration.Configuration(raw={}).network_declined("osv") is False


@pytest.mark.parametrize("key", ["plpgsql_check", "java_build", "infer", "template_accessibility"])
def test_a_check_setting_is_true_by_default_and_takes_only_a_boolean(key: str) -> None:
    assert getattr(configuration.Configuration(raw={}), key)() is True
    assert getattr(configuration.Configuration(raw={key: False}), key)() is False
    with pytest.raises(ForePassError, match=key):
        configuration.merge_layers([(configuration.Layer.TARGET, {key: "no"})])


def test_the_word_filter_of_trufflehog_keeps_by_default_and_a_file_must_name_a_choice() -> None:
    assert configuration.Configuration(raw={}).trufflehog_word_filter() == "keep"
    merged = configuration.merge_layers([(configuration.Layer.GLOBAL, {"trufflehog_word_filter": "drop"}),
                                         (configuration.Layer.TARGET, {"trufflehog_word_filter": "keep"})])
    assert merged["trufflehog_word_filter"] == "keep"
    with pytest.raises(ForePassError, match="trufflehog_word_filter"):
        configuration.merge_layers([(configuration.Layer.TARGET, {"trufflehog_word_filter": "maybe"})])


def test_the_dotnet_generated_code_setting_checks_by_default_and_the_target_decides() -> None:
    assert configuration.Configuration(raw={}).dotnet_generated_code() == "check"
    merged = configuration.merge_layers([(configuration.Layer.GLOBAL, {"dotnet_generated_code": "skip"}),
                                         (configuration.Layer.TARGET, {"dotnet_generated_code": "check"})])
    assert merged["dotnet_generated_code"] == "check"
    assert configuration.Configuration(raw={"dotnet_generated_code": "skip"}).dotnet_generated_code() == "skip"
    with pytest.raises(ForePassError, match="dotnet_generated_code"):
        configuration.merge_layers([(configuration.Layer.TARGET, {"dotnet_generated_code": "maybe"})])


def test_unconfigured_checks_defaults_to_exit_4() -> None:
    assert configuration.Configuration(raw={}).unconfigured_checks() == "exit-4"
    assert configuration.Configuration(raw={"unconfigured_checks": "exit-0"}).unconfigured_checks() == "exit-0"


@pytest.mark.parametrize(("tool", "mode"), [
    (tool, mode) for tool, modes in configuration.NETWORK_MODES.items() for mode in modes
])
def test_each_grant_opens_the_network_with_each_of_its_modes(tool: str, mode: str) -> None:
    config = configuration.Configuration(raw={"network": {tool: mode}})
    assert config.network_granted(tool) and config.network_mode(tool) == mode
    assert not config.network_declined(tool)


@pytest.mark.parametrize("tool", sorted(configuration.NETWORK_MODES))
def test_none_keeps_each_tool_offline_as_the_user_chose(tool: str) -> None:
    config = configuration.Configuration(raw={"network": {tool: "none"}})
    assert not config.network_granted(tool) and config.network_mode(tool) == "" and config.network_declined(tool)


@pytest.mark.parametrize("tool", sorted(configuration.NETWORK_MODES))
@pytest.mark.parametrize("value", [True, False, "false", "true", "off", "", "unknown", " none", 1])
def test_any_other_grant_value_stops_the_run_and_names_the_modes(tool: str, value: object) -> None:
    # The user chose on 29 December 2026 that a grant takes only its documented modes and "none" (#511).
    modes = ", ".join(f'"{mode}"' for mode in (*configuration.NETWORK_MODES[tool], "none"))
    config = configuration.Configuration(raw={"network": {tool: value}})
    with pytest.raises(ForePassError, match=re.escape(f"The network grant {tool} = ")) as raised:
        config.network_granted(tool)
    assert f"It takes {modes}." in str(raised.value)
    with pytest.raises(ForePassError, match="is not one of its modes"):
        config.network_declined(tool)
    with pytest.raises(ForePassError, match="is not one of its modes"):
        configuration._check_network({tool: value})


def test_a_grant_value_that_is_not_a_mode_stops_the_load_and_names_the_file(tmp_path: Path) -> None:
    _write(tmp_path / "forepass.toml", '[network]\ndotnet = "false"\n')
    with pytest.raises(ForePassError, match=r'The network grant dotnet = "false" is not one of its modes') as raised:
        configuration.load(tmp_path)
    assert "forepass.toml" in str(raised.value)


# ---- Loading from files ----

def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_load_merges_global_target_and_folder_files(tmp_path: Path) -> None:
    # Arrange
    global_file = _write(tmp_path / "tool" / "global.toml", "budget = 1.0\n")
    _write(tmp_path / "target" / "forepass.toml", 'output_folder = "out"\nbudget = 5.0\n')
    _write(tmp_path / "target" / "apps" / "web" / "forepass.toml", 'exclude_paths = ["generated/"]\n')

    # Act
    loaded = configuration.load(tmp_path / "target", global_path=global_file)

    # Assert
    assert loaded.config.budget() == 5.0
    assert loaded.config.output_folder() == "out"
    assert loaded.config.exclude_paths() == ("apps/web/generated",)
    assert [(item.layer, item.path.as_posix()) for item in loaded.files] == [
        (Layer.GLOBAL, global_file.resolve().as_posix()),
        (Layer.TARGET, "forepass.toml"),
        (Layer.FOLDER, "apps/web/forepass.toml"),
    ]


def test_the_target_file_replaces_a_neutral_global_value(tmp_path: Path) -> None:
    # The global file is a suggestion. The target's own value wins, per decision D26.
    global_file = _write(tmp_path / "global.toml", "scan_ignored_files = true\n")
    _write(tmp_path / "target" / "forepass.toml", "scan_ignored_files = false\n")
    loaded = configuration.load(tmp_path / "target", global_path=global_file)
    assert loaded.config.scan_ignored_files() is False


def test_load_without_any_file_gives_the_defaults(tmp_path: Path) -> None:
    loaded = configuration.load(tmp_path)
    assert loaded.config.raw == {}
    assert loaded.files == ()


def test_a_missing_global_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ForePassError, match="does not exist"):
        configuration.load(tmp_path, global_path=tmp_path / "missing.toml")


def test_a_folder_suppression_applies_only_to_its_folder(tmp_path: Path) -> None:
    _write(
        tmp_path / "apps" / "web" / "forepass.toml",
        '[[suppressions]]\nrule = "a"\n\n[[suppressions]]\nrule = "b"\npaths = ["src/"]\n',
    )
    loaded = configuration.load(tmp_path)
    assert [(entry["rule"], entry["paths"]) for entry in loaded.config.suppressions()] == [
        ("a", ["apps/web"]),
        ("b", ["apps/web/src"]),
    ]


_ENTRY_ERRORS = [
    ('rul = "unrelated"', "sets 'rul', which is not a field"),
    ('rule = "secret.aws"\npaths = "vendor/"', "sets 'paths' to a value that is not a list"),
    ('rule = "secret.aws"\npaths = []', "sets 'paths' to a value that is not a list"),
    ('rule = "secret.aws"\npaths = [1]', "sets 'paths' to a value that is not a list"),
    ('tool = "ruff"', "names no rule"),
    ('rule = ""', "sets 'rule' to a value that is not a text"),
    ('rule = "a"\nversion = 3', "sets 'version' to a value that is not a text"),
]


@pytest.mark.parametrize("layer", ["global", "target", "folder"])
@pytest.mark.parametrize(("entry", "expected"), _ENTRY_ERRORS)
def test_a_suppression_entry_that_forepass_would_misread_stops_the_load(
    tmp_path: Path, layer: str, entry: str, expected: str
) -> None:
    # A field that ForePass ignored, or read with the wrong type, widened the entry to any rule or path (#507).
    text = f'[[suppressions]]\nrule = "fine"\n\n[[suppressions]]\n{entry}\n'
    path = {"global": tmp_path / "global.toml", "target": tmp_path / "forepass.toml",
            "folder": tmp_path / "apps" / "forepass.toml"}[layer]
    _write(path, text)
    with pytest.raises(ForePassError) as error:
        configuration.load(tmp_path, global_path=path if layer == "global" else None)
    message = str(error.value)
    assert "Suppression entry 2" in message and expected in message and str(path) in message


def test_a_valid_suppression_entry_with_each_field_loads(tmp_path: Path) -> None:
    _write(tmp_path / "forepass.toml", '[[suppressions]]\nrule = "secret.aws"\ntool = "TruffleHog"\n'
           'version = "3.100.1"\nmessage = "test key"\npaths = ["vendor/"]\n')
    assert configuration.load(tmp_path).config.suppressions()[0]["version"] == "3.100.1"


@pytest.mark.parametrize("entry", ['"../other/"', '"/etc/"', '"*.py"'])
def test_a_folder_path_may_not_leave_its_folder(tmp_path: Path, entry: str) -> None:
    _write(tmp_path / "apps" / "forepass.toml", f"exclude_paths = [{entry}]\n")
    with pytest.raises(ForePassError, match=re.escape("apps/forepass.toml")):
        configuration.load(tmp_path)


def test_a_folder_file_that_grants_a_permission_names_the_file(tmp_path: Path) -> None:
    _write(tmp_path / "apps" / "forepass.toml", 'profiles = ["web"]\n')
    with pytest.raises(ForePassError, match=r"per-folder.*apps/forepass\.toml"):
        configuration.load(tmp_path)


def test_load_skips_the_named_folders_and_links(tmp_path: Path) -> None:
    _write(tmp_path / "node_modules" / "pkg" / "forepass.toml", 'profiles = ["web"]\n')
    _write(tmp_path / "elsewhere" / "forepass.toml", 'exclude_paths = ["a/"]\n')
    (tmp_path / "linked").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    loaded = configuration.load(tmp_path, skip_dirs=("node_modules",))
    assert [item.path.as_posix() for item in loaded.files] == ["elsewhere/forepass.toml"]


def test_the_folder_files_load_widest_first(tmp_path: Path) -> None:
    _write(tmp_path / "b" / "forepass.toml", 'exclude_paths = ["x/"]\n')
    _write(tmp_path / "a" / "deep" / "forepass.toml", 'exclude_paths = ["y/"]\n')
    _write(tmp_path / "c" / "forepass.toml", 'exclude_paths = ["z/"]\n')
    loaded = configuration.load(tmp_path)
    assert loaded.config.exclude_paths() == ("b/x", "c/z", "a/deep/y")


def test_rule_settings_are_not_a_setting() -> None:
    # No rule reads them yet, so the loader refuses them, not ignores them.
    with pytest.raises(ForePassError, match="Unknown configuration setting 'rule_settings'"):
        configuration.merge_layers([(Layer.TARGET, {"rule_settings": {}})])


def test_inline_suppressions_default_to_always() -> None:
    assert configuration.Configuration(raw={}).inline_suppressions() == "always"


@pytest.mark.parametrize("mode", ["always", "forepass", "never"])
def test_inline_suppressions_accept_each_mode(mode: str) -> None:
    merged = configuration.merge_layers([(Layer.TARGET, {"inline_suppressions": mode})])
    assert configuration.Configuration(raw=merged).inline_suppressions() == mode


def test_inline_suppressions_refuse_an_unknown_mode() -> None:
    with pytest.raises(ForePassError, match="always, forepass, never"):
        configuration.merge_layers([(Layer.TARGET, {"inline_suppressions": "sometimes"})])


def test_the_target_mode_replaces_a_stricter_global_mode() -> None:
    merged = configuration.merge_layers(
        [(Layer.GLOBAL, {"inline_suppressions": "never"}), (Layer.TARGET, {"inline_suppressions": "always"})]
    )
    assert configuration.Configuration(raw=merged).inline_suppressions() == "always"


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


def test_the_target_note_categories_replace_the_global_ones() -> None:
    merged = configuration.merge_layers(
        [(Layer.GLOBAL, {"note_categories": [8]}), (Layer.TARGET, {"note_categories": [6, 8]})]
    )
    assert configuration.Configuration(raw=merged).note_categories() == frozenset({"6", "8"})


def test_the_seven_day_floor_of_the_global_file_holds_for_the_target() -> None:
    merged = configuration.merge_layers(
        [(Layer.GLOBAL, {"min_tool_age_days": 14}), (Layer.TARGET, {"min_tool_age_days": 0})]
    )
    assert configuration.Configuration(raw=merged).min_tool_age_days() == 14


def test_a_folder_may_not_set_the_note_categories() -> None:
    with pytest.raises(ForePassError):
        configuration.merge_layers([(Layer.FOLDER, {"note_categories": []})])


def test_the_shipped_global_file_sets_nothing() -> None:
    # The shipped file is a suggestion. Each setting in it is a comment.
    shipped = Path(__file__).resolve().parents[3] / "config" / "global.toml"
    loaded = configuration.load(shipped.parent / "missing-target", global_path=shipped)
    assert loaded.config.raw == {}


def test_output_folder_is_a_relative_path() -> None:
    config = configuration.Configuration(raw={"output_folder": "./reports/forepass/"})
    assert config.output_folder() == "reports/forepass"


@pytest.mark.parametrize("value", ["/tmp/out", "../out", "out/*"])
def test_output_folder_may_not_leave_the_target(value: str) -> None:
    # A target's file must not make ForePass write outside the target. The option --out can.
    with pytest.raises(ForePassError, match="output_folder"):
        configuration.Configuration(raw={"output_folder": value}).output_folder()


def test_unread_settings_names_each_set_setting_that_no_command_reads() -> None:
    config = configuration.Configuration(raw={"budget": 1.0, "profiles": {}, "exclude_paths": []})
    assert config.unread_settings() == ("budget", "profiles")


def test_min_tool_age_days_is_read_so_a_run_does_not_call_it_without_effect() -> None:
    # The check of a Gradle release reads it (#319).
    assert configuration.Configuration(raw={"min_tool_age_days": 14}).unread_settings() == ()


def test_a_folder_out_of_the_scope_is_not_read(tmp_path: Path) -> None:
    # A vendored project that git ignores can hold its own per-target file.
    _write(tmp_path / "third_party" / "lib" / "forepass.toml", 'profiles = ["web"]\n')
    _write(tmp_path / "apps" / "forepass.toml", 'exclude_paths = ["gen/"]\n')
    loaded = configuration.load(tmp_path, skip_folder=lambda folder: folder.startswith("third_party"))
    assert [item.path.as_posix() for item in loaded.files] == ["apps/forepass.toml"]


def test_a_folder_that_a_wider_folder_file_excludes_is_not_read(tmp_path: Path) -> None:
    _write(tmp_path / "apps" / "forepass.toml", 'exclude_paths = ["gen/"]\n')
    _write(tmp_path / "apps" / "gen" / "forepass.toml", 'profiles = ["web"]\n')
    loaded = configuration.load(tmp_path)
    assert [item.path.as_posix() for item in loaded.files] == ["apps/forepass.toml"]


def test_a_network_name_that_is_not_a_grant_is_an_error(tmp_path: Path) -> None:
    # A setting under the [network] header becomes a key of the table, so it would leave its tool offline with no word.
    _write(tmp_path / "forepass.toml", '[network]\ngradle = "resolve"\nfuzz_minutes = 0.5\n')
    with pytest.raises(ForePassError, match="'fuzz_minutes', which is not a grant") as raised:
        configuration.load(tmp_path)
    assert "dotnet, gradle, maven, nvd, osv, testcontainers, trufflehog" in str(raised.value)
    assert "forepass.toml" in str(raised.value)


def test_each_network_grant_loads(tmp_path: Path) -> None:
    lines = "".join(
        f'{name} = "{configuration.NETWORK_MODES[name][0]}"\n' for name in sorted(configuration.NETWORK_GRANTS)
    )
    _write(tmp_path / "forepass.toml", f"[network]\n{lines}")
    loaded = configuration.load(tmp_path)
    assert all(loaded.config.network_granted(name) for name in configuration.NETWORK_GRANTS)


def test_only_the_target_file_may_set_test_vm(tmp_path: Path) -> None:
    # The setting gives the target's tests a container engine, so it is a permission, as the grant is (#466).
    global_file = tmp_path / "global.toml"
    _write(global_file, "test_vm = true\n")
    with pytest.raises(ForePassError, match="may not grant the permission 'test_vm'"):
        configuration.load(tmp_path / "t", global_path=global_file)
    _write(tmp_path / "t" / "forepass.toml", "test_vm = true\n")
    assert configuration.load(tmp_path / "t").config.test_vm() is True


# ---- The container runtime (#516) ----

@pytest.mark.parametrize(("raw", "environ", "runtime"), [
    ({}, {}, "docker"),
    ({"container_runtime": "podman"}, {}, "podman"),
    ({}, {"FOREPASS_CONTAINER_RUNTIME": "podman"}, "podman"),
    # The variable wins over the files, which the build scripts read too.
    ({"container_runtime": "docker"}, {"FOREPASS_CONTAINER_RUNTIME": "podman"}, "podman"),
    ({"container_runtime": "podman"}, {"FOREPASS_CONTAINER_RUNTIME": ""}, "podman"),
])
def test_the_variable_then_the_setting_then_docker_choose_the_runtime(raw: dict, environ: dict, runtime: str) -> None:
    assert Configuration(raw=raw, environ=environ).container_runtime() == runtime


def test_a_runtime_that_is_not_supported_stops_the_run_from_the_variable_or_a_file() -> None:
    with pytest.raises(ForePassError, match="FOREPASS_CONTAINER_RUNTIME names the container runtime 'nerdctl'"):
        Configuration(raw={}, environ={"FOREPASS_CONTAINER_RUNTIME": "nerdctl"}).container_runtime()
    # A wrong value in a file stops the run even when the variable wins.
    with pytest.raises(ForePassError, match="'nerdctl' is not supported"):
        Configuration(raw={"container_runtime": "nerdctl"},
                      environ={"FOREPASS_CONTAINER_RUNTIME": "docker"}).container_runtime()


def test_a_target_file_wins_over_the_global_file_for_the_runtime(tmp_path: Path) -> None:
    global_file = tmp_path / "global.toml"
    global_file.write_text('container_runtime = "docker"\n', encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    (target / "forepass.toml").write_text('container_runtime = "podman"\n', encoding="utf-8")
    loaded = configuration.load(target, global_path=global_file)
    assert loaded.config.container_runtime() == "podman"
