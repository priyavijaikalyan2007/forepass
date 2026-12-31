# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9ce86dc0-8e40-463f-9de7-96290a85dcda
# Created: 2026

"""Tests for the architecture rules of category 7, the [architecture] setting, and the ArchUnit and jdeps parsers."""

from pathlib import Path

import pytest

from forepass.core import sarif
from forepass.core.configuration import Configuration
from forepass.core.errors import ForePassError
from forepass.normalizer import categories
from forepass.normalizer import core as normalizer
from forepass.runners import base
from forepass.runners.code_security import architecture, archunit, jdeps

_SECTION = {
    "components": [
        {"name": "web", "java": ["com.example.web.."]},
        {"name": "service", "java": ["com.example.service.."]},
        {"name": "data", "java": ["com.example.data.."]},
        {"name": "domain", "java": ["com.example.domain"]},
        {"name": "spring-web", "java": ["org.springframework.web.."]},
    ],
    "layers": ["web", "service", "data"],
    "forbidden": [{"from": "domain", "to": ["web", "spring-web"]}],
}


def _architecture(**changes: object) -> architecture.Architecture:
    section = {**_SECTION, **changes}
    declared = Configuration(raw={"architecture": section}).architecture()
    assert declared is not None
    return declared


def _use(origin: str, target: str, *lines: int) -> architecture.Use:
    full = target if target.startswith(("java.", "org.")) else f"com.example.{target}"
    return architecture.Use(f"com.example.{origin}", full, lines)


def _rules(uses: list[architecture.Use], declared: architecture.Architecture) -> list[tuple[str, str, str]]:
    found = architecture.violations(architecture.collapse(uses), declared)
    return sorted((item.rule, item.origin.removeprefix("com.example."), item.target) for item in found)


def test_a_lower_layer_that_uses_a_higher_one_breaks_the_layers() -> None:
    found = _rules([_use("data.Repo", "web.Controller"), _use("web.Controller", "service.Orders")], _architecture())
    assert found == [("layer-violation", "data.Repo", "com.example.web.Controller")]


def test_a_skip_breaks_strict_layers_and_layers_skip_allows_it() -> None:
    skip = [_use("web.Controller", "data.Repo")]
    assert [rule for rule, _, _ in _rules(skip, _architecture())] == ["layer-violation"]
    assert _rules(skip, _architecture(layers_skip=True)) == []


def test_a_forbidden_dependency_names_a_library_component_too() -> None:
    uses = [_use("domain.Order", "org.springframework.web.bind.Annotation"), _use("domain.Order", "service.Orders")]
    found = _rules(uses, _architecture())
    assert found == [("forbidden-dependency", "domain.Order", "org.springframework.web.bind.Annotation")]


def test_an_exact_package_does_not_hold_its_subpackages() -> None:
    assert _rules([_use("domain.model.Order", "web.Controller")], _architecture()) == []


def test_the_most_exact_pattern_wins() -> None:
    components = architecture.Components(
        _architecture(
            components=[
                {"name": "web", "java": ["com.example.web.."]},
                {"name": "admin", "java": ["com.example.web.admin.."]},
                {"name": "root", "java": ["com.example.web"]},
            ],
            layers=[],
            forbidden=[],
        )
    )
    assert components.of("com.example.web.admin.Panel") == "admin"
    assert components.of("com.example.web.api.Endpoint") == "web"
    assert components.of("com.example.web.Home") == "root"
    assert components.of("com.other.Thing") is None


def test_nested_classes_join_their_top_level_class_and_their_lines() -> None:
    uses = [
        architecture.Use("com.example.data.Repo$1", "com.example.web.Controller$Inner", (9,), "Repo.java"),
        architecture.Use("com.example.data.Repo", "com.example.web.Controller", (4, 0), "Repo.java"),
        architecture.Use("com.example.data.Repo$1", "com.example.data.Repo", (3,)),
    ]
    assert architecture.collapse(uses) == [
        architecture.Use("com.example.data.Repo", "com.example.web.Controller", (4, 9), "Repo.java")
    ]


def test_a_cycle_of_components_is_one_finding_at_its_weakest_edge() -> None:
    declared = _architecture(layers=[], forbidden=[])
    uses = [
        _use("web.A", "service.S1"),
        _use("web.B", "service.S2"),
        _use("service.S1", "web.A"),
        _use("data.D", "web.A"),
    ]
    found = architecture.violations(architecture.collapse(uses), declared)
    assert len(found) == 1
    assert found[0].rule == "component-cycle"
    assert (found[0].origin, found[0].target) == ("com.example.service.S1", "com.example.web.A")
    assert found[0].key == "cycle service, web"
    assert found[0].message.startswith(
        "The 2 components service and web depend on each other in a cycle. service uses web in 1 class pair(s)."
        " web uses service in 2 class pair(s)."
    )


def test_a_large_cycle_names_its_weakest_edges_first_and_counts_the_rest() -> None:
    names = [f"c{index}" for index in range(10)]
    declared = _architecture(
        components=[{"name": name, "java": [f"com.example.{name}"]} for name in names], layers=[], forbidden=[]
    )
    uses = [_use(f"{name}.A", f"{names[(index + 1) % 10]}.A") for index, name in enumerate(names)]
    uses.append(_use("c0.B", "c1.B"))
    [found] = architecture.violations(architecture.collapse(uses), declared)
    assert "The 10 components c0, c1, c2, c3, c4, c5, c6, c7, and 2 more depend" in found.message
    assert "c1 uses c2 in 1 class pair(s)." in found.message and " The cycle has 4 more edge(s)." in found.message
    assert "c0 uses c1" not in found.message and found.key == "cycle " + ", ".join(names)


def test_strongly_connected_finds_each_group_without_recursion() -> None:
    chain = {str(index): {str(index + 1)} for index in range(5000)}
    chain["4999"] = {"0"}
    chain["a"] = {"b"}
    groups = architecture.strongly_connected(chain)
    assert sorted(len(group) for group in groups) == [5000]


def test_without_components_the_note_counts_the_package_cycles(tmp_path: Path) -> None:
    uses = [_use("a.X", "b.Y"), _use("b.Y", "a.X"), _use("c.Z", "a.X"), _use("a.X", "java.util.List")]
    result = architecture.report("archunit", "ArchUnit 1.5.1", uses, None, tmp_path, ())
    assert result.findings == []
    assert "read 3 package(s). 2 of them form 1 cycle group(s)" in result.note
    assert "Declare components in [architecture]" in result.note


def _plant(root: Path) -> tuple[tuple[str, Path | None], ...]:
    for name, text in {
        "data/Repo.java": "package com.example.data;\n\n// class Repo is here\npublic class Repo {\n}\n",
        "web/Controller.java": "package com.example.web;\n\npublic final class Controller {\n}\n",
    }.items():
        path = root / "src/main/java/com/example" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return (("src/main/java", None),)


def test_a_finding_sits_at_the_class_declaration_with_the_pair_as_its_key(tmp_path: Path) -> None:
    folders = _plant(tmp_path)
    uses = [architecture.Use("com.example.data.Repo", "com.example.web.Controller", (12, 40), "Repo.java")]
    result = architecture.report("archunit", "ArchUnit 1.5.1", uses, _architecture(), tmp_path, folders)
    [finding] = result.findings
    assert (finding.rule_id, finding.uri, finding.start_line) == (
        "archunit.layer-violation", "src/main/java/com/example/data/Repo.java", 4
    )
    assert finding.fingerprint_key == "com.example.data.Repo -> com.example.web.Controller"
    assert finding.properties == {"forepass/row": "T07-01", "forepass/issue": finding.fingerprint_key}
    assert finding.message.endswith("ArchUnit 1.5.1 read the use at line(s) 12, 40.")
    assert "The component(s) service, domain, and spring-web hold no class" in result.note


def test_a_class_with_no_source_file_is_counted_not_reported(tmp_path: Path) -> None:
    folders = _plant(tmp_path)
    uses = [architecture.Use("com.example.data.Generated", "com.example.web.Controller")]
    result = architecture.report("jdeps", "jdeps of JDK 21", uses, _architecture(), tmp_path, folders)
    assert result.findings == [] and result.no_source == 1


def test_archunit_and_jdeps_findings_of_one_pair_merge_into_one_row(tmp_path: Path) -> None:
    folders = _plant(tmp_path)
    declared = _architecture()
    pair = ("com.example.data.Repo", "com.example.web.Controller")
    results = []
    for tool, use in (
        ("archunit", architecture.Use(*pair, (12,), "Repo.java")),
        ("jdeps", architecture.Use(*pair)),
    ):
        found = architecture.report(tool, tool, [use], declared, tmp_path, folders).findings
        log = sarif.build_log(tool, found)
        results.append(base.RunnerResult(tool_id=tool, status=base.RunnerStatus.RAN, sarif=log, message=""))
    [merged] = normalizer.normalize(results, categories=categories.CategoryMap()).merged()
    assert merged.tools == ("archunit", "jdeps")
    assert merged.rule_ids == ("archunit.layer-violation", "jdeps.layer-violation")
    assert merged.category == "7"


def test_the_setting_reads_components_layers_and_forbidden_dependencies() -> None:
    declared = _architecture()
    assert [component.name for component in declared.components][:3] == ["web", "service", "data"]
    assert declared.layers == ("web", "service", "data") and declared.layers_skip is False
    assert declared.forbidden[0].origin == "domain" and declared.forbidden[0].targets == ("web", "spring-web")
    assert Configuration(raw={}).architecture() is None


@pytest.mark.parametrize(
    ("section", "words"),
    [
        ("web", "expects a table"),
        ({"layer": []}, "has no key 'layer'"),
        ({"components": [{"name": "web"}]}, "needs java"),
        ({"components": [{"name": "web", "java": ["com.example.web..."]}]}, "needs java"),
        ({"components": [{"name": "web", "java": ["a.b\n"]}]}, "needs java"),
        ({"components": [{"name": "1web", "java": ["a"]}]}, "needs a name"),
        ({"components": [{"name": "web", "java": ["a"]}, {"name": "web", "java": ["b"]}]}, "twice"),
        ({"components": [{"name": "web", "java": ["a"]}, {"name": "api", "java": ["a"]}]}, "both name 'a'"),
        ({"components": [{"name": "web", "java": ["a"], "python": ["a"]}]}, "no key 'python'"),
        ({"components": [{"name": "web", "java": ["a"]}], "layers": ["web", "data"]}, "'data', which is not"),
        ({"components": [{"name": "web", "java": ["a"]}], "layers": ["web"]}, "two layers or more"),
        ({"components": [{"name": "web", "java": ["a"]}], "layers_skip": "yes"}, "true or false"),
        ({"components": [{"name": "web", "java": ["a"]}], "forbidden": [{"from": "web", "to": []}]}, "needs to"),
        ({"components": [{"name": "web", "java": ["a"]}], "forbidden": [{"from": "web", "to": ["web"]}]}, "as well"),
        ({"components": [{"name": "web", "java": ["a"]}], "forbidden": [{"from": "api", "to": ["web"]}]}, "needs from"),
    ],
)
def test_the_setting_rejects_a_bad_section(section: object, words: str) -> None:
    with pytest.raises(ForePassError, match=words):
        Configuration(raw={"architecture": section}).architecture()


def test_archunit_output_is_parsed_and_needs_its_count() -> None:
    stdout = (
        '{"classes":2}\n'
        '{"origin":"a.B","target":"c.D","lines":[3,7],"source":"B.java"}\n'
        '{"origin":"a.B$1","target":"c.E","lines":[],"source":null}\n'
        "SLF4J: a warning\n"
    )
    assert archunit.parse(stdout) == (
        2,
        [architecture.Use("a.B", "c.D", (3, 7), "B.java"), architecture.Use("a.B$1", "c.E", (), None)],
    )
    assert archunit.parse('{"origin":"a.B","target":"c.D"}\n') is None


def test_jdeps_output_is_split_by_module_and_a_failed_module_is_named() -> None:
    stdout = (
        "c -> java.base\n"
        "   a.web.W                     -> a.data.D                     c\n"
        "   a.web.W$1                   -> java.lang.Object             java.base\n"
        "@@forepass-module 1 0\n"
        'Exception in thread "main" java.lang.module.FindException: Module x not found, required by y\n'
        "\tat java.base/java.lang.module.Resolver.findFail(Resolver.java:892)\n"
        "   a.lost.L                    -> a.data.D                     c\n"
        "@@forepass-module 2 1\n"
    )
    uses, failed = jdeps.parse(stdout, 3)
    assert uses == [architecture.Use("a.web.W", "a.data.D"), architecture.Use("a.web.W$1", "java.lang.Object")]
    assert failed[2].startswith('Exception in thread "main" java.lang.module.FindException')
    assert failed[3] == "jdeps did not finish"


def _results(tmp_path: Path, uses: dict[str, list[architecture.Use]], declared: architecture.Architecture):
    folders = _plant(tmp_path)
    results = []
    for tool, tool_uses in uses.items():
        found = architecture.report(tool, tool, tool_uses, declared, tmp_path, folders).findings
        log = sarif.build_log(tool, found)
        results.append(base.RunnerResult(tool_id=tool, status=base.RunnerStatus.RAN, sarif=log, message=""))
    return results


def test_a_forepass_comment_at_a_class_hides_each_pair_of_its_rule_and_the_twin_tool(tmp_path: Path) -> None:
    uses = [
        architecture.Use("com.example.data.Repo", "com.example.web.Controller"),
        architecture.Use("com.example.data.Repo", "com.example.web.Page"),
    ]
    results = _results(tmp_path, {"archunit": uses, "jdeps": uses}, _architecture())
    comment = sarif.Finding(
        rule_id="forepass.suppression-comment", message="m", uri="src/main/java/com/example/data/Repo.java",
        start_line=3, properties={"forepass/has_reason": True, "forepass/suppresses": "archunit.layer-violation"},
    )
    log = sarif.build_log("forepass", [comment])
    results.append(base.RunnerResult(tool_id="forepass", status=base.RunnerStatus.RAN, sarif=log, message=""))
    report = normalizer.normalize(results, honor_forepass_comments=True)
    left = sorted(item.result["ruleId"] for item in report.findings if item.tool_name != "forepass")
    assert left == []


def test_a_cycle_that_the_tools_count_differently_stays_two_rows(tmp_path: Path) -> None:
    declared = _architecture(layers=[], forbidden=[])
    pair = [_use("data.Repo", "web.Controller"), _use("web.Controller", "data.Repo")]
    # jdeps reads one more use, a constant, so its fewest class pairs are the other way, at another class.
    extra = [*pair, _use("data.Repo", "web.Page")]
    results = _results(tmp_path, {"archunit": pair, "jdeps": extra}, declared)
    merged = normalizer.normalize(results).merged()
    assert sorted((item.tools, item.uri.rsplit("/", 1)[1]) for item in merged) == [
        (("archunit",), "Repo.java"), (("jdeps",), "Controller.java")
    ]
