# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e8b5eec8-d610-48d4-aad8-3e8b965f184e
# Created: 2026

# COMPONENT: ForePassOpengrepImageTests
# PURPOSE: Runs the pinned Opengrep image on the planted cases of the ForePass Java and Keycloak rules, and checks
#   each finding's line, taxonomy row, and level as the ForePass runner reports them.
# RELATES: [[ForePassOpengrepRunner]] [[ForePassOpengrepJavaRules]] [[ForePassOpengrepKeycloakRules]]
# FLOW: pytest -> planted cases copied to a temporary target -> opengrep test, and the real OpengrepRunner -> results
# SECURITY: Runs only when FOREPASS_IMAGE_TESTS=1, offline, on the planted cases under pytest's temporary folder.

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from forepass.core import output_layout, process, tool_lock
from forepass.core.configuration import Configuration
from forepass.normalizer import categories
from forepass.runners import base
from forepass.runners.code_security import opengrep

pytestmark = pytest.mark.skipif(
    os.environ.get("FOREPASS_IMAGE_TESTS") != "1", reason="Set FOREPASS_IMAGE_TESTS=1 to run the image tests."
)

_ROOT = Path(__file__).resolve().parents[3]
_LOCK = tool_lock.load(_ROOT / "tools.lock")
_RULES = _ROOT / "rules" / "opengrep"
_PACKS = ("forepass-java", "forepass-keycloak", "forepass-ai-java")
_RULE_ID_MARK = re.compile(r"//\s*ruleid:\s*(\S+)")


def _planted(name: str) -> set[tuple[str, int]]:
    """Returns each (rule, line) that a planted file marks, from its "ruleid" comments on the line above.

    A collector rule of row T03-07 stays out of the report, so its marks are left out too.
    """
    lines = (_RULES / "forepass" / f"{name}.java").read_text(encoding="utf-8").splitlines()
    marks = ((number, _RULE_ID_MARK.search(line)) for number, line in enumerate(lines, 1))
    return {(match.group(1), number + 1) for number, match in marks
            if match and not match.group(1).startswith("forepass.collect.")}


def _severities(name: str) -> dict[str, str]:
    """Returns the severity of each rule in a ForePass rule file."""
    document = yaml.safe_load((_RULES / "forepass" / f"{name}.yaml").read_text(encoding="utf-8"))
    return {rule["id"]: rule["severity"] for rule in document["rules"]}


def _rows(name: str) -> dict[str, str]:
    """Returns the forepass-row of each rule in a ForePass rule file."""
    document = yaml.safe_load((_RULES / "forepass" / f"{name}.yaml").read_text(encoding="utf-8"))
    # A collector rule of row T03-07 has no row, since its results stay out of the report.
    return {rule["id"]: rule["metadata"]["forepass-row"] for rule in document["rules"] if "metadata" in rule}


def test_opengrep_test_passes_each_planted_and_safe_case(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    for name in _PACKS:
        for suffix in (".yaml", ".java"):
            shutil.copy(_RULES / "forepass" / f"{name}{suffix}", rules)
    done = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "-e", "HOME=/tmp",
         "-u", f"{os.getuid()}:{os.getgid()}", "-v", f"{rules}:/r:ro", "--entrypoint", "opengrep",
         _LOCK.get("opengrep").source, "test", "/r"],
        capture_output=True, text=True, check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "All tests passed" in done.stdout


def test_the_runner_reports_each_planted_case_with_its_row_and_level(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    for name in _PACKS:
        shutil.copy(_RULES / "forepass" / f"{name}.java", target / f"{name}.java")
    runner = opengrep.OpengrepRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), rules_dir=_RULES)
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    result = runner.run(base.RunnerContext(target_path=target, layout=layout, inline_suppressions="always"))
    assert result.status is base.RunnerStatus.RAN, result.message

    rows = {rule: row for name in _PACKS for rule, row in _rows(name).items()}
    severities = {rule: severity for name in _PACKS for rule, severity in _severities(name).items()}
    found: dict[str, set[tuple[str, int]]] = {name: set() for name in _PACKS}
    for item in result.sarif["runs"][0]["results"]:
        rule_id = item["ruleId"]
        if rule_id not in rows:
            continue
        uri = item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        line = item["locations"][0]["physicalLocation"]["region"]["startLine"]
        found[Path(uri).stem].add((rule_id, line))
        assert item["properties"]["forepass/row"] == rows[rule_id]
        # Category 8 is a note category by default, so the timeout rule of row T08-03 gives notes. A rule of
        # severity INFO, such as the token rule, gives notes too.
        note = categories.row_category(rows[rule_id]) == "8" or severities[rule_id] == "INFO"
        expected = "note" if note else "warning"
        assert item["level"] == expected, rule_id
    for name in _PACKS:
        assert found[name] == _planted(name)
    assert {rule for name in _PACKS for rule, _ in _planted(name)} == set(rows)


def test_the_note_names_a_rule_that_does_not_load_and_a_file_that_does_not_parse(tmp_path: Path) -> None:
    # Each hides part of the scan, so the note says so (#485). ForePass's own rule set loads with no error.
    target = tmp_path / "target"
    target.mkdir()
    # Java 25 lets a statement come before super(...). Opengrep 2.2.0 does not parse it there.
    (target / "Broken.java").write_text(
        "class Broken extends Base {\n  Broken(Object config) {\n"
        "    var x = java.util.Set.of(1).stream().map(o -> (o == null) ? \"\" : o.toString()).toList();\n"
        "    super(config, x);\n  }\n}\n",
        encoding="utf-8",
    )
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout)
    runner = opengrep.OpengrepRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), rules_dir=_RULES)
    result = runner.run(context)
    assert result.status is base.RunnerStatus.RAN, result.message
    assert "did not load" not in result.message, result.message
    assert "could not fully parse 1 file(s), so it skipped part of each, such as Broken.java" in result.message

    rules = tmp_path / "rules"
    shutil.copytree(_RULES, rules)
    (rules / "forepass" / "broken-rule.yaml").write_text(
        "rules:\n  - id: broken\n    mode: join\n    severity: ERROR\n    message: m\n    join: {}\n", encoding="utf-8"
    )
    runner = opengrep.OpengrepRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), rules_dir=rules)
    result = runner.run(context)
    assert "1 rule file(s) did not load, so their rules did not run: forepass/broken-rule.yaml" in result.message


def test_a_taint_rule_follows_request_data_into_another_file(tmp_path: Path) -> None:
    # `opengrep test` reads one file at a time. The runner passes --enable-interfile, so a value of a controller
    # reaches a system message that a service in another file builds (#473).
    target = tmp_path / "target"
    target.mkdir()
    (target / "AskController.java").write_text(
        "package demo;\n\nimport org.springframework.web.bind.annotation.RequestParam;\n\n"
        "public class AskController {\n  private final PromptService prompts = new PromptService();\n\n"
        "  public Object ask(@RequestParam String persona) {\n    return prompts.system(persona);\n  }\n}\n",
        encoding="utf-8",
    )
    (target / "PromptService.java").write_text(
        "package demo;\n\nimport dev.langchain4j.data.message.SystemMessage;\n\n"
        "public class PromptService {\n  public SystemMessage system(String persona) {\n"
        "    return SystemMessage.from(\"You are \" + persona + \".\");\n  }\n}\n",
        encoding="utf-8",
    )
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    runner = opengrep.OpengrepRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), rules_dir=_RULES)
    result = runner.run(base.RunnerContext(target_path=target, layout=layout))
    found = {
        (item["ruleId"], item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         item["locations"][0]["physicalLocation"]["region"]["startLine"])
        for item in result.sarif["runs"][0]["results"]
    }
    assert ("forepass.ai.java.request-data-in-system-prompt", "PromptService.java", 7) in found, found


def test_in_the_cross_file_mode_a_lambda_in_a_field_initializer_is_out_of_view(tmp_path: Path) -> None:
    # The docs say that Opengrep 2.2.0 does not read a lambda in a field's initializer in the cross-file mode. When a
    # later version reads it, this test fails, and the docs change with it.
    target = tmp_path / "target"
    target.mkdir()
    run = "        try { return Runtime.getRuntime().exec(input).toString(); } catch (Exception e) { return \"\"; }\n"
    (target / "Tools.java").write_text(
        "import org.springframework.ai.tool.function.FunctionToolCallback;\n\nclass Tools {\n"
        "    FunctionToolCallback fieldTool = FunctionToolCallback.builder(\"run\", (String input) -> {\n" + run +
        "    }).build();\n\n    FunctionToolCallback methodTool() {\n"
        "        return FunctionToolCallback.builder(\"run\", (String input) -> {\n" + run + "        }).build();\n"
        "    }\n}\n",
        encoding="utf-8",
    )
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    runner = opengrep.OpengrepRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), rules_dir=_RULES)
    result = runner.run(base.RunnerContext(target_path=target, layout=layout))
    lines = {item["locations"][0]["physicalLocation"]["region"]["startLine"]
             for item in result.sarif["runs"][0]["results"]
             if item["ruleId"] == "forepass.ai.java.tool-argument-in-dangerous-call"}
    # The call in the callback that a method builds is on line 10, and the one in the field's callback is on line 5.
    assert lines == {10}, lines


_TENANT_SEARCHES = """package demo;

import static dev.langchain4j.store.embedding.filter.MetadataFilterBuilder.metadataKey;

import dev.langchain4j.data.embedding.Embedding;
import dev.langchain4j.data.segment.TextSegment;
import dev.langchain4j.store.embedding.EmbeddingSearchRequest;
import dev.langchain4j.store.embedding.EmbeddingStore;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;

public class Searches {
  private EmbeddingStore<TextSegment> store;
  private VectorStore vectors;

  public Object orders(Embedding question, String tenant) {
    return store.search(EmbeddingSearchRequest.builder()
        .queryEmbedding(question)
        .filter(metadataKey("tenant_id").isEqualTo(tenant))
        .build());
  }

  public Object invoices(String question, String tenant) {
    return vectors.similaritySearch(SearchRequest.builder()
        .query(question)
        .filterExpression("tenant_id == '" + tenant + "'")
        .build());
  }

  public Object tickets(Embedding question, String tenant) {
    return store.search(EmbeddingSearchRequest.builder()
        .queryEmbedding(question)
        .filter(metadataKey("tenant_id").isEqualTo(tenant).and(metadataKey("open").isEqualTo(true)))
        .build());
  }

  public Object contracts(Embedding question) {
    return store.search(EmbeddingSearchRequest.builder()
        .queryEmbedding(question)
        .maxResults(5)
        .build());
  }

  public Object notes(String question) {
    return vectors.similaritySearch(question);
  }
}
"""


_TENANT_ADVISORS = """package demo;

import static dev.langchain4j.store.embedding.filter.MetadataFilterBuilder.metadataKey;

import dev.langchain4j.store.embedding.EmbeddingSearchRequest;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.chat.client.advisor.vectorstore.QuestionAnswerAdvisor;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;

public class Advisors {
  private VectorStore vectors;
  private ChatClient chat;
  private TenantFilters filters;

  public String answer(String question, String tenant) {
    QuestionAnswerAdvisor advisor = QuestionAnswerAdvisor.builder(vectors)
        .searchRequest(SearchRequest.builder()
            .topK(4)
            .build())
        .build();
    return chat.prompt()
        .user(question)
        .advisors(advisor)
        .advisors(a -> a.param(QuestionAnswerAdvisor.FILTER_EXPRESSION, filters.forTenant(tenant)))
        .call()
        .content();
  }

  public Object one(String tenant) {
    return EmbeddingSearchRequest.builder().filter(metadataKey("tenant_id").isEqualTo(tenant)).build();
  }

  public Object two(String tenant) {
    return EmbeddingSearchRequest.builder().filter(metadataKey("tenant_id").isEqualTo(tenant)).build();
  }
}
"""


def test_the_tenant_check_names_a_search_without_the_tenant_filter(tmp_path: Path) -> None:
    # Three searches filter on tenant_id, and two do not (#473). The collector rules stay out of the report.
    target = tmp_path / "target"
    target.mkdir()
    (target / "Searches.java").write_text(_TENANT_SEARCHES, encoding="utf-8")
    layout = output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    context = base.RunnerContext(target_path=target, layout=layout)
    config = Configuration(raw={"tenancy": {"model": "column", "column": "tenant_id"}})
    result = opengrep.OpengrepRunner(_LOCK, config, process.SubprocessRunner(), rules_dir=_RULES).run(context)
    items = result.sarif["runs"][0]["results"]
    found = sorted(item["locations"][0]["physicalLocation"]["region"]["startLine"] for item in items
                   if item["ruleId"] == "forepass.ai.java.vector-search-without-tenant-filter")
    assert found == [38, 45], result.message
    assert not any(item["ruleId"].startswith("forepass.collect.") for item in items)
    assert all(item["properties"]["forepass/row"] == "T03-07" for item in items if "tenant" in item["ruleId"])

    # An advisor around a search request, on several lines, that takes its filter at run time is out of view. Two
    # more filtered searches keep the majority.
    (target / "Advisors.java").write_text(_TENANT_ADVISORS, encoding="utf-8")
    result = opengrep.OpengrepRunner(_LOCK, config, process.SubprocessRunner(), rules_dir=_RULES).run(context)
    found = sorted((item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                    item["locations"][0]["physicalLocation"]["region"]["startLine"])
                   for item in result.sarif["runs"][0]["results"] if "tenant-filter" in item["ruleId"])
    assert found == [("Searches.java", 38), ("Searches.java", 45)], result.message
    assert "5 of the 7 vector search(es) in view filter on the tenant column tenant_id, and ForePass cannot see the" \
        " filter of 1 more" in result.message
    (target / "Advisors.java").unlink()

    without = opengrep.OpengrepRunner(_LOCK, Configuration(raw={}), process.SubprocessRunner(), rules_dir=_RULES)
    result = without.run(context)
    assert "ForePass found 5 vector search(es). The tenant check, row T03-07, runs only with" in result.message
