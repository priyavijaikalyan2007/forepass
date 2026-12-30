# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 53001e42-d4f4-4668-b562-500e9616786e
# Created: 2026

# COMPONENT: ForePassTenantFilterCheckTests
# PURPOSE: Tests of the T03-07 check, which compares the target's vector searches with its tenant column (#473).
# RELATES: [[ForePassTenantFilterCheck]]

import json
from pathlib import Path

import pytest

from forepass.core.configuration import Configuration, Tenancy
from forepass.core.errors import ForePassError
from forepass.runners import base
from forepass.runners.code_security import tenant_filter

_SEARCH = "forepass.collect.ai.java.vector-search"
_RUNTIME = "forepass.collect.ai.java.vector-search-runtime-filter"
_TENANT = Tenancy(model="column", column="tenant_id")
_FILTERED = 'EmbeddingSearchRequest.builder().filter(metadataKey("tenant_id").isEqualTo(t)).build();'
_BARE = "EmbeddingSearchRequest.builder().queryEmbedding(e).build();"


def _plant(root: Path, lines: list[str], name: str = "S.java") -> list[tenant_filter.Site]:
    """Writes a file with one search on each line, after an import that names the library, and returns its sites."""
    (root / name).write_text("import dev.langchain4j.store.embedding.*;\n" + "\n".join(lines) + "\n", encoding="utf-8")
    return [tenant_filter.Site(_SEARCH, name, number, number) for number in range(2, len(lines) + 2)]


def _lines(outcome: tenant_filter.Outcome) -> list[int]:
    return [finding.start_line for finding in outcome.findings]


def test_three_filtered_and_one_bare_search_name_the_bare_one(tmp_path: Path) -> None:
    sites = _plant(tmp_path, [
        _FILTERED,
        'SearchRequest.builder().filterExpression("tenant_id == \'" + t + "\'").build();',
        'SearchRequest.builder().filterExpression(new FilterExpressionBuilder().eq("tenant_id", t).build()).build();',
        _BARE,
    ])
    outcome = tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT)
    assert _lines(outcome) == [5]
    finding = outcome.findings[0]
    assert finding.rule_id == tenant_filter.RULE_ID and finding.properties == {"forepass/row": "T03-07"}
    assert "3 of the 4 vector searches of the target filter on it" in finding.message
    assert "3 of the 4 vector search(es) in view filter on the tenant column tenant_id" in outcome.note


def test_no_outlier_without_a_majority(tmp_path: Path) -> None:
    # One filtered search beside two bare ones is no pattern to break, so the check reports a note only.
    outcome = tenant_filter.check(_plant(tmp_path, [_FILTERED, _BARE, _BARE]), source_root=tmp_path, tenancy=_TENANT)
    assert outcome.findings == () and "not more than the share 0.5" in outcome.note
    lower = Tenancy(model="column", column="tenant_id", outlier_share=0.0)
    sites = _plant(tmp_path, [_FILTERED, _BARE, _BARE])
    assert _lines(tenant_filter.check(sites, source_root=tmp_path, tenancy=lower)) == [3, 4]


def test_no_finding_when_no_search_or_every_search_filters(tmp_path: Path) -> None:
    none = tenant_filter.check(_plant(tmp_path, [_BARE, _BARE]), source_root=tmp_path, tenancy=_TENANT)
    assert none.findings == () and "0 of the 2 vector search(es)" in none.note
    every = tenant_filter.check(_plant(tmp_path, [_FILTERED] * 3), source_root=tmp_path, tenancy=_TENANT)
    assert every.findings == () and "It found no search without the filter" in every.note


def test_a_filter_out_of_view_is_never_a_finding(tmp_path: Path) -> None:
    lines = [
        _FILTERED,
        _FILTERED,
        # A helper call, a lambda that calls a helper, and a field that a constructor sets from a parameter.
        "EmbeddingSearchRequest.builder().filter(tenantFilters.current()).build();",
        "EmbeddingStoreContentRetriever.builder().dynamicFilter(q -> builder.build(q)).build();",
        "this.filter = filter;",
        "EmbeddingSearchRequest.builder().filter(this.filter).build();",
        # A name with two definitions, as in two methods.
        'Filter chosen = metadataKey("tenant_id").isEqualTo(t);',
        'Filter chosen = metadataKey("kind").isEqualTo(k);',
        "EmbeddingSearchRequest.builder().filter(chosen).build();",
    ]
    sites = _plant(tmp_path, lines)
    searches = [site for site in sites if site.start_line in (2, 3, 4, 5, 7, 10)]
    outcome = tenant_filter.check(searches, source_root=tmp_path, tenancy=_TENANT)
    assert outcome.findings == ()
    assert "ForePass cannot see the filter of 4 more" in outcome.note


def test_a_filter_in_view_without_the_column_is_a_finding(tmp_path: Path) -> None:
    lines = [
        _FILTERED,
        _FILTERED,
        'Filter onlyDogs = metadataKey("animal").isEqualTo("dog");',
        "EmbeddingSearchRequest.builder().filter(onlyDogs).build();",
        'EmbeddingStoreContentRetriever.builder().dynamicFilter(query -> metadataKey("year").isEqualTo(y)).build();',
        'Filter mine = metadataKey("tenant_id").isEqualTo(t);',
        "EmbeddingSearchRequest.builder().filter(mine).build();",
    ]
    sites = [site for site in _plant(tmp_path, lines) if site.start_line != 4 and site.start_line != 7]
    assert _lines(tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT)) == [5, 6]


def test_the_constructors_of_a_search(tmp_path: Path) -> None:
    lines = [
        *[_FILTERED] * 4,
        "new EmbeddingSearchRequest(embedding, 5, 0.7, null);",
        "new EmbeddingSearchRequest(embedding, 5, 0.7, scoped(t));",
        "new EmbeddingStoreContentRetriever(store, model);",
        "EmbeddingStoreContentRetriever.from(store);",
    ]
    assert _lines(tenant_filter.check(_plant(tmp_path, lines), source_root=tmp_path, tenancy=_TENANT)) == [6, 8, 9]


def test_a_filter_at_run_time_covers_an_advisor(tmp_path: Path) -> None:
    lines = [
        _FILTERED,
        _FILTERED,
        "QuestionAnswerAdvisor.builder(store).build();",
        'spec.param(QuestionAnswerAdvisor.FILTER_EXPRESSION, "tenant_id == " + t);',
    ]
    sites = _plant(tmp_path, lines)
    sites[3] = tenant_filter.Site(_RUNTIME, "S.java", 5, 5)
    outcome = tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT)
    assert outcome.findings == () and "cannot see the filter of 1 more" in outcome.note


def test_an_advisor_around_its_own_search_request_counts_once(tmp_path: Path) -> None:
    lines = [
        "import org.springframework.ai.vectorstore.SearchRequest;",
        _FILTERED,
        _FILTERED,
        "QuestionAnswerAdvisor.builder(store)",
        "    .searchRequest(SearchRequest.builder().query(q).build())",
        "    .build();",
    ]
    (tmp_path / "Advisor.java").write_text("\n".join(lines) + "\n", encoding="utf-8")
    sites = [tenant_filter.Site(_SEARCH, "Advisor.java", start, end) for start, end in ((2, 2), (3, 3), (4, 6), (5, 5))]
    assert _lines(tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT)) == [5]


def test_a_nosem_comment_hides_a_finding(tmp_path: Path) -> None:
    lines = [
        _FILTERED,
        _FILTERED,
        _FILTERED,
        f"// nosemgrep: {tenant_filter.RULE_ID}",
        _BARE,
        _BARE,
    ]
    sites = [site for site in _plant(tmp_path, lines) if site.start_line != 5]
    sites[-1] = tenant_filter.Site(_SEARCH, "S.java", 7, 7, suppressed=True)
    assert tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT).findings == ()
    assert _lines(tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT, honor_in_source=False)) == [6, 7]


def test_the_check_needs_the_tenancy_model_column(tmp_path: Path) -> None:
    sites = _plant(tmp_path, [_BARE])
    outcome = tenant_filter.check(sites, source_root=tmp_path, tenancy=None)
    assert outcome.findings == () and '[tenancy] model = "column"' in outcome.note
    assert tenant_filter.check(sites, source_root=tmp_path, tenancy=Tenancy(model="schema")) == tenant_filter.Outcome()
    assert tenant_filter.check([], source_root=tmp_path, tenancy=None) == tenant_filter.Outcome()


def test_a_search_of_another_library_is_not_a_site(tmp_path: Path) -> None:
    # Keycloak's SCIM client has a SearchRequest of its own, with a filter of another kind.
    (tmp_path / "Scim.java").write_text(
        "import org.keycloak.scim.SearchRequest;\nSearchRequest.builder().withFilter(f).build()\n", encoding="utf-8"
    )
    sites = [tenant_filter.Site(_SEARCH, "Scim.java", 2, 2)]
    assert tenant_filter.check(sites, source_root=tmp_path, tenancy=None) == tenant_filter.Outcome()


def test_a_site_outside_the_target_reads_as_empty(tmp_path: Path) -> None:
    site = tenant_filter.Site(_SEARCH, "../outside.java", 1, 1)
    (tmp_path.parent / "outside.java").write_text('filter("tenant_id")\n', encoding="utf-8")
    assert tenant_filter._text(tmp_path, site, {}) == ""


def test_collected_reads_only_the_collector_results() -> None:
    def result(rule: str, start: int, end: int, **extra: object) -> dict:
        region = {"startLine": start, "endLine": end}
        location = {"physicalLocation": {"artifactLocation": {"uri": "/scan/A.java"}, "region": region}}
        return {"ruleId": rule, "locations": [location], **extra}

    hidden = result(_SEARCH, 7, 7, suppressions=[{"kind": "inSource"}])
    stdout = json.dumps({"runs": [{"results": [result(_SEARCH, 3, 5), result("forepass.ai.java.x", 1, 1), hidden]}]})
    assert tenant_filter.collected(stdout, mount_prefix="/scan") == [
        tenant_filter.Site(_SEARCH, "A.java", 3, 5), tenant_filter.Site(_SEARCH, "A.java", 7, 7, suppressed=True)
    ]
    # A log that is not SARIF fails the check, so no search goes unchecked (#522).
    with pytest.raises(base.UnreadableOutput, match="is not JSON"):
        tenant_filter.collected("not json", mount_prefix="/scan")


@pytest.mark.parametrize(
    ("section", "error"),
    [
        ({"model": "column"}, "needs a column"),
        ({"model": "column", "column": "tenant id"}, "needs a column"),
        ({"model": "rows"}, "expects one of"),
        ({"model": "schema", "column": "tenant_id"}, "takes no column"),
        ({"model": "none", "other": 1}, "has no key 'other'"),
        ({"model": "column", "column": "t", "outlier_share": 1}, "outlier_share expects"),
        ({"model": "column", "column": "t", "outlier_share": True}, "outlier_share expects"),
        ("column", "expects a table"),
    ],
)
def test_the_tenancy_setting_is_checked(section: object, error: str) -> None:
    with pytest.raises(ForePassError, match=error):
        Configuration(raw={"tenancy": section}).tenancy()


def test_the_tenancy_setting_is_read() -> None:
    assert Configuration(raw={}).tenancy() is None
    assert Configuration(raw={"tenancy": {"model": "column", "column": "org_id", "outlier_share": 0.75}}).tenancy() == (
        Tenancy(model="column", column="org_id", outlier_share=0.75)
    )
    assert Configuration(raw={"tenancy": {"model": "none"}}).tenancy() == Tenancy(model="none")


def test_a_filter_that_joins_parts_is_out_of_view(tmp_path: Path) -> None:
    # A part out of view, such as tenantFilter or tenantClause, can hold the tenant column.
    lines = [
        *[_FILTERED] * 3,
        'EmbeddingSearchRequest.builder().filter(metadataKey("kind").isEqualTo(k).and(tenantFilter)).build();',
        "SearchRequest.builder().filterExpression(b.and(b.eq(\"kind\", k), tenantExpr).build()).build();",
        'SearchRequest.builder().filterExpression(new FilterExpressionBuilder().and(b.eq("kind", k), t)).build();',
        "SearchRequest.builder().filterExpression(\"kind == 'a' && \" + tenantClause).build();",
        'Filter joined = metadataKey("kind").isEqualTo(k).or(scope);',
        "EmbeddingSearchRequest.builder().filter(joined).build();",
    ]
    sites = [site for site in _plant(tmp_path, lines) if site.start_line != 9]
    outcome = tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT)
    assert outcome.findings == () and "cannot see the filter of 5 more" in outcome.note


def test_a_filter_at_run_time_out_of_view_covers_an_advisor(tmp_path: Path) -> None:
    lines = [
        *[_FILTERED] * 3,
        "QuestionAnswerAdvisor.builder(store).build();",
        "spec.param(QuestionAnswerAdvisor.FILTER_EXPRESSION, filters.forTenant(t));",
    ]
    sites = _plant(tmp_path, lines)
    sites[4] = tenant_filter.Site(_RUNTIME, "S.java", 6, 6)
    assert tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT).findings == ()


def test_an_advisor_and_its_search_request_on_one_line_count_once(tmp_path: Path) -> None:
    lines = [
        *[_FILTERED] * 3,
        "QuestionAnswerAdvisor.builder(store).searchRequest(SearchRequest.builder().query(q).build()).build();",
    ]
    sites = _plant(tmp_path, lines)
    sites[3] = tenant_filter.Site(_SEARCH, "S.java", 5, 5, start_column=1, end_column=101)
    sites.append(tenant_filter.Site(_SEARCH, "S.java", 5, 5, start_column=52, end_column=91))
    outcome = tenant_filter.check(sites, source_root=tmp_path, tenancy=_TENANT)
    assert _lines(outcome) == [5] and "3 of the 4 vector search(es) in view" in outcome.note
