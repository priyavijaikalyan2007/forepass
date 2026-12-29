# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 68d3f01f-7538-4ef2-bd65-194dd8d4c891
# Created: 2026

# COMPONENT: ForePassToolsReviewedTests
# PURPOSE: Tests the list of reviewed advisories of `forepass tools check`: its rules, each way that an entry stops
#   applying, stale entries, and the real file against the real record (#498).
# RELATES: [[ForePassToolsReviewed]] [[ForePassToolsCheck]]

import json
from datetime import date
from pathlib import Path

import pytest

from forepass.core import tool_parts
from forepass.core.errors import ForePassError
from forepass.tracks import tools_check, tools_reviewed
from forepass.tracks.tools_check import Item, Outcome, Unchecked

_ROOT = Path(__file__).resolve().parents[3]
_TODAY = date(2026, 12, 29)
_GIT = tool_parts.Part(name="git", used_by=("java-build",), named_in=("x",),
                       package="pkg:deb/ubuntu/git@1:2.43.0-1ubuntu7.5?distro=noble")
_ALL = ["osv", "ghsa", "repository", "nvd", "kev"]


def _entry(**changes: object) -> str:
    values = {"parts": '["git"]', "version": '"1:2.43.0-1ubuntu7.5"', "advisory": '"CVE-2026-113408"',
              "reason": '"The task is the target\'s own code."', "reviewed": "2026-12-29", "review_by": "2027-03-29"}
    values.update({key: str(value) for key, value in changes.items()})
    return "[[reviewed]]\n" + "".join(f"{key} = {value}\n" for key, value in values.items() if value != "-")


def _load(tmp_path: Path, text: str) -> list[tools_reviewed.Review]:
    path = tmp_path / tools_reviewed.FILE_NAME
    path.write_text(text, encoding="utf-8")
    return tools_reviewed.load(path, [_GIT])


def _item(**changes: object) -> Item:
    values: dict[str, object] = {"kind": "advisory", "subject": "git 1:2.43.0-1ubuntu7.5, a part of java-build",
                                 "detail": "CVE-2026-113408, UBUNTU-CVE-2026-113408: Path traversal in Git.",
                                 "parts": ("git",), "ids": ("CVE-2026-113408", "UBUNTU-CVE-2026-113408")}
    values.update(changes)
    return Item(**values)


def _apply(items: list[Item], reviews: list[tools_reviewed.Review], parts: list[tool_parts.Part] | None = None,
           today: date = _TODAY, sources: list[str] | None = None,
           unchecked: list[Unchecked] | None = None) -> tuple[Outcome, tools_reviewed.Applied]:
    outcome = Outcome(items=list(items), unchecked=list(unchecked or []))
    applied = tools_reviewed.apply(outcome, reviews, parts or [_GIT], sources or _ALL, today)
    return outcome, applied


def test_a_missing_file_is_an_empty_list(tmp_path: Path) -> None:
    assert tools_reviewed.load(tmp_path / tools_reviewed.FILE_NAME, [_GIT]) == []


@pytest.mark.parametrize(("changes", "message"), [
    ({"parts": '["gitt"]'}, "names the part gitt, which tools.parts.toml does not hold"),
    ({"parts": "[]"}, "no list of part names"),
    ({"advisory": '"a typo"'}, "not an ID such as CVE-2026-1"),
    ({"reason": '"  "'}, "no text in reason"),
    ({"reviewed": '"yesterday"'}, "no date in reviewed"),
    ({"review_by": "2026-12-28"}, "not after its reviewed date"),
    ({"review_by": "-"}, "has no review_by"),
    ({"note": '"x"'}, "the unknown key note"),
])
def test_an_entry_that_breaks_a_rule_stops_the_command(tmp_path: Path, changes: dict[str, str], message: str) -> None:
    with pytest.raises(ForePassError, match=message):
        _load(tmp_path, _entry(**changes))


def test_a_review_moves_its_advisory_out_of_the_items(tmp_path: Path) -> None:
    reviews = _load(tmp_path, _entry())
    outcome, applied = _apply([_item(), _item(ids=("CVE-2026-114466",), detail="Another one.")], reviews)
    assert [item.detail for item in outcome.items] == ["Another one."]
    assert [(item.ids[0], review.advisory) for item, review in applied.reviewed] == [
        ("CVE-2026-113408", "CVE-2026-113408")]


def test_a_review_no_longer_applies_when_the_pin_moves_a_fix_appears_or_its_date_passes(tmp_path: Path) -> None:
    reviews = _load(tmp_path, _entry())
    moved = tool_parts.Part(name="git", used_by=("java-build",), named_in=("x",),
                            package="pkg:deb/ubuntu/git@1:2.43.0-1ubuntu7.6?distro=noble")
    cases = [
        (_apply([_item()], reviews, parts=[moved]),
         "since the pin of git is now 1:2.43.0-1ubuntu7.6, not 1:2.43.0-1ubuntu7.5."),
        (_apply([_item(fixed="1:2.43.0-1ubuntu7.6")], reviews), "since a source names 1:2.43.0-1ubuntu7.6 as its fix."),
        (_apply([_item()], reviews, today=date(2027, 3, 30)), "since its review_by date, 2027-03-29, has passed."),
        (_apply([_item(fixed_commit=True)], reviews), "since a commit after the pinned one fixes it."),
        (_apply([_item(newest="1:2.44.0-1")], reviews),
         "since a newer release, 1:2.44.0-1, may fix it, and tools_reviewed_lapse_on_release is true."),
    ]
    for (outcome, applied), reason in cases:
        assert applied.reviewed == []
        (item,) = outcome.items
        assert item.detail.endswith(f"The review of 2026-12-29 no longer applies, {reason}"), item.detail
    # With the setting off, a newer release leaves the review in place.
    outcome = Outcome(items=[_item(newest="1:2.44.0-1")])
    assert len(tools_reviewed.apply(outcome, reviews, [_GIT], _ALL, _TODAY, lapse_on_release=False).reviewed) == 1
    # On its review_by date, it still applies.
    assert _apply([_item()], reviews, today=date(2027, 3, 29))[0].items == []


def test_an_entry_covers_a_merged_item_only_when_it_names_each_part(tmp_path: Path) -> None:
    jars = [tool_parts.Part(name=name, used_by=("pit",), named_in=("x",), package=f"pkg:maven/org.ow2.asm/{name}@9.11")
            for name in ("asm", "asm-tree")]
    merged = _item(parts=("asm", "asm-tree"), ids=("CVE-2026-112046",), detail="ASM.")
    path = tmp_path / tools_reviewed.FILE_NAME
    one = _entry(parts='["asm"]', version='"9.11"', advisory='"CVE-2026-112046"')
    path.write_text(one, encoding="utf-8")
    outcome, _ = _apply([merged], tools_reviewed.load(path, jars), parts=jars)
    assert [item.detail for item in outcome.items] == [
        "ASM. The review of 2026-12-29 does not name asm-tree, so it does not cover it."]
    path.write_text(one.replace('["asm"]', '["asm", "asm-tree"]'), encoding="utf-8")
    outcome, applied = _apply([merged], tools_reviewed.load(path, jars), parts=jars)
    assert outcome.items == [] and len(applied.reviewed) == 1


def test_an_entry_that_covers_nothing_is_stale_only_when_each_advisory_source_read_each_part(tmp_path: Path) -> None:
    reviews = _load(tmp_path, _entry())
    outcome, _ = _apply([], reviews)
    assert [(item.kind, item.subject) for item in outcome.items] == [
        ("reviewed-stale", "the review of CVE-2026-113408 for git")]
    assert _apply([], reviews, sources=["osv", "kev"])[0].items == []
    failed = [Unchecked(subject="git", source="osv", reason="no answer")]
    assert _apply([], reviews, unchecked=failed)[0].items == []
    # A failure of a source that finds no advisory does not hide a stale entry.
    other = [Unchecked(subject="the catalog", source="ubuntu", reason="no answer")]
    assert len(_apply([], reviews, unchecked=other)[0].items) == 1


def test_a_review_never_covers_another_kind_of_item(tmp_path: Path) -> None:
    reviews = _load(tmp_path, _entry())
    pin = _item(kind="newer-build")
    outcome, applied = _apply([pin], reviews)
    assert pin in outcome.items and applied.reviewed == []


def test_the_report_and_its_data_name_each_reviewed_advisory(tmp_path: Path) -> None:
    config = tmp_path / "global.toml"
    config.write_text("tools_check_network = true\n", encoding="utf-8")
    record = {"results": [{"vulns": [{"id": "UBUNTU-CVE-2026-113408"}]}]}
    advisory = {"id": "UBUNTU-CVE-2026-113408", "upstream": ["CVE-2026-113408"], "summary": "Path traversal in Git",
                "affected": [{"package": {"name": "git", "ecosystem": "Ubuntu:24.04:LTS"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}

    class _Osv:
        def post(self, url: str, body: bytes, **kwargs: object) -> bytes:
            return json.dumps(record).encode()

        def get(self, url: str, **kwargs: object) -> bytes:
            if url.endswith("/vulns/UBUNTU-CVE-2026-113408"):
                return json.dumps(advisory).encode()
            raise tools_check.http_fetch.FetchError("no answer")

    out = tmp_path / "out"
    outcome = tools_check.run_tools_check(out=str(out), global_config=str(config), sources=["osv"], fetcher=_Osv(),
                                          github_fetcher=_Osv(), parts=[_GIT], environ={}, today=_TODAY,
                                          reviews=_load(tmp_path, _entry()))
    assert outcome.items == [] and outcome.exit_code == tools_check.EXIT_CLEAN
    assert "## Reviewed" in outcome.report
    assert ("Reviewed on 2026-12-29: The task is the target's own code. Review it again by 2027-03-29."
            in outcome.report)
    data = json.loads((out / tools_check.DATA_NAME).read_text(encoding="utf-8"))
    assert data["reviewed"][0]["review"]["review_by"] == "2027-03-29"


def test_the_real_list_matches_the_real_record() -> None:
    parts = tool_parts.load(_ROOT / tool_parts.FILE_NAME)
    reviews = tools_reviewed.load(_ROOT / tools_reviewed.FILE_NAME, parts)
    versions = {part.name: tools_reviewed.pin(part) for part in parts}
    for review in reviews:
        assert all(versions[name] == review.version for name in review.parts), review
        assert len(review.reason) > 40, review
