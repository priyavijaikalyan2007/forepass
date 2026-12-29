# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b916f9ab-018a-4254-81b0-5693cd98bb18
# Created: 2026

# COMPONENT: ForePassToolsReviewed
# PURPOSE: Reads tools.reviewed.toml, the advisories of ForePass's own parts that a person reviewed, and applies it to
#   the items of `forepass tools check` (#498).
# RELATES: [[ForePassToolsCheck]] [[ForePassToolsAdvisories]] [[ForePassToolParts]]
# FLOW: tools.reviewed.toml -> load() -> apply(outcome) -> reviewed items, lapsed reviews, stale entries

"""The list of reviewed advisories for ForePass's own tools.

An advisory with no fix, or one that does not reach ForePass, fails each run
of `forepass tools check` until someone records a review of it. An entry
names the parts, their pinned version, one ID of the advisory, a reason, and
two dates:

    [[reviewed]]
    parts = ["git"]
    version = "1:2.43.0-1ubuntu7.5"
    advisory = "CVE-2026-113408"
    reason = "The image has git only so that a target's own Gradle task can read a repository."
    reviewed = 2026-12-29
    review_by = 2027-03-29

An entry covers an item when the item's IDs hold its advisory and its parts
hold each part of the item. It stops applying, and the item counts again, when
a part's pin is no longer its version, when a source names a fix past the pin,
or when its review_by date has passed. An entry that covers no item is stale.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path

from forepass.core import tool_parts
from forepass.core.errors import ForePassError
from forepass.tracks.tools_check import ADVISORY_SOURCES, Item, Outcome

FILE_NAME = "tools.reviewed.toml"
# The kinds of item that an entry of an advisory can cover.
_ADVISORY_KINDS = ("advisory", "advisory-unread")
# The kinds of item of the source "watch" that an entry of a kind can cover (#492). Each kind in _STATEFUL has a
# state, such as a new license or digest, which the entry must name.
WATCH_KINDS = ("repository-archived", "repository-inactive", "repository-moved", "repository-gone", "owner-changed",
               "license-changed", "tag-moved", "tag-gone", "image-newer-build", "image-tag-moved", "image-tag-gone",
               "maintainers-changed", "repository-deprecated", "package-deprecated")
_STATEFUL = ("repository-moved", "owner-changed", "license-changed", "tag-moved", "image-newer-build",
             "image-tag-moved", "maintainers-changed", "repository-deprecated", "package-deprecated")
_KEYS = ("parts", "version", "reason", "reviewed", "review_by")
_OPTIONAL = ("advisory", "kind", "state")
_ID = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Za-z0-9]+)+$")
# The sources whose advisories an entry can match. A stale entry counts only when each of them read each part.
_MATCHING_SOURCES = ("osv", "ghsa", "repository")


@dataclass(frozen=True)
class Review:
    """One reviewed advisory.

    Attributes:
        parts: The names of the parts in the record that it covers.
        version: Their pin when the person reviewed it: the version that the package URL gives, or an image's
            digest.
        advisory: One ID of the advisory, such as a CVE or a GHSA ID. Empty for an entry of a kind.
        kind: The kind of an item of the source "watch", such as "repository-inactive". Empty for an advisory.
        state: For a kind with a state, the state that the person reviewed, such as "Apache-2.0".
        reason: Why the advisory does not need a change now, as the person verified it.
        reviewed: The day of the review.
        review_by: The day by which someone must review it again.
    """

    parts: tuple[str, ...]
    version: str
    advisory: str
    reason: str
    reviewed: date
    review_by: date
    kind: str = ""
    state: str = ""

    @property
    def subject(self) -> str:
        """Returns what the entry reviews, such as "CVE-2026-1" or "repository-inactive"."""
        return self.advisory or self.kind


@dataclass
class Applied:
    """What the reviews did to one run.

    Attributes:
        reviewed: Each item that a review covers, with the review, which no longer counts for the exit status.
    """

    reviewed: list[tuple[Item, Review]] = field(default_factory=list)


def path_beside(lock: Path) -> Path:
    """Returns the list's path beside tools.lock."""
    return lock.parent / FILE_NAME


def load(path: Path, parts: Sequence[tool_parts.Part]) -> list[Review]:
    """Reads the list, or returns an empty one when the file does not exist.

    Raises:
        ForePassError: When the file is not valid TOML, or an entry breaks a rule.
    """
    if not path.is_file():
        return []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ForePassError(f"ForePass could not read {path.name}: {error}") from error
    unknown = sorted(set(data) - {"reviewed"})
    if unknown:
        raise ForePassError(f"{path.name} has the unknown key {unknown[0]}. It holds only [[reviewed]] entries.")
    names = {part.name for part in parts}
    reviews = []
    for number, entry in enumerate(data.get("reviewed", []), start=1):
        reviews.append(_review(entry, f"Entry {number} of {path.name}", names))
    return reviews


def _review(entry: object, label: str, names: set[str]) -> Review:
    if not isinstance(entry, dict):
        raise ForePassError(f"{label} is not a table.")
    unknown = sorted(set(entry) - set(_KEYS) - set(_OPTIONAL))
    missing = [key for key in _KEYS if key not in entry]
    if unknown or missing:
        problem = f"the unknown key {unknown[0]}" if unknown else f"no {missing[0]}"
        raise ForePassError(f"{label} has {problem}. Each entry has {', '.join(_KEYS)}, and advisory or kind.")
    if ("advisory" in entry) == ("kind" in entry):
        raise ForePassError(f"{label} names an advisory or a kind, and not both.")
    parts = entry["parts"]
    if not isinstance(parts, list) or not parts or not all(isinstance(name, str) for name in parts):
        raise ForePassError(f"{label} has no list of part names in parts.")
    strange = [name for name in parts if name not in names]
    if strange:
        raise ForePassError(f"{label} names the part {strange[0]}, which tools.parts.toml does not hold.")
    for key in ("version", "reason", *[key for key in _OPTIONAL if key in entry]):
        if not isinstance(entry[key], str) or not entry[key].strip():
            raise ForePassError(f"{label} has no text in {key}.")
    if "advisory" in entry and not _ID.fullmatch(entry["advisory"]):
        raise ForePassError(f"{label} has the advisory {entry['advisory']}, which is not an ID such as CVE-2026-1.")
    if "advisory" in entry and "state" in entry:
        raise ForePassError(f"{label} names a state, which only an entry of a kind has.")
    if "kind" in entry and entry["kind"] not in WATCH_KINDS:
        raise ForePassError(f"{label} has the kind {entry['kind']}, which is not one of {', '.join(WATCH_KINDS)}.")
    if "kind" in entry and (entry["kind"] in _STATEFUL) != ("state" in entry):
        need = "names the state that it reviewed" if entry["kind"] in _STATEFUL else "has no state"
        raise ForePassError(f"{label} has the kind {entry['kind']}, whose entry {need}.")
    for key in ("reviewed", "review_by"):
        if not isinstance(entry[key], date):
            raise ForePassError(f"{label} has no date in {key}, such as 2026-12-29.")
    if entry["review_by"] <= entry["reviewed"]:
        raise ForePassError(f"{label} has a review_by date that is not after its reviewed date.")
    return Review(parts=tuple(parts), version=entry["version"], advisory=entry.get("advisory", ""),
                  reason=entry["reason"].strip(), reviewed=entry["reviewed"], review_by=entry["review_by"],
                  kind=entry.get("kind", ""), state=entry.get("state", ""))


def apply(outcome: Outcome, reviews: Sequence[Review], parts: Sequence[tool_parts.Part], sources: Sequence[str],
          today: date, lapse_on_release: bool = True) -> Applied:
    """Moves each item that a review covers out of the items, and marks each review that no longer applies.

    Args:
        outcome: The run's outcome, whose items change.
        reviews: The list's entries.
        parts: The record's parts, for each part's pinned version.
        sources: The sources that the run read. A stale entry counts only when each advisory source read each part.
        today: The day of the run.
        lapse_on_release: Whether a release past the pin ends a review, from tools_reviewed_lapse_on_release.
    """
    versions = {part.name: pin(part) for part in parts}
    applied = Applied()
    used: set[int] = set()
    kept: list[Item] = []
    for item in outcome.items:
        index = _covering(item, reviews)
        if index is None:
            partial = _partial(item, reviews)
            if partial is not None:
                used.add(partial)
                missed = sorted(set(item.parts) - set(reviews[partial].parts))
                item = replace(item, detail=f"{item.detail} The review of {reviews[partial].reviewed.isoformat()}"
                                            f" does not name {', '.join(missed)}, so it does not cover it.")
            kept.append(item)
            continue
        used.add(index)
        review = reviews[index]
        lapse = _lapse(item, review, versions, today, lapse_on_release)
        if lapse:
            kept.append(replace(item, detail=f"{item.detail} The review of {review.reviewed.isoformat()} no longer"
                                             f" applies, since {lapse}."))
        else:
            applied.reviewed.append((item, review))
    advisories_read = all(name in sources for name in _MATCHING_SOURCES) and not any(
        entry.source in ADVISORY_SOURCES for entry in outcome.unchecked)
    watch_read = "watch" in sources and not any(entry.source == "watch" for entry in outcome.unchecked)
    for index, review in enumerate(reviews):
        if index not in used and (advisories_read if review.advisory else watch_read):
            kept.append(Item(
                kind="reviewed-stale", subject=f"the review of {review.subject} for {', '.join(review.parts)}",
                detail=f"It covers nothing that this run found, so remove it from {FILE_NAME}.",
            ))
    outcome.items = kept
    return applied


def pin(part: tool_parts.Part) -> str:
    """Returns what an entry's version names for a part: the package's version, or the image's digest."""
    return part.version if part.package else part.image.rsplit("@", 1)[-1]


def _same_subject(item: Item, review: Review) -> bool:
    if review.advisory:
        return item.kind in _ADVISORY_KINDS and review.advisory in item.ids
    return item.kind == review.kind


def _covering(item: Item, reviews: Sequence[Review]) -> int | None:
    if not item.parts:
        return None
    for index, review in enumerate(reviews):
        if _same_subject(item, review) and set(item.parts) <= set(review.parts):
            return index
    return None


def _partial(item: Item, reviews: Sequence[Review]) -> int | None:
    """Returns the review of the item that names some of its parts, but not each one."""
    for index, review in enumerate(reviews):
        if _same_subject(item, review) and set(item.parts) & set(review.parts):
            return index
    return None


def _lapse(item: Item, review: Review, versions: dict[str, str], today: date, lapse_on_release: bool) -> str:
    """Returns why a review no longer applies to an item, or empty when it still does."""
    moved = [name for name in item.parts if versions.get(name) != review.version]
    if moved:
        return f"the pin of {moved[0]} is now {versions.get(moved[0], 'gone')}, not {review.version}"
    if review.kind and item.state != review.state:
        return f"the state is now {item.state}, not {review.state}"
    if item.fixed:
        return f"a source names {item.fixed} as its fix"
    if item.fixed_commit:
        return "a commit after the pinned one fixes it"
    if item.newest and lapse_on_release:
        return f"a newer release, {item.newest}, may fix it, and tools_reviewed_lapse_on_release is true"
    if today > review.review_by:
        return f"its review_by date, {review.review_by.isoformat()}, has passed"
    return ""
