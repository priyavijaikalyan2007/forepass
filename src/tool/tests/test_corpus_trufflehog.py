# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 3c52bc33-7892-46c2-97f9-27f44ce8c3aa
# Created: 2026

# COMPONENT: ForePassCorpusTrufflehogTests
# PURPOSE: Tests of the TruffleHog cases of the fixture corpus: the draws, the near misses, the scans with the binary,
#          and the inventory (#300).
# RELATES: [[ForePassCorpusTrufflehog]] [[ForePassCorpusInventory]] [[ForePassCorpusSecrets]]
# FLOW: pytest -> draw, calibrate with a scan of its own, the inventory with an image of its own
# SECURITY: Writes only under pytest's tmp_path. No container starts. The small table names no real provider.

"""Tests of the TruffleHog cases of the fixture corpus."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from forepass.core import process
from forepass.tracks import corpus, corpus_generated, corpus_inventory, corpus_regex, corpus_secrets, corpus_trufflehog
from tool_outputs import full_lock

_PREFIX = r"(?i:demoa)(?:.|[\n\r]){0,40}?\b([a-z0-9]{32})\b"
_TABLE = {
    "version": "3.100.1",
    "detector": [
        {"name": "DemoA", "package": "pkg/detectors/demoa", "keywords": ["demoa"], "patterns": {"keyPat": _PREFIX}},
        # A pattern with no keyword in it, as some detectors write theirs.
        {"name": "DemoB", "package": "pkg/detectors/demob", "keywords": ["zzdemob"],
         "patterns": {"keyPat": r"\b(dmb_[a-z0-9]{20})\b"}},
        # A key and a user. The user's pattern matches any word after the keyword, so no break of it escapes.
        {"name": "DemoPair", "package": "pkg/detectors/demopair", "keywords": ["demopair"],
         "patterns": {"keyPat": r"(?i:demopair)(?:.|[\n\r]){0,40}?\b([A-Z0-9]{3}-[A-Z0-9]{3})\b",
                      "userPat": r"(?i:demopair)(?:.|[\n\r]){0,40}?\b([0-9a-z]{1,})\b"}},
        # Two versions of one detector share a name.
        {"name": "DemoA", "package": "pkg/detectors/demoa/v2", "keywords": ["demoa"], "patterns": {"keyPat": _PREFIX}},
    ],
}


def _detector(package: str) -> dict:
    return next(item for item in _TABLE["detector"] if item["package"] == f"pkg/detectors/{package}")


def test_a_rule_comes_from_the_detector_name_and_versions_share_it() -> None:
    assert corpus_trufflehog.rule_ids(_TABLE) == frozenset({"secret.demoa", "secret.demob", "secret.demopair"})
    assert corpus_trufflehog.file_name(_detector("demoa/v2"), ".py") == "secrets/trufflehog/demoa_v2.py"


def test_a_draw_matches_each_pattern_and_its_near_miss_matches_none() -> None:
    drawn = corpus_trufflehog.draw(_detector("demoa"), 0)
    assert drawn is not None
    pattern = re.compile(corpus_regex.to_python(_PREFIX))
    assert pattern.search(drawn.defective) and not pattern.search(drawn.clean)
    # The near miss keeps the keyword, so the detector runs on it, and breaks only the secret.
    assert drawn.defective.startswith("demoa") and drawn.clean.startswith("demoa")


def test_a_near_miss_that_another_pattern_matches_breaks_further() -> None:
    # Half of the first part, dmx_ and three letters, still matches the second pattern, so the near miss takes less.
    detector = {"name": "Two", "package": "pkg/detectors/two", "keywords": ["dmx_"],
                "patterns": {"a": r"\b(dmx_[a-z]{10})\b", "b": r"\b(dmx_[a-z]{2,})\b"}}
    drawn = corpus_trufflehog.draw(detector, 0)
    assert drawn is not None
    assert not any(re.search(pattern, drawn.clean) for pattern in detector["patterns"].values())


@pytest.mark.parametrize("attempt", range(8))
def test_a_draw_that_misses_its_own_pattern_draws_again(attempt: int) -> None:
    # A hyphen at the end leaves no word boundary, so a third of the draws miss the pattern.
    detector = {"name": "Dash", "package": "pkg/detectors/dash", "keywords": ["k"],
                "patterns": {"p": r"\b(k[ab-]{8})\b"}}
    drawn = corpus_trufflehog.draw(detector, attempt)
    assert drawn is not None and re.search(r"\b(k[ab-]{8})\b", drawn.defective)


def test_a_draw_with_no_keyword_starts_with_the_first_keyword() -> None:
    drawn = corpus_trufflehog.draw(_detector("demob"), 0)
    assert drawn is not None and drawn.defective.startswith("zzdemob = dmb_")
    assert drawn.clean.startswith("zzdemob = ")


def test_a_part_that_no_break_escapes_stays_and_another_part_breaks() -> None:
    detector = _detector("demopair")
    drawn = corpus_trufflehog.draw(detector, 0)
    assert drawn is not None
    key, user = (re.compile(corpus_regex.to_python(item)) for item in detector["patterns"].values())
    assert key.search(drawn.defective) and not key.search(drawn.clean)
    assert user.search(drawn.clean)


def test_a_detector_with_no_part_to_break_gets_no_draw() -> None:
    broad = {"name": "Broad", "package": "pkg/detectors/broad", "keywords": ["broad"],
             "patterns": {"userPat": r"(?i:broad)(?:.|[\n\r]){0,40}?\b([0-9a-z]{1,})\b"}}
    assert corpus_trufflehog.draw(broad, 0) is None
    unreadable = {"name": "Lines", "package": "pkg/detectors/lines", "keywords": ["q"], "patterns": {"p": r"q[\r\n]x"}}
    assert corpus_trufflehog.draw(unreadable, 0) is None


def test_the_alphabet_turns_to_letters_and_digits_after_one_attempt_in_each_layout() -> None:
    detector = {"name": "Punct", "package": "pkg/detectors/punct", "keywords": ["pq"],
                "patterns": {"p": r"\bpq([!-/a-z]{40})"}}
    later = corpus_trufflehog.draw(detector, len(corpus_trufflehog.LAYOUTS))
    assert later is not None and re.fullmatch(r"pq[a-z]{40}", later.defective)


_render = corpus_secrets.trufflehog_render("#", ".py")


class _Scan:
    """A scan of draws that reports each detector as its answer says, attempt by attempt.

    An answer names the cases whose lines the detector reports: "defective", "clean", or "first", which reports the
    first line of the file that holds the planted line, as TruffleHog does for a value that is not in the text.
    """

    def __init__(self, answers: dict[str, list[set[str]]]) -> None:
        self.answers = answers
        self.batches: list[list[str]] = []

    def __call__(self, files: dict[str, str]) -> list[corpus_trufflehog.Finding] | None:
        attempt = len(self.batches)
        self.batches.append(sorted(files))
        found = []
        for name, text in files.items():
            detector = next(item for item in _TABLE["detector"]
                            if corpus_trufflehog.file_name(item, ".py") == name.replace("_ok.py", ".py"))
            lines = {"defective" if case.defective else "clean": case.line
                     for case in corpus.read_cases_of_text(name, text)}
            if "defective" in lines:
                lines["first"] = 1
            plan = self.answers.get(detector["package"], [{"defective"}])
            for which in plan[min(attempt, len(plan) - 1)]:
                if which in lines:
                    found.append((detector["name"], name, lines[which]))
        return found


def test_calibration_keeps_a_draw_reported_on_its_planted_line_alone() -> None:
    scan = _Scan({"pkg/detectors/demob": [{"defective", "clean"}, {"defective"}],
                  "pkg/detectors/demopair": [set()]})
    files, failed = corpus_trufflehog.calibrate(_TABLE["detector"], _render, scan, ".py")
    assert sorted(files) == ["secrets/trufflehog/demoa.py", "secrets/trufflehog/demoa_v2.py",
                             "secrets/trufflehog/demob.py"]
    assert failed == ["pkg/detectors/demopair"]
    # Each attempt scans only the detectors that no earlier attempt satisfied.
    assert scan.batches[1] == ["secrets/trufflehog/demob.py", "secrets/trufflehog/demopair.py"]
    assert len(scan.batches) == 9 and scan.batches[3] == ["secrets/trufflehog/demopair.py"]
    # The third layout puts the near miss into a file of its own.
    assert scan.batches[2] == ["secrets/trufflehog/demopair.py", "secrets/trufflehog/demopair_ok.py"]
    # The second attempt puts each annotation on its case's line.
    assert "here-ruleid: trufflehog:secret.demob" in files["secrets/trufflehog/demob.py"]
    assert "# ruleid: trufflehog:secret.demoa\n" in files["secrets/trufflehog/demoa.py"]


def test_a_value_that_is_not_in_the_text_holds_on_the_first_line_of_a_file_of_its_own() -> None:
    scan = _Scan({"pkg/detectors/demob": [{"first"}]})
    files, failed = corpus_trufflehog.calibrate(_TABLE["detector"], _render, scan, ".py")
    assert "pkg/detectors/demob" not in failed
    reported, other = files["secrets/trufflehog/demob.py"], files["secrets/trufflehog/demob_ok.py"]
    assert reported.startswith("# zzdemob = dmb_") and "# here-ruleid: trufflehog:secret.demob\n" in reported
    assert other.startswith("# zzdemob = ") and "# here-ok: trufflehog:secret.demob\n" in other
    assert [(case.line, case.defective) for case in corpus.read_cases_of_text("a.py", other)] == [(1, False)]
    # A clean file that the binary reports fails the draw.
    scan = _Scan({"pkg/detectors/demob": [{"first", "clean"}]})
    assert "pkg/detectors/demob" in corpus_trufflehog.calibrate(_TABLE["detector"], _render, scan, ".py")[1]


def test_calibration_stops_when_the_binary_cannot_run() -> None:
    calls = []

    def scan(files: dict[str, str]) -> None:
        calls.append(files)

    files, failed = corpus_trufflehog.calibrate(_TABLE["detector"], _render, scan, ".py")
    assert files == {} and len(failed) == 4 and len(calls) == 1


def test_a_file_of_an_uncommon_provider_runs_only_in_the_full_set() -> None:
    assert corpus_secrets.is_common("githubapp", joined=True) and corpus_secrets.is_common("aws", joined=True)
    assert not corpus_secrets.is_common("agendor", joined=True) and not corpus_secrets.is_common("githubapp")
    rendered = _render("secret.demoa", "demoa.x", "demoa.y", "lines", "a.py")
    assert rendered is not None and "# corpus-set: full" in rendered["a.py"][0]
    rendered = _render("secret.demoa", "demoa.x", "demoa.y", "first", "a.py")
    assert rendered is not None and all("# corpus-set: full" in text for text, _lines in rendered.values())
    # A TruffleHog name joins its words, so githubapp belongs to a common provider.
    rendered = _render("secret.githubapp", "githubapp.x", "githubapp.y", "lines", "a.py")
    assert rendered is not None and "corpus-set" not in rendered["a.py"][0]


def test_a_first_line_that_names_a_case_of_its_own_is_not_written() -> None:
    # The value sits on the line of the annotation, so a value that reads as an annotation would change the case.
    assert corpus_secrets.render_first("trufflehog", "#", "secret.demoa", "demoa.x", True) is not None
    for value in ("x # here-ok: trufflehog:secret.demob", "x # ruleid: trufflehog:secret.demob"):
        assert corpus_secrets.render_first("trufflehog", "#", "secret.demoa", value, True) is None
    assert _render("secret.demoa", "x # here-ok: trufflehog:secret.demob", "demoa.y", "first", "a.py") is None


# ---- The inventory ----

class _Image:
    def __init__(self, stdout: str, exit_code: int = 0, logs: list[str] | None = None) -> None:
        self.stdout, self.exit_code, self.calls, self.logs = stdout, exit_code, [], logs or []

    def run(self, args: list[str], *, timeout: float | None = None) -> process.CommandResult:
        self.calls.append(list(args))
        stderr = self.logs[min(len(self.calls), len(self.logs)) - 1] if self.logs else ""
        return process.CommandResult(exit_code=self.exit_code, stdout=self.stdout, stderr=stderr)


def _finished(count: int) -> str:
    return "a log line\n" + json.dumps({"level": "info-0", "msg": "finished scanning", "chunks": 1, "bytes": count})


def _table_file(tmp_path: Path, version: str = "3.100.1") -> Path:
    path = tmp_path / corpus_trufflehog.TABLE_NAME
    path.write_text(f'version = "{version}"\n\n[[detector]]\nname = "DemoA"\npackage = "pkg/detectors/demoa"\n'
                    f'keywords = ["demoa"]\n[detector.patterns]\nkeyPat = \'{_PREFIX}\'\n', encoding="utf-8")
    return path


def test_the_trufflehog_inventory_holds_when_the_table_and_the_image_name_the_pinned_version(tmp_path: Path) -> None:
    assert full_lock().get("trufflehog").version == "3.100.1"
    image = _Image("trufflehog 3.100.1\n")
    inventory = corpus_inventory.Inventory(full_lock(), image, "docker", _table_file(tmp_path))
    assert inventory("python", "trufflehog") == frozenset({"secret.demoa"})
    assert inventory.trufflehog_table() is not None and len(image.calls) == 1
    assert image.calls[0][-1] == "--version" and "none" in image.calls[0]


@pytest.mark.parametrize(("table_version", "image_says"), [
    ("3.99.0", "trufflehog 3.100.1\n"),
    ("3.100.1", "trufflehog 3.99.0\n"),
    ("3.100.1", ""),
])
def test_a_table_or_an_image_of_another_version_gives_no_inventory(tmp_path: Path, table_version: str,
                                                                    image_says: str) -> None:
    inventory = corpus_inventory.Inventory(full_lock(), _Image(image_says), "docker",
                                           _table_file(tmp_path, table_version))
    assert inventory("python", "trufflehog") is None and inventory.trufflehog_table() is None


def test_no_table_gives_no_inventory_and_starts_no_image(tmp_path: Path) -> None:
    image = _Image("trufflehog 3.100.1\n")
    inventory = corpus_inventory.Inventory(full_lock(), image, "docker", tmp_path / "none.toml")
    assert inventory("python", "trufflehog") is None and image.calls == []
    assert corpus_inventory.Inventory(full_lock(), image, "docker").trufflehog_table() is None


def _record(detector: str, file: str, line: int) -> str:
    return json.dumps({"DetectorName": detector, "SourceMetadata": {"Data": {"Filesystem": {"file": file,
                                                                                             "line": line}}}})


def test_a_scan_of_draws_runs_offline_on_a_read_only_folder_of_the_files(tmp_path: Path) -> None:
    stdout = "\n".join(["a log line", _record("DemoA", "/scan/secrets/a.py", 5), "[1]", json.dumps({"level": "info"})])
    image = _Image(stdout)
    inventory = corpus_inventory.Inventory(full_lock(), image, "docker")
    found = inventory.trufflehog_findings(tmp_path / "draws", {"secrets/a.py": "x\n"})
    assert found == [("DemoA", "secrets/a.py", 5)]
    assert (tmp_path / "draws" / "secrets" / "a.py").read_text(encoding="utf-8") == "x\n"
    argv = image.calls[0]
    assert argv[argv.index("--network") + 1] == "none"
    assert any(item.endswith(":/scan:ro") or ("dst=/scan" in item and "readonly" in item) for item in argv), argv
    assert argv[-6:] == ["filesystem", "/scan", "--json", "--no-update", "--no-verification",
                         "--results=verified,unknown,unverified,filtered_unverified"]
    # A folder that exists is refused, so no draw of an earlier attempt mixes into the scan.
    with pytest.raises(FileExistsError):
        inventory.trufflehog_findings(tmp_path / "draws", {})


def test_a_scan_that_read_fewer_bytes_than_the_files_hold_runs_again(tmp_path: Path) -> None:
    # The host's new files can reach the container late, so the first scan read nothing.
    image = _Image(_record("DemoA", "/scan/a.py", 1), logs=[_finished(0), _finished(2)])
    inventory = corpus_inventory.Inventory(full_lock(), image, "docker")
    assert inventory.trufflehog_findings(tmp_path / "draws", {"a.py": "x\n"}) == [("DemoA", "a.py", 1)]
    assert len(image.calls) == 2


def test_a_folder_that_no_scan_reads_gives_no_findings(tmp_path: Path) -> None:
    image = _Image(_record("DemoA", "/scan/a.py", 1), logs=[_finished(0)])
    inventory = corpus_inventory.Inventory(full_lock(), image, "docker")
    assert inventory.trufflehog_findings(tmp_path / "draws", {"a.py": "x\n"}) is None
    assert len(image.calls) == corpus_inventory._SCAN_TRIES


def test_a_scan_that_fails_gives_no_findings(tmp_path: Path) -> None:
    inventory = corpus_inventory.Inventory(full_lock(), _Image("", exit_code=1), "docker")
    assert inventory.trufflehog_findings(tmp_path / "draws", {"a.py": "x\n"}) is None


# ---- The generated files ----

class _Inventory:
    def __init__(self) -> None:
        self.folders: list[Path] = []

    def trufflehog_table(self) -> dict:
        return _TABLE

    def trufflehog_findings(self, folder: Path, files: dict[str, str]) -> list[corpus_trufflehog.Finding]:
        self.folders.append(folder)
        return _Scan({})(files)


def test_the_generated_files_hold_the_draws_that_the_binary_reports(tmp_path: Path) -> None:
    copy = tmp_path / "targets" / "python"
    inventory = _Inventory()
    written = corpus_generated.write("python", copy, "full", inventory)
    assert "generated/secrets/trufflehog/demopair.py" in written
    cases = corpus.read_cases(copy)
    assert {case.rule for case in cases if case.tool == "trufflehog"} >= {"secret.demoa", "secret.demob"}
    # The draws go beside the copy, a new folder for each attempt, so the corpus run never scans them.
    assert inventory.folders == [tmp_path / "targets" / "python-trufflehog-draws" / "attempt-0"]


class _NoTable(_Inventory):
    def trufflehog_table(self) -> None:  # type: ignore[override]
        return None


@pytest.mark.parametrize("inventory", [object(), _NoTable()])
def test_an_inventory_with_no_table_writes_no_trufflehog_file(tmp_path: Path, inventory: object) -> None:
    written = corpus_generated.write("python", tmp_path, "full", inventory)
    assert not any("/trufflehog/" in path for path in written)
