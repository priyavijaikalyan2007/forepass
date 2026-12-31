# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 1a4fe225-ad2a-427c-b7d3-c82a87a0b193
# Created: 2026

# COMPONENT: ForePassCorpusTrufflehogTableTests
# PURPOSE: Tests of the script that derives the table of TruffleHog's detectors from a checkout of its source (#300).
# RELATES: [[ForePassCorpusTrufflehogTable]] [[ForePassCorpusTrufflehog]]
# FLOW: pytest -> a small checkout of its own, in Go -> enabled_packages, read_detector, main -> the table
# SECURITY: Writes only under pytest's tmp_path. The small checkout is this test's own Go, and no part of TruffleHog.

"""Tests of the script that derives the table of TruffleHog's detectors."""

from __future__ import annotations

import importlib.util
import tomllib
from pathlib import Path

import pytest

from forepass.tracks import corpus

_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "corpus_trufflehog_table.py"
_SPEC = importlib.util.spec_from_file_location("corpus_trufflehog_table", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
table_script = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(table_script)

_MODULE = "github.com/trufflesecurity/trufflehog/v3"

# A small checkout in the layout of TruffleHog's source. Each file is this test's own Go.
_FILES = {
    "pkg/engine/defaults/defaults.go": f'''package defaults

import (
\t"{_MODULE}/pkg/detectors/demoa"
\tdemob "{_MODULE}/pkg/detectors/demob"
\tdemoc2 "{_MODULE}/pkg/detectors/democ/v2"
\t"{_MODULE}/pkg/detectors/flagged"
\t"{_MODULE}/pkg/detectors/flaggedon"
)

func buildDetectorList() []detectors.Detector {{
\tdets := []detectors.Detector{{
\t\t&demoa.Scanner{{}},
\t\t// &retired.Scanner{{}},
\t\tdemob.New(),
\t\t&democ2.Scanner{{}}, // the second version
\t\t&flagged.Scanner{{}},
\t\t&flaggedon.Scanner{{}},
\t}}

\tdets = slices.DeleteFunc(dets, func(d detectors.Detector) bool {{
\t\tswitch d.(type) {{
\t\tcase *flagged.Scanner:
\t\t\treturn !feature.FlagOff.Load()
\t\tcase *flaggedon.Scanner:
\t\t\treturn !feature.FlagOn.Load()
\t\tdefault:
\t\t\treturn false
\t\t}}
\t}})
\treturn dets
}}
''',
    "main.go": '''package main

func run() {
\tif *someOption {
\t\tfeature.FlagOff.Store(true)
\t}
\tfeature.FlagOn.Store(true)
}
''',
    "pkg/detectors/detectors.go": '''package detectors

// KeywordRegex is this test's own form: a keyword, then up to eight characters that are not words.
func KeywordRegex(keywords []string) string {
\tpre := `(?i:`
\tmiddle := strings.Join(keywords, "|")
\tpost := `)\\W{0,8}`
\treturn pre + middle + post
}
''',
    "pkg/common/patterns.go": '''package common

const HexPattern = "0-9a-f"

func Build(chars string, extra string, length int) string {
\treturn fmt.Sprintf(`([%s%s]{%s})`, chars, extra, strconv.Itoa(length))
}
''',
    "pkg/detectors/demoa/demoa.go": f'''package demoa

import (
\t"{_MODULE}/pkg/detectors"
)

type Scanner struct{{}}

var (
\tkeyPat = regexp.MustCompile(detectors.KeywordRegex([]string{{"demoa", "dma"}}) + `([0-9a-f]{{32}})`)
\t// A pattern of placeholders, which rejects a value.
\tplaceholderPat = regexp.MustCompile(`^x+$`)
\t// oldPat = regexp.MustCompile(`retired`)
)

func (s Scanner) Keywords() []string {{
\treturn []string{{"demoa", "dma"}}
}}

func (s Scanner) FromData(data []byte) {{
\tfor _, match := range keyPat.FindAllStringSubmatch(string(data), -1) {{
\t\tif placeholderPat.MatchString(match[1]) {{
\t\t\tcontinue
\t\t}}
\t\tquote := '"'
\t\t// The key's form: a quote in a comment opens no literal.
\t\tverify := regexp.MustCompile(`inside a function`)
\t}}
}}

func (s Scanner) Type() detector_typepb.DetectorType {{
\treturn detector_typepb.DetectorType_DemoA
}}
''',
    "pkg/detectors/demob/demob.go": f'''package demob

import (
\tshared "{_MODULE}/pkg/detectors/shared"
)

type scanner struct{{}}

func New() *scanner {{
\treturn &scanner{{}}
}}

const keyword = "dmb_"

var keyPats = []*regexp.Regexp{{
\tregexp.MustCompile(`\\b(dmb_[a-z]{{8}})\\b`),
\tregexp.MustCompile("\\\\b(dmb2_[0-9]{{8}})\\t"),
}}

func (s scanner) Keywords() []string {{ return []string{{keyword}} }}

func (s scanner) FromData(data []byte) {{
\tsecrets := shared.SecretPat.FindAllString(string(data), -1)
}}

func (s scanner) Type() detector_typepb.DetectorType {{ return detector_typepb.DetectorType_DemoBKey }}

func result(secret string) detectors.Result {{
	return detectors.Result{{DetectorType: detector_typepb.DetectorType_DemoB, Raw: []byte(secret)}}
}}
''',
    "pkg/detectors/shared/shared.go": '''package shared

var SecretPat = regexp.MustCompile(`\\b(s[0-9]{4})\\b`)
''',
    "pkg/detectors/democ/v1/democ.go": '''package democ

type Scanner struct{}

func (s Scanner) Keywords() []string { return []string{"democ"} }

func (s Scanner) Type() detector_typepb.DetectorType { return detector_typepb.DetectorType_DemoC }
''',
    "pkg/detectors/democ/v2/democ.go": f'''package democ

import (
\tv1 "{_MODULE}/pkg/detectors/democ/v1"
\t"{_MODULE}/pkg/common"
)

type Scanner struct {{
\tv1.Scanner
}}

var keyPat = regexp.MustCompile(fmt.Sprintf("democ %s", common.Build(common.HexPattern, "-", 40)))
''',
    "pkg/detectors/flagged/flagged.go": '''package flagged
''',
    "pkg/detectors/flaggedon/flaggedon.go": '''package flaggedon

type Scanner struct{}

var keyPat = regexp.MustCompile(`\\b(on_[a-z]{8})\\b`)

func (s Scanner) Keywords() []string { return []string{"on_"} }

func (s Scanner) Type() detector_typepb.DetectorType { return detector_typepb.DetectorType_FlaggedOn }
''',
}


def _checkout(tmp_path: Path, **changes: str) -> Path:
    root = tmp_path / "checkout"
    for name, text in {**_FILES, **changes}.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def test_the_list_keeps_each_entry_form_and_drops_a_detector_whose_flag_stays_off(tmp_path: Path) -> None:
    kept, dropped = table_script.enabled_packages(_checkout(tmp_path))
    assert kept == ["pkg/detectors/demoa", "pkg/detectors/demob", "pkg/detectors/democ/v2",
                    "pkg/detectors/flaggedon"]
    # main.go turns FlagOff on only inside a condition, so it stays off.
    assert dropped == ["pkg/detectors/flagged"]


def test_an_entry_of_another_form_stops_the_script(tmp_path: Path) -> None:
    defaults = _FILES["pkg/engine/defaults/defaults.go"].replace("demob.New(),", "demob.NewWithOptions(true),")
    with pytest.raises(table_script.Unreadable, match="NewWithOptions"):
        table_script.enabled_packages(_checkout(tmp_path, **{"pkg/engine/defaults/defaults.go": defaults}))


def test_a_detector_reads_its_keywords_its_type_and_the_patterns_that_find(tmp_path: Path) -> None:
    checkout = table_script.Checkout(_checkout(tmp_path))
    demoa = table_script.read_detector(checkout, "pkg/detectors/demoa")
    assert (demoa.name, demoa.keywords, demoa.unread) == ("DemoA", ["demoa", "dma"], [])
    # The function's local names give the pattern. The placeholder pattern only rejects, and a commented line or a
    # pattern inside a function counts for nothing.
    assert demoa.patterns == {"keyPat": r"(?i:demoa|dma)\W{0,8}([0-9a-f]{32})"}


def test_a_list_a_constant_and_another_package_s_pattern_each_count(tmp_path: Path) -> None:
    demob = table_script.read_detector(table_script.Checkout(_checkout(tmp_path)), "pkg/detectors/demob")
    # The detector's own type is DemoBKey, but its results carry DemoB, which names its findings.
    assert (demob.name, demob.keywords, demob.unread) == ("DemoB", ["dmb_"], [])
    assert demob.patterns == {"keyPats[0]": r"\b(dmb_[a-z]{8})\b", "keyPats[1]": "\\b(dmb2_[0-9]{8})\t",
                              "shared.SecretPat": r"\b(s[0-9]{4})\b"}


def test_a_second_version_takes_its_type_and_keywords_from_the_scanner_that_it_embeds(tmp_path: Path) -> None:
    democ = table_script.read_detector(table_script.Checkout(_checkout(tmp_path)), "pkg/detectors/democ/v2")
    assert (democ.name, democ.keywords, democ.unread) == ("DemoC", ["democ"], [])
    assert democ.patterns == {"keyPat": "democ ([0-9a-f-]{40})"}


def test_a_string_with_a_quote_or_a_hidden_character_escapes_it_and_reads_back() -> None:
    text = "a'b\tc\\d" + chr(0x2019)
    written = table_script.toml_string(text)
    assert written == '"a\'b\\u0009c\\\\d\\u2019"'
    assert all(32 <= ord(char) < 127 for char in written)
    assert tomllib.loads(f"x = {written}")["x"] == text
    assert table_script.toml_string(r"\b(x)\b") == r"'\b(x)\b'"


def test_the_script_writes_a_table_that_reads_back(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "table.toml"
    assert table_script.main(["--source", str(_checkout(tmp_path)), "--version", "9.9.9", "--out", str(out)]) == 0
    table = tomllib.loads(out.read_text(encoding="utf-8"))
    assert table["version"] == "9.9.9"
    assert [item["name"] for item in table["detector"]] == ["DemoA", "DemoB", "DemoC", "FlaggedOn"]
    assert table["detector"][1]["patterns"]["keyPats[1]"] == "\\b(dmb2_[0-9]{8})\t"
    text = out.read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: AGPL-3.0-only" in text and all(char == "\n" or 32 <= ord(char) < 127
                                                                    for char in text)
    printed = capsys.readouterr().out
    assert "- pkg/detectors/flagged" in printed and "Wrote 4 detectors, with 4 names" in printed


def test_a_pattern_that_the_script_cannot_read_writes_no_table(tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    flaggedon = _FILES["pkg/detectors/flaggedon/flaggedon.go"].replace("`\\b(on_[a-z]{8})\\b`", "unknownPattern()")
    out = tmp_path / "table.toml"
    checkout = _checkout(tmp_path, **{"pkg/detectors/flaggedon/flaggedon.go": flaggedon})
    assert table_script.main(["--source", str(checkout), "--version", "9.9.9", "--out", str(out)]) == 1
    assert not out.exists() and "unknown function unknownPattern" in capsys.readouterr().out


def test_the_shipped_table_names_the_pinned_version_and_its_license() -> None:
    from forepass.tracks import corpus_trufflehog
    from tool_outputs import full_lock

    path = corpus.corpus_root() / corpus_trufflehog.TABLE_NAME
    table = corpus_trufflehog.read_table(path)
    assert table is not None and table["version"] == full_lock().get("trufflehog").version
    assert "corpus/trufflehog-detectors.LICENSE.txt" in path.read_text(encoding="utf-8")
    license_text = (path.parent / "trufflehog-detectors.LICENSE.txt").read_text(encoding="utf-8")
    assert license_text.lstrip().startswith("GNU AFFERO GENERAL PUBLIC LICENSE")
