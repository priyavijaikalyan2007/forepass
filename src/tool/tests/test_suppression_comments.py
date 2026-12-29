# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2e9818d4-c2a8-4e71-8180-b134e05af382
# Created: 2026

# COMPONENT: ForePassSuppressionCommentTests
# PURPOSE: Verifies that each suppression comment in a target becomes a finding.
# RELATES: [[ForePassSuppressionComments]]
# FLOW: pytest -> scan_line / SuppressionCommentRunner.run -> hits and SARIF findings

"""Tests for the suppression comment finder."""

from pathlib import Path

import pytest

from forepass.core import output_layout
from forepass.normalizer import categories
from forepass.runners import base, suppression_comments


@pytest.mark.parametrize(
    ("line", "tool", "has_reason"),
    [
        ("x = run(cmd)  # nosec", "bandit", False),
        ("x = run(cmd)  # nosec B602", "bandit", False),
        ("x = run(cmd)  # nosec B602, B607", "bandit", False),
        ("x = run(cmd)  # nosec B602 -- the command is a constant", "bandit", True),
        ("eval(x)  # nosemgrep", "opengrep", False),
        ("eval(x)  # nosemgrep: forepass.python.dangerous-eval", "opengrep", False),
        ("eval(x)  # nosemgrep: forepass.python.dangerous-eval -- input is trusted", "opengrep", True),
        ("eval(x)  // noopengrep", "opengrep", False),
        ("// eslint-disable-next-line security/detect-eval-with-expression", "eslint", False),
        ("// eslint-disable-next-line security/detect-eval-with-expression -- a fixed string", "eslint", True),
        ("/* eslint-disable */", "eslint", False),
        ("/* eslint-disable no-unsanitized/property -- sanitized above */", "eslint", True),
        ('/* eslint no-unsanitized/property: "off" */', "eslint", False),
        ('/* eslint security/detect-eval-with-expression: 0 -- a fixed string */', "eslint", True),
        ('key = "AKIA"  # trufflehog:ignore', "trufflehog", False),
        ('key = "AKIA"  # trufflehog:ignore test fixture', "trufflehog", True),
        ('key = "AKIA"  # gitleaks:allow', "gitleaks", False),
        ('key = "AKIA"  # pragma: allowlist secret', "detect-secrets", False),
        ('key = "AKIA"  # pragma: allowlist nextline secret -- sample value', "detect-secrets", True),
        ("#pragma warning disable CA5351", "dotnet", False),
        ("#pragma warning disable CA5351 // MD5 names a cache key only", "dotnet", True),
        ("import plugin  # noqa", "ruff", False),
        ("import plugin  # noqa: F401", "ruff", False),
        ("import plugin  # noqa: F401 the import registers a plugin", "ruff", True),
        ("x = 1  # NOQA:E501", "ruff", False),
        ("# ruff: noqa", "ruff", False),
        ("# flake8: noqa", "ruff", False),
        ("# ruff: disable[PLR0124]", "ruff", False),
        ("y = x == x  # ruff: ignore[PLR0124] a NaN test on purpose", "ruff", True),
        ("# shellcheck disable=SC2086", "shellcheck", False),
        ("# shellcheck shell=bash disable=SC2086,SC2034", "shellcheck", False),
        ("echo $x  # shellcheck disable=all", "shellcheck", False),
        ("# shellcheck disable=SC2159 # the zero is a feature flag", "shellcheck", True),
        ("# hadolint ignore=DL3008", "hadolint", False),
        ("SELECT a FROM t LIMIT 1;  -- noqa: AM09", "sqlfluff", False),
        ("SELECT a FROM t LIMIT 1;  -- noqa", "sqlfluff", False),
        ("-- noqa: disable=AM09,CV05", "sqlfluff", False),
        ("-- sqlfluff:exclude_rules:AM09", "sqlfluff", False),
        ("-- sqlfluff:disable_noqa:False", "sqlfluff", False),
        ("-- sqlfluff:large_file_skip_char_limit:1", "sqlfluff", False),
        ("# hadolint ignore=DL3008,SC2086 # the base image pins the packages", "hadolint", True),
        ("# hadolint global ignore=DL3059", "hadolint", False),
        ("# hadolint stage ignore=DL3006", "hadolint", False),
        ("eval(x)  # forepass:ignore forepass.python.dangerous-eval", "forepass", False),
        ("eval(x)  # forepass:ignore forepass.python.dangerous-eval -- input is a constant", "forepass", True),
    ],
)
def test_each_marker_is_found_with_its_reason(line: str, tool: str, has_reason: bool) -> None:
    hits = suppression_comments.scan_lines([line])
    assert [(hit.tool, hit.has_reason) for hit in hits] == [(tool, has_reason)]


def test_a_line_without_a_marker_gives_no_hit() -> None:
    lines = [
        "x = 1  # a plain comment",
        "nosecurity = True",
        "/* eslint-env node */",
        "/* eslint-enable */",
        "# ruff: enable[PLR0124]",
        "noqa_count = 1",
        "# shellcheck source=lib.sh",
        "# shellcheck shell=bash enable=require-variable-braces",
        "# hadolint shell=bash",
        "-- noqa: enable=AM09",
        "SELECT a FROM t;  -- noqa: AM09 -- a reason makes SQLFluff ignore it",
        "-- sqlfluff:dialect:postgres",
    ]
    assert suppression_comments.scan_lines(lines) == []


def test_a_suppress_message_attribute_reads_its_justification() -> None:
    lines = [
        '[SuppressMessage("Security", "CA5351",',
        '    Justification = "MD5 names a cache key only")]',
        "public void Hash() { }",
        '[SuppressMessage("Security", "CA5350")]',
        "public void Other() { }",
        '[SuppressMessage("Security", "CA5350", Justification = "")]',
    ]
    hits = suppression_comments.scan_lines(lines)
    assert [(hit.tool, hit.line, hit.has_reason) for hit in hits] == [
        ("dotnet", 1, True),
        ("dotnet", 4, False),
        ("dotnet", 6, False),
    ]


def test_pmd_s_nopmd_comment_and_suppression_annotations_are_found() -> None:
    lines = [
        "int x = 1; // NOPMD - reflection reads the field",
        "int y = 2; /* NOPMD */",
        '@SuppressWarnings("PMD.UnusedPrivateField") // a test fixture',
        "@SuppressWarnings({",
        '    "unchecked",',
        '    "PMD.CloseResource"})',
        '@SuppressWarnings("unchecked")',
        '@java.lang.SuppressWarnings(value = "all")',
        '@SuppressWarnings("unused")',
        'String s = "NOPMD";',
    ]
    assert suppression_comments.scan_lines(lines) == []
    hits = suppression_comments.scan_lines(lines, java=True)
    assert [(hit.tool, hit.marker, hit.line, hit.has_reason) for hit in hits] == [
        ("pmd", "NOPMD", 1, True),
        ("pmd", "NOPMD", 2, False),
        ("java", "@SuppressWarnings", 3, True),
        ("java", "@SuppressWarnings", 4, False),
        ("java", "@SuppressWarnings", 8, False),
        ("java", "@SuppressWarnings", 9, False),
    ]


def test_spotbugs_annotations_are_found_with_their_justification() -> None:
    lines = [
        '@SuppressFBWarnings(value = "EI_EXPOSE_REP", justification = "the caller owns the list")',
        '@SuppressFBWarnings("NP_NULL_ON_SOME_PATH")',
        "@edu.umd.cs.findbugs.annotations.SuppressFBWarnings(",
        '    value = {"A", "B"},',
        '    justification = "")',
        "@SuppressFBWarnings",
        '@SuppressWarnings("unchecked")',
    ]
    assert suppression_comments.scan_lines(lines) == []
    hits = suppression_comments.scan_lines(lines, java=True)
    assert [(hit.tool, hit.marker, hit.line, hit.has_reason) for hit in hits] == [
        ("spotbugs", "@SuppressFBWarnings", 1, True),
        ("spotbugs", "@SuppressFBWarnings", 2, False),
        ("spotbugs", "@SuppressFBWarnings", 3, False),
        ("spotbugs", "@SuppressFBWarnings", 6, False),
    ]
    # A file that imports SpotBugs' old SuppressWarnings uses it where it writes @SuppressWarnings.
    old = [
        "import edu.umd.cs.findbugs.annotations.SuppressWarnings;",
        '@SuppressWarnings(value = "X", justification = "a fixture")',
    ]
    assert [(hit.tool, hit.marker, hit.has_reason) for hit in suppression_comments.scan_lines(old, java=True)] == [
        ("spotbugs", "@SuppressWarnings", True)
    ]


def test_a_spotbugs_annotation_says_that_spotbugs_honors_it_and_a_filter_file_is_reported(tmp_path: Path) -> None:
    target = tmp_path / "t"
    (target / "src").mkdir(parents=True)
    (target / "src" / "A.java").write_text('@SuppressFBWarnings("EI_EXPOSE_REP")\nclass A {}\n', encoding="utf-8")
    (target / "spotbugs-exclude.xml").write_text(
        '<?xml version="1.0"?>\n<FindBugsFilter>\n  <Match><Bug pattern="EI_EXPOSE_REP"/></Match>\n</FindBugsFilter>\n',
        encoding="utf-8",
    )
    (target / "other.xml").write_text("<project/>\n", encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))
    messages = {
        item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: (item["level"], item["message"]["text"])
        for item in result.sarif["runs"][0]["results"]
    }
    assert set(messages) == {"src/A.java", "spotbugs-exclude.xml"}
    assert messages["src/A.java"] == (
        "warning",
        "A SpotBugs suppression comment (@SuppressFBWarnings) gives no reason. SpotBugs honors it in every inline"
        " mode, because it reads it from the class file.",
    )
    assert messages["spotbugs-exclude.xml"][1].startswith("A SpotBugs ignore file. ForePass does not apply it")


def test_a_forepass_comment_names_its_rule() -> None:
    hit = suppression_comments.scan_lines(["# forepass:ignore bandit.B602 -- reviewed"])[0]
    assert hit.rule == "bandit.B602"
    assert hit.marker == "forepass:ignore"


def _context(tmp_path: Path, target: Path) -> base.RunnerContext:
    return base.RunnerContext(
        target_path=target, layout=output_layout.OutputLayout(output_root=tmp_path / "out", run_id="run-1")
    )


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "app.py").write_text(
        'import subprocess\nsubprocess.call(cmd, shell=True)  # nosec\nKEY = "AKIAVALUE"  # gitleaks:allow sample\n',
        encoding="utf-8",
    )
    (target / "node_modules" / "lib").mkdir(parents=True)
    (target / "node_modules" / "lib" / "x.js").write_text("// eslint-disable-line\n", encoding="utf-8")
    (target / "README.md").write_text("Use `# nosec` with care.\n", encoding="utf-8")
    (target / "blob.bin").write_bytes(b"\x00\x01# nosec\n")
    return target


def test_the_runner_reports_each_comment_as_a_finding(tmp_path: Path) -> None:
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, _target(tmp_path)))
    assert result.status is base.RunnerStatus.RAN
    results = result.sarif["runs"][0]["results"]
    found = sorted(
        (
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
            r["level"],
        )
        for r in results
    )
    # The excluded folder, the Markdown file, and the binary file give no finding.
    assert found == [("src/app.py", 2, "warning"), ("src/app.py", 3, "note")]
    assert {r["ruleId"] for r in results} == {"forepass.suppression-comment"}


def test_a_finding_never_holds_the_comment_text(tmp_path: Path) -> None:
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, _target(tmp_path)))
    text = str(result.sarif)
    assert "AKIAVALUE" not in text
    assert "sample" not in text


def test_a_moved_comment_keeps_its_fingerprint(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.py").write_text("x = 1  # nosec\n", encoding="utf-8")
    first = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))
    (target / "a.py").write_text("\n\nx = 1  # nosec\n", encoding="utf-8")
    second = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))

    def fingerprint(result: base.RunnerResult) -> str:
        return result.sarif["runs"][0]["results"][0]["partialFingerprints"]["forepass/v1"]

    assert fingerprint(first) == fingerprint(second)


def test_a_suppression_comment_is_category_12() -> None:
    assert categories.CategoryMap().category_of("forepass", "forepass.suppression-comment") == "12"


def test_a_forepass_comment_finding_names_the_rule_it_suppresses(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.py").write_text("x = 1  # forepass:ignore bandit.B602 -- a constant command\n", encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))
    properties = result.sarif["runs"][0]["results"][0]["properties"]
    assert properties == {"forepass/suppresses": "bandit.B602", "forepass/has_reason": True}



@pytest.mark.parametrize(
    ("name", "label"),
    [(".gitleaksignore", "gitleaks"), (".semgrepignore", "Opengrep"), (".bandit", "Bandit"),
     (".eslintignore", "ESLint"), (".secrets.baseline", "detect-secrets"), (".sqlfluffignore", "SQLFluff")],
)
def test_each_tool_ignore_file_is_a_category_12_note(tmp_path: Path, name: str, label: str) -> None:
    target = tmp_path / "target"
    (target / "sub").mkdir(parents=True)
    (target / "sub" / name).write_text("entry\n", encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))
    (item,) = result.sarif["runs"][0]["results"]
    assert item["ruleId"] == suppression_comments.FILE_RULE_ID
    assert item["level"] == "note"
    assert item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == f"sub/{name}"
    assert item["message"]["text"].startswith(f"A {label} ignore file. ForePass does not apply it")
    assert "entry" not in item["message"]["text"]
    assert categories.CategoryMap().category_of("forepass", suppression_comments.FILE_RULE_ID) == "12"


@pytest.mark.parametrize(
    ("folder", "text", "reported"),
    [
        (".github", "paths:\n  .github/workflows/*.yml:\n    ignore:\n      - 'SC2086'\n", True),
        (".github", "self-hosted-runner:\n  labels: [gpu]\n", False),
        ("config", "paths:\n  x:\n    ignore: ['.*']\n", False),
    ],
)
def test_an_actionlint_config_is_a_note_only_when_it_holds_an_ignore(
    tmp_path: Path, folder: str, text: str, reported: bool
) -> None:
    target = tmp_path / "target"
    (target / folder).mkdir(parents=True)
    (target / folder / "actionlint.yaml").write_text(text, encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))
    items = result.sarif["runs"][0]["results"]
    assert len(items) == (1 if reported else 0)
    if reported:
        assert items[0]["ruleId"] == suppression_comments.FILE_RULE_ID
        assert "does not apply `paths.ignore`, which would hide findings" in items[0]["message"]["text"]


@pytest.mark.parametrize(
    ("name", "text", "message"),
    [
        (".hadolint.yaml", "trustedRegistries: [docker.io]\nignored: [DL3008]\n",
         "A hadolint settings file. ForePass applies `trustedRegistries` from it, and does not apply `ignored`"),
        (".hadolint.yml", "override:\n  error: [DL3009]\n  style: [DL3008]\n",
         "applies `override.error` from it, and does not apply `override.style`"),
        (".shellcheckrc", "shell=bash\ndisable=SC2086\n",
         "A ShellCheck settings file. ForePass applies `shell` from it, and does not apply `disable`"),
        ("shellcheckrc", "extended-analysis=false\n", "ForePass does not apply `extended-analysis`"),
        ("ruff.toml", 'target-version = "py311"\n[lint]\nignore = ["PLR0124"]\n',
         "A Ruff settings file. ForePass applies `target-version` from it, and does not apply `lint.ignore`"),
        (".ruff.toml", 'extend-exclude = ["gen"]\n', "ForePass does not apply `extend-exclude`"),
        ("pyproject.toml", '[tool.ruff]\nper-file-ignores = {"a.py" = ["F"]}\n', "does not apply `per-file-ignores`"),
        (".gitleaks.toml", '[[rules]]\nid = "acme"\nregex = "acme_[0-9]{8}"\n[[allowlists]]\npaths = ["x"]\n',
         "A gitleaks settings file. ForePass applies `rules` from it, and does not apply `allowlists`"),
        (".hadolint.yaml", "- a list, not a mapping\n", "A hadolint settings file that ForePass could not read"),
        (".sqlfluff", "[sqlfluff]\ndialect = postgres\nexclude_rules = AM09\n",
         "A SQLFluff settings file. ForePass applies `dialect` from it, and does not apply `exclude_rules`"),
        ("setup.cfg", "[sqlfluff]\nrules = CV05\n", "A SQLFluff settings file. ForePass does not apply `rules`"),
    ],
)
def test_a_settings_file_that_hides_findings_is_a_note(tmp_path: Path, name: str, text: str, message: str) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / name).write_text(text, encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))
    (item,) = result.sarif["runs"][0]["results"]
    assert item["ruleId"] == suppression_comments.FILE_RULE_ID
    assert item["level"] == "note"
    assert message in item["message"]["text"]


@pytest.mark.parametrize(("name", "label"), [(".hadolint.yaml", "hadolint"), (".gitleaks.toml", "gitleaks")])
def test_a_root_only_settings_file_below_the_root_is_a_note_that_it_does_not_apply(
    tmp_path: Path, name: str, label: str
) -> None:
    target = tmp_path / "target"
    (target / "svc").mkdir(parents=True)
    (target / "svc" / name).write_text("", encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))
    (item,) = result.sarif["runs"][0]["results"]
    assert item["message"]["text"].startswith(
        f"A {label} settings file below the target root. ForePass reads it only at the root"
    )


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (".hadolint.yaml", "trustedRegistries: [docker.io]\nlabel-schema:\n  owner: text\n"),
        (".shellcheckrc", "shell=bash\nenable=quote-safe-variables\n"),
        ("ruff.toml", 'target-version = "py311"\nline-length = 100\n'),
        ("pyproject.toml", '[project]\nname = "x"\nrequires-python = ">=3.11"\n'),
        (".gitleaks.toml", '[[rules]]\nid = "acme"\nregex = "acme_[0-9]{8}"\n'),
        (".sqlfluff", "[sqlfluff]\ndialect = postgres\ntemplater = jinja\n"),
        ("setup.cfg", "[flake8]\nignore = E1\n"),
    ],
)
def test_a_settings_file_that_hides_nothing_is_not_reported(tmp_path: Path, name: str, text: str) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / name).write_text(text, encoding="utf-8")
    result = suppression_comments.SuppressionCommentRunner().run(_context(tmp_path, target))
    assert result.sarif["runs"][0]["results"] == []


@pytest.mark.parametrize(
    ("line", "xml", "has_reason"),
    [
        # XML does not allow "--" in a comment, so the words after the rule are the reason there.
        ("<!-- forepass:ignore java-services.keycloak-not-provided shaded on purpose -->", True, True),
        ("<!-- forepass:ignore java-services.keycloak-not-provided -->", True, False),
        ("<!-- forepass:ignore java-services.keycloak-not-provided -- shaded on purpose -->", True, True),
        # Elsewhere a reason still needs "--".
        ("<!-- forepass:ignore java-services.keycloak-not-provided shaded on purpose -->", False, False),
    ],
)
def test_a_forepass_comment_in_xml_takes_its_reason_without_dashes(
    line: str, xml: bool, has_reason: bool
) -> None:
    [hit] = suppression_comments.scan_lines([line], xml=xml)
    assert (hit.rule, hit.has_reason) == ("java-services.keycloak-not-provided", has_reason)


@pytest.mark.parametrize(
    ("name", "xml"), [("pom.xml", True), ("App.csproj", True), ("web.config", True), ("page.html", False)]
)
def test_xml_files_are_known_by_their_suffix(name: str, xml: bool) -> None:
    assert name.lower().endswith(suppression_comments.XML_SUFFIXES) is xml


# ---- Java tokens, comments, and strings (#509) ----

_REVIEWED_JAVA = [
    "class A {",
    "    @SuppressWarnings",
    '    ("PMD.UnusedPrivateMethod")',
    "    private void unused() {}",
    '    // @SuppressWarnings("unused")',
    '    String note() { return "// NOPMD"; }',
    "    int real() { return 1; } // NOPMD - a reviewed case",
    '    String block() { return """',
    "        // NOPMD in a text block",
    '        @SuppressWarnings("all")""";',
    "    }",
    "    char quote() { return '\"'; } // a comment after a quote",
    "    /* @DoNotMutate */ int kept() { return 2; }",
    "}",
]


def test_a_java_annotation_counts_in_code_and_a_marker_only_in_a_comment() -> None:
    hits = [(hit.marker, hit.line) for hit in suppression_comments.scan_lines(_REVIEWED_JAVA, java=True)]
    # The annotation whose "(" is on the next line counts on its own line. The commented annotation, the NOPMD in a
    # string and in a text block, and the annotation in a comment do not. The real trailing NOPMD does.
    assert hits == [("@SuppressWarnings", 2), ("NOPMD", 7)]


def test_a_java_annotation_on_one_line_and_its_reason_still_count() -> None:
    lines = ['@SuppressWarnings("PMD.Unused") // a reason in words', "void a() {}"]
    hits = suppression_comments.scan_lines(lines, java=True)
    assert [(hit.marker, hit.line, hit.has_reason) for hit in hits] == [("@SuppressWarnings", 1, True)]
    # A ")" in a value does not end the annotation early.
    lines = ['@SuppressWarnings({"unused", "PMD.x)y"})', "void b() {}"]
    assert [hit.marker for hit in suppression_comments.scan_lines(lines, java=True)] == ["@SuppressWarnings"]
