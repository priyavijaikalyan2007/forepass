# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: b61c6572-2129-4971-a8ec-ee2c46ee7e96
# Created: 2026

# COMPONENT: ForePassExclusionTests
# PURPOSE: Verifies that each tool's exclusion form skips the ForePass output folder.
# RELATES: [[ForePassExclusions]]
# FLOW: pytest -> exclusions builders -> exclude patterns

"""Tests for the default scan exclusions."""

import re

from forepass.runners import exclusions


def test_the_output_folder_is_excluded_by_default() -> None:
    # The default output folder is .forepass/history inside the target. A later
    # run must not scan the reports of an earlier run.
    assert ".forepass" in exclusions.DEFAULT_EXCLUDE_DIRS


def test_each_tool_form_skips_the_output_folder() -> None:
    path = ".forepass/history/run-1/findings.sarif"
    assert re.search(exclusions.detect_secrets_regex(), path)
    assert any(re.search(line, path) for line in exclusions.trufflehog_exclude_paths().splitlines())
    assert "*/.forepass/*" in exclusions.bandit_exclude_globs().split(",")
    assert "**/.forepass/**" in exclusions.eslint_ignore_patterns()
    assert re.escape(".forepass") in exclusions.gitleaks_config_toml()


def test_the_accepted_risk_register_is_excluded_by_default() -> None:
    # Each entry holds a 64-character fingerprint, which a secrets tool reports
    # as a high-entropy string, so the register would flag itself.
    assert "forepass-risks.toml" in exclusions.DEFAULT_EXCLUDE_FILES
    assert re.search(exclusions.detect_secrets_regex(), "forepass-risks.toml")
