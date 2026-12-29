# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2cb587a8-6686-4df7-8b8f-0a5809aced4a
# Created: 2026

# COMPONENT: ForePassTestSetup
# PURPOSE: Keeps each test apart from the variables of the shell that runs the suite.
# RELATES: [[ForePassConfiguration]]
# FLOW: pytest -> each test -> no FOREPASS_CONTAINER_RUNTIME
# SECURITY: None.

"""Shared setup for the tests."""

import pytest

from forepass.core.configuration import CONTAINER_RUNTIME_VARIABLE


@pytest.fixture(autouse=True)
def _no_runtime_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    # The variable chooses the runtime of a scan (#516), so a shell that sets it would change what each test runs.
    monkeypatch.delenv(CONTAINER_RUNTIME_VARIABLE, raising=False)
