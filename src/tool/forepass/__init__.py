# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: e640a9ec-b251-4646-801e-74280c51afc9
# Created: 2026

# COMPONENT: ForePassPackage
# PURPOSE: Marks the ForePass Python package and states its version.
# RELATES: [[ForePassCli]]
# FLOW: Operation scripts -> forepass.cli -> tracks, runners, normalizer, report writers
# SECURITY: Holds no logic that touches a target or a credential.

"""ForePass, the security pre-pass that runs before the expert pass.

ForePass examines a code folder, a live URL, a cloud account, or a built
package, and it reports defects that a coding agent can act on. This package
holds the static orchestrator. It runs no language model in its own code.
"""

__version__ = "0.0.1"
