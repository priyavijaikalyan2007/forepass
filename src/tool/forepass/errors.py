# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 175ad807-c070-4b3d-8513-37cb19732d0b
# Created: 2026

# COMPONENT: ForePassErrors
# PURPOSE: Declares the base error type and specific errors for ForePass.
# RELATES: [[ForePassPackage]]
# FLOW: Any module -> raise a ForePassError subclass -> CLI reports it
# SECURITY: Error messages name the problem without leaking a secret or a token.

"""The error hierarchy for ForePass.

Every error that ForePass raises on purpose derives from ForePassError. The
command line catches this base type and reports it. Each message names the
problem and the next step, following instructions/LITERATE_ERRORS.md. A message
never contains a credential, a token, or the content of a secret.
"""


class ForePassError(Exception):
    """The base error for every deliberate ForePass failure."""


class OutputPathError(ForePassError):
    """Raised when a write path would fall outside the output folder.

    ForePass writes only inside one output folder. A path that escapes that
    folder is a defect or an attempt to write elsewhere, so ForePass refuses it.
    """
