// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: b64cbb74-3888-47ce-bf85-ab1b14489ce9
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorFlagStyle
// PURPOSE: The case of Roslynator's rule RCS1254, under the option that chooses the shift operator (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;

namespace Corpus.Roslynator.Options;

[Flags]
public enum Permission
{
    None = 0,
    Read = 1 << 0,
    // ruleid: dotnet:RCS1254
    Write = 2,
    // ok: dotnet:RCS1254
    Run = 1 << 2,
}
