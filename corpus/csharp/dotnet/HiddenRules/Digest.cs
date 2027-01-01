// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: fc2e03c9-c830-4bb4-97bc-8e09d3d208b2
// Created: 2026

// COMPONENT: ForePassCorpusHiddenRules
// PURPOSE: The code of a project whose settings hide two rules, which the report shows as notes (#541).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.HiddenRules;

public static class Digest
{
    public static int Roll(int seed) => seed + 1;

    // The project hides CS1718, so a note names it in place of a finding. here-ruleid: dotnet:RCS1181
    public static bool Same(int value) => value == value;
}
