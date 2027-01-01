// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 0383c172-8b12-446a-a026-d6e3bb491b70
// Created: 2026

// COMPONENT: ForePassCorpusRaisedRules
// PURPOSE: The code of a project whose settings raise a rule and hide none (#541).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.RaisedRules;

public static class Digest
{
    public static int Roll(int seed) => seed + 1;
}
