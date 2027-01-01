// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 30aa1d45-3fc7-4f30-81b2-e854f8cc7fd2
// Created: 2027

// COMPONENT: ForePassCorpusMetricsConfigHolder
// PURPOSE: The code of the project whose code metrics file has an invalid entry (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.MetricsConfig;

public static class Holder
{
    public static int Value => 1;
}
