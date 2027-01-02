// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: efe3e014-6aa1-4032-9463-93b47d3aaf9c
// Created: 2027

// COMPONENT: ForePassCorpusTargetAnalyzerApp
// PURPOSE: The code that the target's own analyzer checks (#550).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.TargetAnalyzer;

public static class Report
{
    public static string Title => "Report";
}
