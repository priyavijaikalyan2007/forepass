// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 54eeb57c-72eb-4686-9ecc-22a4170004bc
// Created: 2026

// COMPONENT: ForePassCorpusLogicSorting
// PURPOSE: The cases of ForePass's Opengrep rule for a second OrderBy, which discards the first sort (#298).
// RCS1200 checks the same defect but does not fire on the .NET 10 SDK.
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Collections.Generic;
using System.Linq;

namespace Corpus.Logic;

public static class Sorting
{
    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static List<string> Twice(List<string> names)
    {
        // ruleid: opengrep:forepass.logic.csharp.orderby-discards-sort, dotnet:RCS1077
        return names.OrderBy(name => name.Length).OrderBy(name => name).ToList();
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static List<string> Descending(List<string> names)
    {
        // ruleid: opengrep:forepass.logic.csharp.orderby-discards-sort, dotnet:RCS1077
        return names.OrderByDescending(name => name.Length).OrderBy(name => name).ToList();
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static List<string> Then(List<string> names)
    {
        // ok: opengrep:forepass.logic.csharp.orderby-discards-sort
        return names.OrderBy(name => name.Length).ThenBy(name => name).ToList();
    }
}
