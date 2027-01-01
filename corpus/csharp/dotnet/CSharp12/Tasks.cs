// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 74945841-9127-441e-b1ae-f28b48c27a76
// Created: 2026

// COMPONENT: ForePassCorpusDotnetCSharp12
// PURPOSE: The cases of the .NET rules for Task.WhenAll and Task.WaitAll with one task (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Threading.Tasks;

namespace Corpus.CSharp12;

public static class Tasks
{
    public static async Task Join(Task work)
    {
        // ruleid: dotnet:CA1842
        await Task.WhenAll(work).ConfigureAwait(false);
        // ok: dotnet:CA1842 ruleid: dotnet:CA1062
        await work.ConfigureAwait(false);
    }

    public static void Block(Task work)
    {
        // ruleid: dotnet:CA1843
        Task.WaitAll(work);
        // ok: dotnet:CA1843 ruleid: dotnet:CA1062
        work.Wait();
    }
}
