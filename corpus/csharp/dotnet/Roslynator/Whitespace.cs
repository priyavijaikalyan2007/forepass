// here-ok: dotnet:RCS1093
// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: ceae3b16-f531-4ab2-9bf4-eb8b754f857c
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorWhitespace
// PURPOSE: The case of Roslynator's rule RCS1037, a line that ends with spaces (#298). The spaces are the case.
// The file holds code, so it is also the clean case of RCS1093, which reports a file with no code at line 1.
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.Roslynator;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Whitespace
{
    // ruleid: dotnet:RCS1037 here-ruleid: dotnet:RCS1181
    public static int Trailing() => 1;   

    // ok: dotnet:RCS1037 here-ruleid: dotnet:RCS1181
    public static int Trimmed() => 1;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Finalizing
{
    // ok: dotnet:RCS1259, dotnet:CA1821 here-ruleid: dotnet:RCS1181
    ~Finalizing()
    {
        System.Console.WriteLine();
    }
}
