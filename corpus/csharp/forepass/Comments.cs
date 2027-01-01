// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: d0668b57-9bf3-4d6f-a431-77fa65810a19
// Created: 2026

// COMPONENT: ForePassCorpusForePassCSharpComments
// PURPOSE: The cases of ForePass's rule for a suppression comment, one for each .NET marker (#298).
// Each pragma names a rule that does not exist, so it hides nothing.
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Diagnostics.CodeAnalysis;

namespace Corpus.ForePass;

public static class Comments
{
    public static int Pragmas(int value)
    {
        // Two pragmas in a row are also Roslynator's case of RCS1222, which a line between them would break.
        // ruleid: forepass:forepass.suppression-comment, dotnet:RCS1222
#pragma warning disable CA9998
#pragma warning disable CA9999 // The rule does not exist. here-ruleid: forepass:forepass.suppression-comment
        return value;
#pragma warning restore CA9998, CA9999
    }

    public static int Pragma(int value)
    {
        // ok: dotnet:RCS1222
#pragma warning disable CA9997, CA9996 // Both rules share one line. here-ruleid: forepass:forepass.suppression-comment
        return value;
#pragma warning restore CA9997, CA9996
    }

    // ruleid: forepass:forepass.suppression-comment here-ruleid: dotnet:RCS1181
    [SuppressMessage("Usage", "CA9995")]
    public static int NoReason() => 1;

    // ruleid: forepass:forepass.suppression-comment here-ruleid: dotnet:RCS1181
    [SuppressMessage("Usage", "CA9994", Justification = "The rule does not exist.")]
    public static int Reason() => 2;

    // ok: forepass:forepass.suppression-comment here-ruleid: dotnet:RCS1181
    public static string Plain() => "A pragma warning in a string hides nothing.";
}
