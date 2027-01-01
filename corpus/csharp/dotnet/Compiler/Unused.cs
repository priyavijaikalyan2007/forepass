// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: f9e3a3a3-5e7d-45f3-882a-f134442a7737
// Created: 2027

// COMPONENT: ForePassCorpusCompilerUnused
// PURPOSE: The cases of the compiler's warnings for code that nothing uses, row T06-04 (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;

namespace Corpus.Compiler;

/// <summary>Members that nothing uses, beside members that something uses.</summary>
// ruleid: dotnet:RCS1223
public sealed class Unused
{
    // ruleid: dotnet:CS0169 ruleid: dotnet:CA1823, dotnet:RCS1169, dotnet:RCS1213 here-ruleid: dotnet:RCS1181
    private int _never;

    // ok: dotnet:CS0169, dotnet:CS0414 ruleid: dotnet:RCS1169 here-ruleid: dotnet:RCS1181
    private int _read = 1;

    // ruleid: dotnet:CS0414 ruleid: dotnet:CA1823, dotnet:RCS1169, dotnet:RCS1213 here-ruleid: dotnet:RCS1181
    private int _written = 1;

    // ruleid: dotnet:CS0067 ruleid: dotnet:RCS1213 here-ruleid: dotnet:RCS1181
    private event EventHandler? Idle;

    // ok: dotnet:CS0067 here-ruleid: dotnet:RCS1181
    private event EventHandler? Busy;

    /// <summary>Reads a field and raises an event.</summary>
    public int Read()
    {
        Busy?.Invoke(this, EventArgs.Empty);
        return _read;
    }

    /// <summary>Declares locals that it never reads.</summary>
    public static int Locals()
    {
        // ruleid: dotnet:CS0168
        int declared;
        // ruleid: dotnet:CS0219 ruleid: dotnet:RCS1118
        int assigned = 5;
        // ok: dotnet:CS0168, dotnet:CS0219 ruleid: dotnet:RCS1118, dotnet:RCS1124
        int used = 6;
        return used;
    }

    /// <summary>Has a label that no goto names, and one that a goto names.</summary> here-ruleid: dotnet:RCS1141
    public static int Labels(int value)
    {
        if (value > 0)
        {
            goto done;
        }

    // ruleid: dotnet:CS0164
    skipped:
        value++;
    // ok: dotnet:CS0164
    done:
        return value;
    }

    /// <summary>Declares a local function that it never calls, and one that it calls.</summary>
    public static int Functions()
    {
        // ruleid: dotnet:CS8321
        static int Never() => 1;
        // ok: dotnet:CS8321
        static int Called() => 2;
        return Called();
    }
}
