// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 54741d3c-31a7-4687-ae85-fdd6aba6949b
// Created: 2026

// COMPONENT: ForePassCorpusDotnetTypes
// PURPOSE: The cases of the .NET rules for members: recursion, self-assignment, thread statics, type parameters (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Diagnostics.CodeAnalysis;

namespace Corpus.Logic;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Counter
{
    private int _value;

    public int Endless
    {
        get => _value;
        // ruleid: dotnet:CA2011
        set => Endless = value;
    }

    // Roslynator sees a property that only wraps its field. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:RCS1085
    public int Stored
    {
        get => _value;
        // ok: dotnet:CA2011
        set => _value = value;
    }

    // ok: dotnet:RCS1085 here-ruleid: dotnet:RCS1181
    public int Label { get; set; }

    public void Reset(int label)
    {
        // ruleid: dotnet:CA2245
        Label = Label;
        // ok: dotnet:CA2245
        Label = label;
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Threads
{
    // The field never changes after its initializer, so Roslynator asks for readonly. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:CA2019, dotnet:RCS1169
    [ThreadStatic] private static int s_started = 1;

    // ok: dotnet:CA2019, dotnet:RCS1169, dotnet:CA2259 here-ruleid: dotnet:RCS1181
    [ThreadStatic] private static int s_count;

    // ruleid: dotnet:CA2259 here-ruleid: dotnet:RCS1181
    [ThreadStatic] private int _local;

    public int Next() => ++s_count + s_started + ++_local;
}

// ruleid: dotnet:CA2260 ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public readonly struct Meters : IParsable<int>
{
    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    static int IParsable<int>.Parse(string s, IFormatProvider? provider) => int.Parse(s, provider);

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    static bool IParsable<int>.TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out int result) =>
        int.TryParse(s, provider, out result);
}

// ok: dotnet:CA2260 ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public readonly struct Feet : IParsable<Feet>
{
    public int Value { get; init; }

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static Feet Parse(string s, IFormatProvider? provider) => new() { Value = int.Parse(s, provider) };

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out Feet result)
    {
        var parsed = int.TryParse(s, provider, out var value);
        result = new Feet { Value = value };
        return parsed;
    }
}
