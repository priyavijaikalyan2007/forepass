// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 24564d59-e964-48ef-8095-a4cab645175f
// Created: 2027

// COMPONENT: ForePassCorpusDesignMembers
// PURPOSE: The cases of the .NET rules for the design of members (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Threading;
using System.Threading.Tasks;

namespace Corpus.Design;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Members
{
    private string _secret = "";
    private readonly double[] _values = new double[4];
    private int _count;

    // A method named Try... may have an out parameter, so this one has another name. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:CA1021 ruleid: dotnet:CA1062
    public static void Split(string text, out int length) => length = text.Length;

    // ruleid: dotnet:CA1045 here-ruleid: dotnet:RCS1181
    public static void Swap(ref int first, ref int second) => (first, second) = (second, first);

    // ok: dotnet:CA1021, dotnet:CA1045 here-ruleid: dotnet:RCS1181
    public static int Read(string text) => int.Parse(text, System.Globalization.CultureInfo.InvariantCulture);

    // ruleid: dotnet:CA1024 here-ruleid: dotnet:RCS1181
    public int GetCount() => _count;

    // ok: dotnet:CA1024 here-ruleid: dotnet:RCS1181
    public int Count => _count;

    // ruleid: dotnet:CA1043 here-ruleid: dotnet:RCS1181
    public double this[double index] => _values[(int)index];

    // ruleid: dotnet:CA1044 here-ruleid: dotnet:RCS1181
    public string Secret
    {
        set => _secret = value;
    }

    // ok: dotnet:CA1044 ruleid: dotnet:RCS1085 here-ruleid: dotnet:RCS1181
    public string Shown
    {
        get => _secret;
        set => _secret = value;
    }

    // ruleid: dotnet:CA1055 ruleid: dotnet:CA1024 here-ruleid: dotnet:RCS1181
    public static string GetHomeUrl() => "https://example.com/";

    // ok: dotnet:CA1055 ruleid: dotnet:CA1024 here-ruleid: dotnet:RCS1181
    public static Uri GetHomeUri() => new("https://example.com/");

    // ruleid: dotnet:CA1056 here-ruleid: dotnet:RCS1181
    public string HelpUrl { get; init; } = "";

    // ok: dotnet:CA1056 here-ruleid: dotnet:RCS1181
    public Uri? HelpUri { get; init; }

    // ruleid: dotnet:CA1068 here-ruleid: dotnet:RCS1181
    public static Task<int> Wait(CancellationToken token, int delay) => Task.FromResult(delay + token.GetHashCode());

    // ok: dotnet:CA1068 here-ruleid: dotnet:RCS1181
    public static Task<int> Pause(int delay, CancellationToken token) => Task.FromResult(delay + token.GetHashCode());

    public void Increment() => _count++;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Unexpected
{
    private readonly int _value;

    public Unexpected(int value)
    {
        _value = value;
    }

    // A getter may throw InvalidOperationException, so this one throws another type. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:CA1065
    public int Checked => _value > 0 ? _value : throw new FormatException("No value.");

    // ok: dotnet:CA1065 ruleid: dotnet:RCS1085 here-ruleid: dotnet:RCS1181
    public int Plain => _value;

    // ruleid: dotnet:CA1065 here-ruleid: dotnet:RCS1181
    public override string ToString() => throw new NotSupportedException();

    public override bool Equals(object? obj) => obj is Unexpected other && other._value == _value;

    public override int GetHashCode() => _value;
}
