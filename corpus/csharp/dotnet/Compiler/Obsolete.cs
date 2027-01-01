// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 5ae35446-9af3-42ab-a874-9f7feb9e8d86
// Created: 2027

// COMPONENT: ForePassCorpusCompilerObsolete
// PURPOSE: The cases of the compiler's warnings for a deprecated API, row T06-09 (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections;
using System.Collections.Generic;

namespace Corpus.Compiler;

/// <summary>Calls of obsolete members, beside calls of current ones.</summary>
// ruleid: dotnet:RCS1060
public static class Obsolete
{
    /// <summary>An obsolete member with no message.</summary>
    // ruleid: dotnet:CA1041
    [Obsolete]
    public static int Old() => 1;

    /// <summary>An obsolete member with a message.</summary>
    [Obsolete("Call Current.")]
    public static int Retired() => 2;

    /// <summary>A current member.</summary>
    public static int Current() => 3;

    /// <summary>Calls each member.</summary>
    public static int Calls()
    {
        // ruleid: dotnet:CS0612
        int first = Old();
        // ruleid: dotnet:CS0618
        int second = Retired();
        // ok: dotnet:CS0612, dotnet:CS0618
        int third = Current();
        return first + second + third;
    }

    /// <summary>Fills collections whose Add methods are obsolete, and one whose Add is current.</summary>
    public static int Fill()
    {
        // ruleid: dotnet:CS1062
        var named = new WithReason { 1 };
        // ruleid: dotnet:CS1064
        var plain = new WithoutReason { 1 };
        // ok: dotnet:CS1062, dotnet:CS1064
        var current = new List<int> { 1 };
        return named.Count + plain.Count + current.Count;
    }
}

/// <summary>A collection whose Add method is obsolete, with a message.</summary>
// ruleid: dotnet:CA1010, dotnet:RCS1060, dotnet:RCS1223
public sealed class WithReason : IEnumerable
{
    /// <summary>The number of items.</summary>
    public int Count { get; private set; }

    /// <summary>Adds an item.</summary> here-ruleid: dotnet:RCS1141
    [Obsolete("Use Append.")]
    public void Add(int item) => Count += item;

    /// <inheritdoc/>
    public IEnumerator GetEnumerator() => Array.Empty<int>().GetEnumerator();
}

/// <summary>A collection whose Add method is obsolete, with no message.</summary>
// ruleid: dotnet:CA1010, dotnet:RCS1060, dotnet:RCS1223
public sealed class WithoutReason : IEnumerable
{
    /// <summary>The number of items.</summary>
    public int Count { get; private set; }

    /// <summary>Adds an item.</summary> here-ruleid: dotnet:RCS1141
    // ruleid: dotnet:CA1041
    [Obsolete]
    public void Add(int item) => Count += item;

    /// <inheritdoc/>
    public IEnumerator GetEnumerator() => Array.Empty<int>().GetEnumerator();
}

/// <summary>A base type with an obsolete member.</summary>
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public class Ancestor
{
    /// <summary>An obsolete member.</summary>
    // ruleid: dotnet:CA1041
    [Obsolete]
    public virtual int Value() => 1;

    /// <summary>A current member.</summary>
    public virtual int Other() => 2;
}

/// <summary>A type that overrides each member.</summary>
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public class Heir : Ancestor
{
    /// <summary>Overrides an obsolete member without marking itself obsolete.</summary>
    // ruleid: dotnet:CS0672
    public override int Value() => 3;

    /// <summary>Marks a current member obsolete.</summary>
    // ruleid: dotnet:CA1041
    [Obsolete]
    // ruleid: dotnet:CS0809
    public override int Other() => 4;
}

/// <summary>A type that overrides each member as its base marks it.</summary>
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public class Faithful : Ancestor
{
    /// <summary>Overrides an obsolete member and marks itself obsolete.</summary>
    // ruleid: dotnet:CA1041
    [Obsolete]
    // ok: dotnet:CS0672
    public override int Value() => 5;

    /// <summary>Overrides a current member.</summary>
    // ok: dotnet:CS0809
    public override int Other() => 6;
}
