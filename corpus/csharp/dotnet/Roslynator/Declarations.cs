// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 58d00c55-55ac-446e-876a-4e9bca6b6f9b
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorDeclarations
// PURPOSE: The cases of Roslynator's rules for declarations, attributes, enums, and lambdas (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Threading.Tasks;

namespace Corpus.Roslynator;

public static class Declarations
{
    // ruleid: dotnet:RCS1020
    public static Nullable<int> Wrapped() => null;

    // ok: dotnet:RCS1020
    public static int? Short() => null;

    public static Func<int, int> Lambda()
    {
        // ruleid: dotnet:RCS1021
        return value => { return value + 1; };
    }

    public static Func<int, int> ExpressionLambda()
    {
        // ok: dotnet:RCS1021
        return value => value + 1;
    }

    // ruleid: dotnet:RCS1047
    public static int CountAsync() => 1;

    // ok: dotnet:RCS1047
    public static Task<int> LoadAsync() => Task.FromResult(1);

    public static Func<int> Anonymous()
    {
        // ruleid: dotnet:RCS1048
        return delegate () { return 1; };
    }

    public static Func<int> Arrow()
    {
        // ok: dotnet:RCS1048
        return () => 1;
    }
}

public sealed class Sealed
{
    public sealed override string ToString() => "sealed";
}

public class Open
{
    public override string ToString() => "open";
}

[Serializable()]
public sealed class Marked;

[Serializable]
public sealed class MarkedShort;

public enum Size : int
{
    Small = 1,
}

public enum Shape
{
    Round = 1,
}

public partial class Single;

public class Whole;

public sealed class Locker
{
    public void Run()
    {
        // ruleid: dotnet:RCS1059
        lock (this)
        {
            Console.WriteLine("locked");
        }
    }
}

public sealed class SafeLocker
{
    private readonly object _gate = new();

    public void Run()
    {
        // ok: dotnet:RCS1059
        lock (_gate)
        {
            Console.WriteLine("locked");
        }
    }
}

public class Base
{
    public Base()
    {
        Console.WriteLine("base");
    }
}

public sealed class Derived : Base
{
    public Derived() : base()
    {
        Console.WriteLine("derived");
    }
}

public sealed class DerivedPlain : Base
{
    public DerivedPlain()
    {
        Console.WriteLine("derived");
    }
}

public sealed class Empty
{
    public Empty()
    {
    }

    public int Value { get; set; }
}

public sealed class Semicolon
{
    public int Value { get; set; }
};
