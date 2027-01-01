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

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Declarations
{
    // ruleid: dotnet:RCS1020 here-ruleid: dotnet:RCS1181
    public static Nullable<int> Wrapped() => null;

    // ok: dotnet:RCS1020 here-ruleid: dotnet:RCS1181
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

    // ok: dotnet:RCS1047 here-ruleid: dotnet:RCS1181
    public static int CountAsync() => 1;

    // ok: dotnet:RCS1047 here-ruleid: dotnet:RCS1181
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

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Sealed
{
    // ruleid: dotnet:RCS1034 here-ruleid: dotnet:RCS1181
    public sealed override string ToString() => "sealed";
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Open
{
    public override string ToString() => "open";
}

// ruleid: dotnet:RCS1039 here-ruleid: dotnet:RCS1181
[Serializable()]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Marked;

[Serializable]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class MarkedShort;

// ruleid: dotnet:CA1008, dotnet:RCS1042, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Size : int
{
    Small = 1,
}

// ruleid: dotnet:CA1008, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Shape
{
    Round = 1,
}

// ruleid: dotnet:RCS1043, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public partial class Single;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Whole;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Locker
{
    public void Run()
    {
        // ruleid: dotnet:RCS1059 ruleid: dotnet:CA2002
        lock (this)
        {
            // ruleid: dotnet:CA1303
            Console.WriteLine("locked");
        }
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class SafeLocker
{
    private readonly object _gate = new();

    public void Run()
    {
        // ok: dotnet:RCS1059
        lock (_gate)
        {
            // ruleid: dotnet:CA1303
            Console.WriteLine("locked");
        }
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Base
{
    public Base()
    {
        // ruleid: dotnet:CA1303
        Console.WriteLine("base");
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Derived : Base
{
    // ruleid: dotnet:RCS1071 here-ruleid: dotnet:RCS1181
    public Derived() : base()
    {
        // ruleid: dotnet:CA1303
        Console.WriteLine("derived");
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class DerivedPlain : Base
{
    public DerivedPlain()
    {
        // ruleid: dotnet:CA1303
        Console.WriteLine("derived");
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Empty
{
    // ruleid: dotnet:RCS1074 here-ruleid: dotnet:RCS1181
    public Empty()
    {
    }

    public int Value { get; set; }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Semicolon
{
    public int Value { get; set; }
// ruleid: dotnet:RCS1055
};
