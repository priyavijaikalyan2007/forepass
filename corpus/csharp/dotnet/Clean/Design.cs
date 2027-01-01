// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: a6caa757-e874-418e-bf2e-4cb11aa826b9
// Created: 2027

// COMPONENT: ForePassCorpusCleanDesign
// PURPOSE: The clean cases of the .NET rules for the design of types and members (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;

namespace Corpus.Clean;

[DebuggerDisplay("{Value}")]
// ok: dotnet:CA1000, dotnet:RCS1223 ruleid: dotnet:RCS1060
public sealed class Box<T>
{
    public T? Value { get; init; }

    public T? Get() => Value;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Lists
{
    // ok: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static IReadOnlyList<int> Numbers() => [1, 2];
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class TickArgs : EventArgs
{
    public int Count { get; init; }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Clock
{
    // ok: dotnet:CA1003 here-ruleid: dotnet:RCS1181
    public event EventHandler<TickArgs>? Ticked;

    // ok: dotnet:CA1030 here-ruleid: dotnet:RCS1181
    public void Publish() => Ticked?.Invoke(this, new TickArgs { Count = 1 });
}

// ok: dotnet:CA1008, dotnet:CA1069, dotnet:RCS1042, dotnet:RCS1161 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Mode
{
    None = 0,
    Fast = 1,
    Slow = 2,
}

// ok: dotnet:CA2217 here-ruleid: dotnet:RCS1181
[Flags]
// ruleid: dotnet:RCS1060
public enum Rights
{
    None = 0,
    Read = 1,
    Write = 2,
}

// ok: dotnet:CA1010 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Bag : IEnumerable<int>
{
    private readonly List<int> _items = [1];

    public IEnumerator<int> GetEnumerator() => _items.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public abstract class Base
{
    // ok: dotnet:CA1012 here-ruleid: dotnet:RCS1181
    protected Base(int size)
    {
        Size = size;
    }

    public int Size { get; }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Derived : Base
{
    // ok: dotnet:RCS1071 here-ruleid: dotnet:RCS1181
    public Derived() : base(4)
    {
    }
}

// ok: dotnet:CA1018 here-ruleid: dotnet:RCS1181
[AttributeUsage(AttributeTargets.Class)]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class MarkAttribute : Attribute
// ruleid: dotnet:RCS1251
{
}

// ok: dotnet:CA1032 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class ParseException : Exception
{
    public ParseException()
    {
    }

    public ParseException(string message) : base(message)
    {
    }

    public ParseException(string message, Exception inner) : base(message, inner)
    {
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Outer
{
    // ok: dotnet:CA1034 here-ruleid: dotnet:RCS1181
    private sealed class Inner
    {
        public int Value { get; init; }
    }

    // ruleid: dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public int Read() => new Inner { Value = 2 }.Value;
}

// ok: dotnet:CA1036, dotnet:RCS1241 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Rank : IComparable<Rank>, IComparable
{
    public int Number { get; init; }

    public int CompareTo(Rank? other) => Number.CompareTo(other?.Number ?? 0);

    public int CompareTo(object? obj) => CompareTo(obj as Rank);

    public override bool Equals(object? obj) => obj is Rank other && other.Number == Number;

    public override int GetHashCode() => Number;

    public static bool operator ==(Rank? left, Rank? right) => Equals(left, right);

    public static bool operator !=(Rank? left, Rank? right) => !Equals(left, right);

    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static bool operator <(Rank left, Rank right) => left.CompareTo(right) < 0;

    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static bool operator >(Rank left, Rank right) => left.CompareTo(right) > 0;

    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static bool operator <=(Rank left, Rank right) => left.CompareTo(right) <= 0;

    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static bool operator >=(Rank left, Rank right) => left.CompareTo(right) >= 0;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Retired
{
    // ok: dotnet:CA1041 here-ruleid: dotnet:RCS1181
    [Obsolete("Call Current.")]
    public static int Old() => 1;

    public static int Current() => 2;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Table
{
    private readonly int[] _cells = new int[4];

    // ok: dotnet:CA1043 here-ruleid: dotnet:RCS1181
    public int this[int index] => _cells[index];

    // ok: dotnet:CA1051, dotnet:CA1823 here-ruleid: dotnet:RCS1181
    private readonly int _size = 4;

    // ruleid: dotnet:RCS1085 here-ruleid: dotnet:RCS1181
    public int Size => _size;
}

// ok: dotnet:CA1052, dotnet:CA1050 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Holder
{
    public static int Value => 1;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Links
{
    // ok: dotnet:CA1054 here-ruleid: dotnet:RCS1181
    public static string Host(Uri address)
    {
        // ok: dotnet:CA1510, dotnet:RCS1255
        ArgumentNullException.ThrowIfNull(address);
        // ok: dotnet:CA1062
        return address.Host;
    }
}

// ok: dotnet:CA1815 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public readonly struct Point : IEquatable<Point>
{
    public int X { get; init; }

    public bool Equals(Point other) => X == other.X;

    public override bool Equals(object? obj) => obj is Point other && Equals(other);

    public override int GetHashCode() => X;

    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static bool operator ==(Point left, Point right) => left.Equals(right);

    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static bool operator !=(Point left, Point right) => !left.Equals(right);
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal sealed class Worker
{
    // ruleid: dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public int Run() => 1;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Workers
{
    // ok: dotnet:CA1812 here-ruleid: dotnet:RCS1181
    public static int Start() => new Worker().Run();
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Constants
{
    // ok: dotnet:CA1802 here-ruleid: dotnet:RCS1181
    public const string Name = "corpus";
}

// ok: dotnet:RCS1043 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public partial class Split
{
    public int First { get; init; }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public partial class Split
{
    public int Second { get; init; }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Shape
{
    public virtual int Sides() => 0;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Polygon : Shape
{
    // ok: dotnet:RCS1034 here-ruleid: dotnet:RCS1181
    public sealed override int Sides() => 3;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Counter
{
    // ok: dotnet:RCS1129 ruleid: dotnet:RCS1169 here-ruleid: dotnet:RCS1181
    private int _value = 1;

    // ok: dotnet:RCS1074 here-ruleid: dotnet:RCS1181
    public Counter(int start)
    {
        _value += start;
    }

    public int Value => _value;
}

// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public readonly struct Large
{
    public long A { get; init; }
    public long B { get; init; }
    public long C { get; init; }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Sums
{
    // ok: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static long Add(in Large value) => value.A + value.B + value.C;
}

// ok: dotnet:RCS1039 here-ruleid: dotnet:RCS1181
[Serializable]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Stored
{
    public int Value { get; init; }
}

// ok: dotnet:CA2237 here-ruleid: dotnet:RCS1181
[Serializable]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Record : System.Runtime.Serialization.ISerializable
{
    public int Value { get; init; }

    public void GetObjectData(System.Runtime.Serialization.SerializationInfo info,
        System.Runtime.Serialization.StreamingContext context)
    {
        ArgumentNullException.ThrowIfNull(info);
        info.AddValue("value", Value);
    }
}
