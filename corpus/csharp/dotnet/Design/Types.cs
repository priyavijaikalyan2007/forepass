// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 996d6dee-d798-4ba4-b179-a1c4d7c27ab0
// Created: 2027

// COMPONENT: ForePassCorpusDesignTypes
// PURPOSE: The cases of the .NET rules for the design of types (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections;
using System.Collections.Generic;

namespace Corpus.Design;

// ruleid: dotnet:CA1005 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Triple<TFirst, TSecond, TThird>
{
    public TFirst? First { get; init; }
    public TSecond? Second { get; init; }
    public TThird? Third { get; init; }
}

// ok: dotnet:CA1005 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Pair<TFirst, TSecond>
{
    public TFirst? First { get; init; }
    public TSecond? Second { get; init; }
}

// ruleid: dotnet:CA1027 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Access
{
    None = 0,
    Read = 1,
    Write = 2,
    Execute = 4,
}

// ok: dotnet:CA1027 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Shade
{
    Light = 0,
    Medium = 1,
    Dark = 2,
}

// ruleid: dotnet:CA1028 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Small : byte
{
    None = 0,
    One = 1,
}

// ok: dotnet:CA1028 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Plain
{
    None = 0,
    One = 1,
}

// ruleid: dotnet:CA1040 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public interface IMarker
// ruleid: dotnet:RCS1251
{
}

// ok: dotnet:CA1040 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public interface INamed
{
    string Name { get; }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public interface IResettable
{
    void Reset();
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class OpenCounter : IResettable
{
    public int Count { get; private set; }

    // ruleid: dotnet:CA1033 here-ruleid: dotnet:RCS1181
    void IResettable.Reset() => Count = 0;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class SealedCounter : IResettable
{
    public int Count { get; private set; }

    // ok: dotnet:CA1033 here-ruleid: dotnet:RCS1181
    void IResettable.Reset() => Count = 0;
}

// ruleid: dotnet:CA1036 ruleid: dotnet:RCS1060, dotnet:RCS1223, dotnet:RCS1241 here-ruleid: dotnet:RCS1181
public sealed class Version2 : IComparable<Version2>
{
    public int Number { get; init; }

    public int CompareTo(Version2? other) => Number.CompareTo(other?.Number ?? 0);
}

// ruleid: dotnet:CA1058 ruleid: dotnet:CA1010, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class OldQueue : Queue
// ruleid: dotnet:RCS1251
{
}

// ok: dotnet:CA1058 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class NewQueue : Queue<int>
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:CA1064 ruleid: dotnet:CA1812, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal sealed class HiddenException : Exception
{
    public HiddenException()
    {
    }

    public HiddenException(string message) : base(message)
    {
    }

    public HiddenException(string message, Exception inner) : base(message, inner)
    {
    }
}

// ok: dotnet:CA1064 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class OpenException : Exception
{
    public OpenException()
    {
    }

    public OpenException(string message) : base(message)
    {
    }

    public OpenException(string message, Exception inner) : base(message, inner)
    {
    }
}

// ok: dotnet:CA1066, dotnet:CA2231 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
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

// ruleid: dotnet:CA1066, dotnet:CA2231 here-ruleid: dotnet:RCS1181
// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223
public readonly struct Loose
{
    public int X { get; init; }

    public override bool Equals(object? obj) => obj is Loose other && X == other.X;

    public override int GetHashCode() => X;
}

// ruleid: dotnet:CA1067 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Label : IEquatable<Label>
{
    public string Text { get; init; } = "";

    public bool Equals(Label? other) => other is not null && Text == other.Text;
}

// ok: dotnet:CA1067 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Tag : IEquatable<Tag>
{
    public string Text { get; init; } = "";

    public bool Equals(Tag? other) => other is not null && Text == other.Text;

    public override bool Equals(object? obj) => Equals(obj as Tag);

    public override int GetHashCode() => Text.GetHashCode(StringComparison.Ordinal);
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Publisher
{
    // ruleid: dotnet:CA1070 here-ruleid: dotnet:RCS1181
    public virtual event EventHandler? Changed;

    // ok: dotnet:CA1070 here-ruleid: dotnet:RCS1181
    public event EventHandler? Saved;

    // ruleid: dotnet:CA1030 here-ruleid: dotnet:RCS1181
    public void Raise()
    {
        Changed?.Invoke(this, EventArgs.Empty);
        Saved?.Invoke(this, EventArgs.Empty);
    }
}

// The rule skips a type that overrides Equals, and the compiler warns if it does not. here-ruleid: dotnet:RCS1181
// ruleid: dotnet:CS0660, dotnet:CS0661, dotnet:RCS1060, dotnet:RCS1223
public sealed class Money
{
    public decimal Amount { get; init; }

    // ruleid: dotnet:CA1046 ruleid: dotnet:CA2225 here-ruleid: dotnet:RCS1181
    public static bool operator ==(Money? left, Money? right) => left?.Amount == right?.Amount;

    // ruleid: dotnet:CA2225 here-ruleid: dotnet:RCS1181
    public static bool operator !=(Money? left, Money? right) => !(left == right);
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Cash
{
    public decimal Amount { get; init; }

    // ok: dotnet:CA1046 here-ruleid: dotnet:RCS1181
    public static bool operator ==(Cash? left, Cash? right) => left?.Amount == right?.Amount;

    public static bool operator !=(Cash? left, Cash? right) => !(left == right);

    public override bool Equals(object? obj) => obj is Cash other && other.Amount == Amount;

    public override int GetHashCode() => Amount.GetHashCode();
}

// ruleid: dotnet:CA1813 here-ruleid: dotnet:RCS1181
// ruleid: dotnet:CA1018, dotnet:RCS1060, dotnet:RCS1203, dotnet:RCS1223
public class LooseAttribute : Attribute
// ruleid: dotnet:RCS1251
{
}

// ok: dotnet:CA1813 here-ruleid: dotnet:RCS1181
[AttributeUsage(AttributeTargets.Class)]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class TightAttribute : Attribute
// ruleid: dotnet:RCS1251
{
}

[AttributeUsage(AttributeTargets.Class)]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class NamedAttribute : Attribute
{
    // ruleid: dotnet:CA1019 here-ruleid: dotnet:RCS1181
    public NamedAttribute(string name)
    {
        // ruleid: dotnet:CA1062
        Length = name.Length;
    }

    public int Length { get; }
}

[AttributeUsage(AttributeTargets.Class)]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class TitledAttribute : Attribute
{
    // ok: dotnet:CA1019 here-ruleid: dotnet:RCS1181
    public TitledAttribute(string title)
    {
        Title = title;
    }

    public string Title { get; }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Ancestor
{
    // ruleid: dotnet:CA1062, dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public int Measure(string value) => value.Length;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Heir : Ancestor
{
    // ruleid: dotnet:CA1061 ruleid: dotnet:CA1062, dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public int Measure(object value) => value.GetHashCode();
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Faithful : Ancestor
{
    // ok: dotnet:CA1061 ruleid: dotnet:CA1062, dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public int Measure(object value, int extra) => value.GetHashCode() + extra;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Deep1
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Deep2 : Deep1
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Deep3 : Deep2
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Deep4 : Deep3
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Deep5 : Deep4
// ruleid: dotnet:RCS1251
{
}

// ok: dotnet:CA1501 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Deep6 : Deep5
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:CA1501 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Deep7 : Deep6
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Grid
{
    // ruleid: dotnet:CA1814 here-ruleid: dotnet:RCS1181
    private readonly int[,] _cells = new int[2, 2];

    // ok: dotnet:CA1814 here-ruleid: dotnet:RCS1181
    private readonly int[][] _rows = [new int[2], new int[2]];

    public int Sum() => _cells[0, 0] + _rows[0][0];
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Catalog
{
    private readonly byte[] _data = new byte[4];

    // ruleid: dotnet:CA1819 ruleid: dotnet:RCS1085 here-ruleid: dotnet:RCS1181
    public byte[] Data => _data;

    // ok: dotnet:CA1819 here-ruleid: dotnet:RCS1181
    public IReadOnlyList<byte> View => _data;

    // ruleid: dotnet:CA2227 ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public List<string> Names { get; set; } = [];

    // ok: dotnet:CA2227 ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public List<string> Titles { get; } = [];
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Settings
{
    // ruleid: dotnet:CA2211 here-ruleid: dotnet:RCS1181
    public static int Limit = 4;

    // ok: dotnet:CA2211 here-ruleid: dotnet:RCS1181
    public const int Floor = 1;
}

// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public readonly struct Vector
{
    public int X { get; init; }

    // ruleid: dotnet:CA2225 ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static Vector operator +(Vector left, Vector right) => new() { X = left.X + right.X };
}

// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public readonly struct Amount
{
    public int Value { get; init; }

    // ok: dotnet:CA2225 ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static Amount operator +(Amount left, Amount right) => Add(left, right);

    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static Amount Add(Amount left, Amount right) => new() { Value = left.Value + right.Value };
}
