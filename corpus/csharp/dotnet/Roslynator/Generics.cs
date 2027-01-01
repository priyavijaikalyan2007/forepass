// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 8f91ce28-a144-44b7-8910-143e853c451f
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorGenerics
// PURPOSE: The cases of Roslynator's rules for generics, enums, strings, and resources (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Corpus.Roslynator;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Color
{
    Red = 0,
    Blue = 1,
}

[Flags]
// ruleid: dotnet:RCS1060
public enum Access
{
    None = 0,
    Read = 1,
    Write = 2,
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Generics
{
    public static string Interpolation(string name)
    {
        // ruleid: dotnet:RCS1105
        return $"name {"is"} {name}";
    }

    public static string InterpolationOnce(string name)
    {
        // ok: dotnet:RCS1105
        return $"name is {name}";
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static IEnumerable<int> Filter(List<int> items)
    {
        // ruleid: dotnet:RCS1112
        return items.Where(item => item > 0).Where(item => item < 9);
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static IEnumerable<int> FilterOnce(List<int> items)
    {
        // ok: dotnet:RCS1112
        return items.Where(item => item > 0 && item < 9);
    }

    public static Color Mixed()
    {
        // ruleid: dotnet:RCS1130
        return Color.Red | Color.Blue;
    }

    public static Access Flags()
    {
        // ok: dotnet:RCS1130
        return Access.Read | Access.Write;
    }

    public static bool Unused<T>(T value)
    {
        // ruleid: dotnet:RCS1165
        return value == null;
    }

    public static bool Constrained<T>(T value)
        where T : class
    {
        // ok: dotnet:RCS1165
        return value == null;
    }

    public static bool Differ(bool first, bool second)
    {
        // ruleid: dotnet:RCS1195
        return (first && !second) || (!first && second);
    }

    public static bool DifferXor(bool first, bool second)
    {
        // ok: dotnet:RCS1195
        return first ^ second;
    }

    public static int TextLength(object value)
    {
        // ruleid: dotnet:RCS1202 ruleid: dotnet:CA1062, dotnet:CS8602
        return (value as string).Length;
    }

    public static int TextLengthChecked(object value)
    {
        // ok: dotnet:RCS1202
        return (value as string)?.Length ?? 0;
    }

    public static string Order<TFirst, TSecond>(TFirst first, TSecond second)
        // ruleid: dotnet:RCS1209
        where TSecond : class
        where TFirst : class
    {
        // ruleid: dotnet:CA1062
        return first.ToString() + second;
    }

    public static string Ordered<TFirst, TSecond>(TFirst first, TSecond second)
        // ok: dotnet:RCS1209
        where TFirst : class
        where TSecond : class
    {
        // ruleid: dotnet:CA1062
        return first.ToString() + second;
    }

    public static void Check(string? text = null)
    {
        // ruleid: dotnet:RCS1256 ruleid: dotnet:CA1510, dotnet:RCS1255
        if (text == null)
        {
            throw new ArgumentNullException(nameof(text));
        }

        Console.WriteLine(text);
    }

    public static void CheckRequired(string text)
    {
        // ok: dotnet:RCS1256
        ArgumentNullException.ThrowIfNull(text);
        Console.WriteLine(text);
    }

    public static RegexOptions Option()
    {
        // ruleid: dotnet:RCS1257
        return (RegexOptions)1;
    }

    public static RegexOptions OptionNamed()
    {
        // ok: dotnet:RCS1257
        return RegexOptions.IgnoreCase;
    }

    public static NumberStyles Styles()
    {
        // ruleid: dotnet:RCS1258
        return NumberStyles.Integer | NumberStyles.AllowLeadingWhite;
    }

    public static NumberStyles StylesOnce()
    {
        // ok: dotnet:RCS1258
        return NumberStyles.Integer;
    }

    public static string Raw()
    {
        // ruleid: dotnet:RCS1262
        return """plain""";
    }

    public static string RawQuoted()
    {
        // ok: dotnet:RCS1262
        return """say "hi" """;
    }

    public static string Quoted()
    {
        // ruleid: dotnet:RCS1266
        return @"say
""hi"" now";
    }

    public static string QuotedPlain()
    {
        // ok: dotnet:RCS1266
        return @"a\b";
    }

    public static string Concat(int value)
    {
        // ruleid: dotnet:RCS1267
        return string.Concat("value: ", value);
    }

    public static string ConcatInterpolated(int value)
    {
        // ok: dotnet:RCS1267
        return $"value: {value}";
    }

    public static bool Same(int first, int second)
    {
        // ruleid: dotnet:RCS1268
        return (first - second) == 0;
    }

    public static bool SameEqual(int first, int second)
    {
        // ok: dotnet:RCS1268
        return first == second;
    }

    public static void Rethrow(Action action)
    {
        try
        {
            // ruleid: dotnet:CA1062
            action();
        }
        // ruleid: dotnet:RCS1265
        catch
        {
            throw;
        }
        finally
        {
            Console.WriteLine();
        }
    }

    public static void RethrowFinally(Action action)
    {
        // ok: dotnet:RCS1265
        try
        {
            // ruleid: dotnet:CA1062
            action();
        }
        finally
        {
            Console.WriteLine();
        }
    }

    public static async Task Dispose(Func<Task<Resource>> open)
    {
        // ruleid: dotnet:RCS1261 ruleid: dotnet:CA1062, dotnet:CA2007
        using var resource = await open();
        Console.WriteLine(resource);
    }

    public static async Task DisposeAsync(Func<Task<Resource>> open)
    {
        // ok: dotnet:RCS1261 ruleid: dotnet:CA1062, dotnet:CA2007
        await using var resource = await open();
        Console.WriteLine(resource);
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Resource : IDisposable, IAsyncDisposable
{
    public void Dispose()
    {
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

// ruleid: dotnet:RCS1108 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public partial class Parts
{
    public static int First() => 1;
}

// ok: dotnet:RCS1108 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static partial class Parts
{
    public static int Second() => 2;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Described
{
    public override string ToString() => "described";

    // ok: dotnet:RCS1132 here-ruleid: dotnet:RCS1181
    public override int GetHashCode() => 1;

    public override bool Equals(object? obj) => ReferenceEquals(this, obj);
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Redescribed : Described
{
    // ruleid: dotnet:RCS1132 here-ruleid: dotnet:RCS1181
    public override string ToString() => base.ToString();
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Box<T>
{
    public T? Item { get; set; }

    // ruleid: dotnet:RCS1158 ruleid: dotnet:CA1000 here-ruleid: dotnet:RCS1181
    public static int Count() => 1;

    // ok: dotnet:RCS1158 ruleid: dotnet:CA1000 here-ruleid: dotnet:RCS1181
    public static T? Empty() => default;
}

// ruleid: dotnet:CA1012, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public abstract class OpenShape
{
    // ruleid: dotnet:RCS1160 ruleid: dotnet:RCS1074 here-ruleid: dotnet:RCS1181
    public OpenShape()
    {
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public abstract class Figure
{
    // ok: dotnet:RCS1160 here-ruleid: dotnet:RCS1181
    protected Figure()
    {
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class TypeParameters
{
    // ruleid: dotnet:RCS1164 here-ruleid: dotnet:RCS1181
    public static int Ignored<T>(int value) => value;

    // ok: dotnet:RCS1164 here-ruleid: dotnet:RCS1181
    public static T Kept<T>(T value) => value;
}

// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public struct Point
{
    // ruleid: dotnet:CA1051 here-ruleid: dotnet:RCS1181
    public int X;
}

// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public readonly struct FixedPoint
{
    // ruleid: dotnet:CA1051 here-ruleid: dotnet:RCS1181
    public readonly int X;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class References
{
    // ruleid: dotnet:RCS1242 here-ruleid: dotnet:RCS1181
    public static int Read(in Point point) => point.X;

    // ok: dotnet:RCS1242 here-ruleid: dotnet:RCS1181
    public static int ReadFixed(in FixedPoint point) => point.X;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Forgiving
{
    // ruleid: dotnet:RCS1249 here-ruleid: dotnet:RCS1181
    public string? Name { get; set; } = null!;

    // ok: dotnet:RCS1249 here-ruleid: dotnet:RCS1181
    public string Title { get; set; } = null!;
}
