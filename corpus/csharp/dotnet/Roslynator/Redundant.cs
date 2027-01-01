// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: ba8bdc72-85a3-4d1b-aa90-7643e8383b73
// Created: 2027

// COMPONENT: ForePassCorpusRoslynatorRedundant
// PURPOSE: The cases of Roslynator's rules for redundant and simpler code that every rule now runs for (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading.Tasks;

namespace Corpus.Roslynator;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Redundant
{
    public static int Predefined()
    {
        // ruleid: dotnet:RCS1013 ruleid: dotnet:RCS1118
        Int32 first = 1;
        // ok: dotnet:RCS1013 ruleid: dotnet:RCS1118
        int second = 2;
        return first + second;
    }

    // ruleid: dotnet:RCS1019 here-ruleid: dotnet:RCS1181
    static public int Order() => 1;

    // ok: dotnet:RCS1019 here-ruleid: dotnet:RCS1181
    public static int Ordered() => 2;

    public static int Unfinished(int value)
    {
        if (value > 0)
        {
            // ruleid: dotnet:RCS1079
            throw new NotImplementedException();
        }

        // ok: dotnet:RCS1079
        throw new NotSupportedException();
    }

    public static int Declarations()
    {
        // ruleid: dotnet:RCS1081 ruleid: dotnet:RCS1118
        int first = 1, second = 2;
        // ok: dotnet:RCS1081 ruleid: dotnet:RCS1118
        int third = 3;
        return first + second + third;
    }

    public static void Dispose(byte[] data)
    {
        using (var stream = new MemoryStream())
        {
            stream.Write(data);
            // The rule reads a call that ends the block of its using statement.
            // ruleid: dotnet:RCS1133
            stream.Dispose();
        }
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static void Trailing(List<int> items)
    {
        // ruleid: dotnet:CA1062
        foreach (int item in items)
        {
            items.Add(item);
            // ruleid: dotnet:RCS1134
            continue;
        }

        // ruleid: dotnet:RCS1134
        return;
    }

    public static int Sections(int value)
    {
        switch (value)
        {
            // A comment inside a section makes it differ from the next, and the rule reports the statement.
            // ruleid: dotnet:RCS1136
            case 1: return 5;
            case 2:
                return 5;
            // ok: dotnet:RCS1136
            case 3: return 6;
            default:
                return 0;
        }
    }

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static string Coalesce(string? text)
    {
        // ruleid: dotnet:RCS1143 ruleid: dotnet:CS8632
        string? first = text ?? null;
        // ok: dotnet:RCS1143
        string second = text ?? "none";
        return first + second;
    }

    public static int Casts(string text)
    {
        // ruleid: dotnet:RCS1145 ruleid: dotnet:CS8632
        string? first = text as string;
        // ruleid: dotnet:RCS1151 ruleid: dotnet:CA1062
        int second = ((string)text).Length;
        // ok: dotnet:RCS1145, dotnet:RCS1151
        object third = text;
        return (first?.Length ?? 0) + second + third.GetHashCode();
    }

    // The rule reports the method's async keyword. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:RCS1174
    public static async Task<int> Await()
    {
        // ruleid: dotnet:CA2007
        return await Task.FromResult(1);
    }

    // ok: dotnet:RCS1174 here-ruleid: dotnet:RCS1181
    public static async Task<int> AwaitTwice()
    {
        // ruleid: dotnet:CA2007
        int first = await Task.FromResult(1);
        // ruleid: dotnet:CA2007
        return first + await Task.FromResult(2);
    }

    public static string Interpolated(string first, string second)
    {
        // ruleid: dotnet:RCS1217
        string joined = $"{first}{second}";
        // ok: dotnet:RCS1217 ruleid: dotnet:CA1062
        string labeled = $"{first}: {second.Length}";
        return joined + labeled;
    }

    public static int Nested(int value)
    {
        // ruleid: dotnet:RCS1238
        int first = value > 10 ? 2 : value > 5 ? 1 : 0;
        // ok: dotnet:RCS1238
        int second = value > 10 ? 2 : 0;
        return first + second;
    }

    // The rule skips a variable's initializer, so these cases return the default. here-ruleid: dotnet:RCS1181
    public static int Default()
    {
        // ruleid: dotnet:RCS1244
        return default(int);
    }

    public static int Plain()
    {
        // ok: dotnet:RCS1244
        return default;
    }

    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static string Boxing(Guid id, string text)
    {
        var builder = new StringBuilder(text);
        // ruleid: dotnet:RCS1198
        builder.Append(id);
        // ok: dotnet:RCS1198
        return builder.Append(id.ToString()).ToString();
    }
}

// ruleid: dotnet:RCS1161 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Hue
{
    Red,
    Green,
}

// ok: dotnet:RCS1161 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Extent
{
    Small = 0,
    Large = 1,
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Retry
{
    // ruleid: dotnet:RCS1188 ruleid: dotnet:CA1805 here-ruleid: dotnet:RCS1181
    public int Retries { get; set; } = 0;

    // ok: dotnet:RCS1188 here-ruleid: dotnet:RCS1181
    public int Limit { get; set; } = 3;
}

// The rule stops at a base class, so these cases are interfaces. here-ruleid: dotnet:RCS1181
// ruleid: dotnet:RCS1182 ruleid: dotnet:RCS1060
public interface INumbers : IList<int>, IEnumerable<int>
// ruleid: dotnet:RCS1251
{
}

// ok: dotnet:RCS1182 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public interface IWords : IList<string>
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public abstract class Outline
{
    public abstract int Scale(int factor);
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Square : Outline
{
    // ruleid: dotnet:RCS1168 here-ruleid: dotnet:RCS1181
    public override int Scale(int times) => times * 2;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Circle : Outline
{
    // ok: dotnet:RCS1168 here-ruleid: dotnet:RCS1181
    public override int Scale(int factor) => factor * 3;
}

// ruleid: dotnet:RCS1052 here-ruleid: dotnet:RCS1181
[Serializable, CLSCompliant(false)]
// ruleid: dotnet:CS3021, dotnet:RCS1060, dotnet:RCS1223
public sealed class Pair
{
    public int First { get; init; }
}

// ok: dotnet:RCS1052 here-ruleid: dotnet:RCS1181
[Serializable]
[CLSCompliant(false)]
// ruleid: dotnet:CS3021, dotnet:RCS1060, dotnet:RCS1223
public sealed class Triple
{
    public int First { get; init; }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Regions
{
    #region Values
    public static int One => 1;
    // ruleid: dotnet:RCS1189
    #endregion

    #region Others
    public static int Two => 2;
    // ok: dotnet:RCS1189
    #endregion Others
}
