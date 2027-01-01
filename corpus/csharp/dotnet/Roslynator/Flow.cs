// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 0d4aa3bd-b154-4b22-bffd-4342cb75c8f3
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorFlow
// PURPOSE: The cases of Roslynator's rules for control flow, tasks, and members (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace Corpus.Roslynator;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Flow
{
    public static string Named(string first, string second)
    {
        // ruleid: dotnet:RCS1205
        return Join(second: second, first: first);
    }

    public static string NamedInOrder(string first, string second)
    {
        // ok: dotnet:RCS1205
        return Join(first: first, second: second);
    }

    public static string Join(string first, string second) => first + second;

    public static string Text(object value)
    {
        // ruleid: dotnet:RCS1206
        return value != null ? value.ToString() : null;
    }

    public static string TextConditional(object value)
    {
        // ok: dotnet:RCS1206
        return value?.ToString();
    }

    public static Task<object> Missing()
    {
        // ruleid: dotnet:RCS1210
        return null;
    }

    public static Task<object> Completed()
    {
        // ok: dotnet:RCS1210
        return Task.FromResult<object>(null);
    }

    public static string Interpolated()
    {
        // ruleid: dotnet:RCS1214
        return $"plain";
    }

    public static string InterpolatedValue(int value)
    {
        // ok: dotnet:RCS1214
        return $"value {value}";
    }

    public static void Branch(bool flag)
    {
        // ruleid: dotnet:RCS1218
        if (flag)
        {
        }
        else
        {
            Console.WriteLine();
        }
    }

    public static void BranchNegated(bool flag)
    {
        // ok: dotnet:RCS1218
        if (!flag)
        {
            Console.WriteLine();
        }
    }

    public static bool Cast(object value, string text)
    {
        // ruleid: dotnet:RCS1220
        return value is string && ((string)value) == text;
    }

    public static bool CastPattern(object value, string text)
    {
        // ok: dotnet:RCS1220
        return value is string other && other == text;
    }

    public static int Length(object value)
    {
        // ruleid: dotnet:RCS1221
        var text = value as string;
        if (text == null)
        {
            return 0;
        }

        return text.Length;
    }

    public static int LengthPattern(object value)
    {
        // ok: dotnet:RCS1221
        if (value is not string text)
        {
            return 0;
        }

        return text.Length;
    }

    public static IEnumerable<string> Lines(string text)
    {
        // ruleid: dotnet:CA1510, dotnet:RCS1255
        if (text == null)
            throw new ArgumentNullException(nameof(text));

        // ruleid: dotnet:RCS1227
        yield return text;
    }

    public static IEnumerable<string> LinesChecked(string text)
    {
        // ok: dotnet:RCS1227
        ArgumentNullException.ThrowIfNull(text);
        return LinesOf(text);
    }

    private static IEnumerable<string> LinesOf(string text)
    {
        yield return text;
    }

    // ruleid: dotnet:RCS1229 here-ruleid: dotnet:RCS1181
    public static Task<string> ReadScoped(IDisposable resource)
    {
        using (resource)
        {
            return Fetch();
        }
    }

    public static async Task<string> ReadLater(IDisposable resource)
    {
        // ok: dotnet:RCS1229
        using (resource)
        {
            // ruleid: dotnet:CA2007
            return await Fetch();
        }
    }

    public static Task<string> Fetch() => Task.FromResult(string.Empty);

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static IEnumerable<string> Walk(List<string> items)
    {
        // ruleid: dotnet:RCS1230 ruleid: dotnet:CA1062
        using (List<string>.Enumerator cursor = items.GetEnumerator())
        {
            while (cursor.MoveNext())
            {
                yield return cursor.Current;
            }
        }
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static IEnumerable<string> WalkEach(List<string> items)
    {
        // ok: dotnet:RCS1230 ruleid: dotnet:CA1062
        foreach (string item in items)
        {
            yield return item;
        }
    }

    public static bool Either(bool first, bool second)
    {
        // ruleid: dotnet:RCS1233
        return first | second;
    }

    public static bool EitherShort(bool first, bool second)
    {
        // ok: dotnet:RCS1233
        return first || second;
    }

    public static int Ordinal(string first, string second)
    {
        // ruleid: dotnet:RCS1235
        return string.Compare(first, second, StringComparison.Ordinal);
    }

    public static int OrdinalMethod(string first, string second)
    {
        // ok: dotnet:RCS1235
        return string.CompareOrdinal(first, second);
    }

    public static void Filter(Action action)
    {
        try
        {
            // ruleid: dotnet:CA1062
            action();
        }
        catch (Exception error)
        {
            // ruleid: dotnet:RCS1236
            if (!(error is InvalidOperationException))
            {
                throw;
            }

            Console.WriteLine(error.Message);
        }
    }

    public static void FilterWhen(Action action)
    {
        try
        {
            // ruleid: dotnet:CA1062
            action();
        }
        // ok: dotnet:RCS1236
        catch (InvalidOperationException error)
        {
            Console.WriteLine(error.Message);
        }
    }

    public static void Count(Func<bool> more)
    {
        int index = 0;
        // ruleid: dotnet:RCS1239 ruleid: dotnet:CA1062
        while (more())
        {
            Console.WriteLine(index);
            index++;
        }
    }

    public static void CountFor(int limit)
    {
        // ok: dotnet:RCS1239
        for (int index = 0; index < limit; index++)
        {
            Console.WriteLine(index);
        }
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static bool None(List<string> items)
    {
        // ruleid: dotnet:RCS1240 ruleid: dotnet:CA1062
        return items.Count <= 0;
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static bool NoneEqual(List<string> items)
    {
        // ok: dotnet:RCS1240 ruleid: dotnet:CA1062
        return items.Count == 0;
    }

    public static bool Assigned(bool flag)
    {
        bool result = flag;
        // ruleid: dotnet:RCS1212
        result = false;
        return result;
    }

    public static bool AssignedOnce(bool flag)
    {
        // ok: dotnet:RCS1212 ruleid: dotnet:RCS1124
        bool result = !flag;
        return result;
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Members
{
    // ruleid: dotnet:RCS1213 here-ruleid: dotnet:RCS1181
    private static string Unused() => null;

    // ok: dotnet:RCS1213 here-ruleid: dotnet:RCS1181
    private static string Used() => null;

    public static string Call() => Used();
}

// ruleid: dotnet:RCS1225 ruleid: dotnet:CA1052, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Hidden
{
    private Hidden()
    {
    }

    public static int Value() => 1;
}

// ok: dotnet:RCS1225 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class HiddenSealed
{
    private HiddenSealed()
    {
    }

    public static int Value() => 1;
}

// ruleid: dotnet:CA1008, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Twice
{
    First = 1,
    // ruleid: dotnet:RCS1234 ruleid: dotnet:CA1069 here-ruleid: dotnet:RCS1181
    Again = 1,
    // ok: dotnet:RCS1234 here-ruleid: dotnet:RCS1181
    Second = 2,
}
