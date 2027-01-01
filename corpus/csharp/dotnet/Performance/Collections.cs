// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 2554ab84-03e4-4d95-a04c-a7595859fd51
// Created: 2026

// COMPONENT: ForePassCorpusDotnetCollections
// PURPOSE: The cases of the .NET rules for collections, dictionaries, and LINQ (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;

namespace Corpus.Performance;

public static class Collections
{
    public static int[] Nothing()
    {
        // ruleid: dotnet:CA1825
        var wrong = new int[0];
        // ok: dotnet:CA1825
        var right = Array.Empty<int>();
        return wrong.Length > right.Length ? wrong : right;
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static int Head(IReadOnlyList<int> items, List<int> list)
    {
        // ruleid: dotnet:CA1826, dotnet:RCS1246
        var wrong = items.First();
        // ok: dotnet:CA1826, dotnet:RCS1246 ruleid: dotnet:CA1062
        var right = items[0];
        // ruleid: dotnet:RCS1246
        var first = list.First();
        return wrong + right + first;
    }

    public static bool Some(IEnumerable<int> items)
    {
        // ruleid: dotnet:CA1827, dotnet:RCS1077 ruleid: dotnet:CA1851
        var wrong = items.Count() > 0;
        // ok: dotnet:CA1827, dotnet:RCS1077 ruleid: dotnet:CA1851
        var right = items.Any();
        return wrong && right;
    }

    public static async Task<bool> SomeRows(IQueryable<int> rows)
    {
        // ruleid: dotnet:CA1828 ruleid: dotnet:CA2007
        var wrong = await rows.CountAsync() > 0;
        // ok: dotnet:CA1828
        var right = await rows.AnyAsync().ConfigureAwait(false);
        return wrong && right;
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static int Size(List<int> items)
    {
        // ruleid: dotnet:CA1829, dotnet:RCS1077
        var wrong = items.Count();
        // ok: dotnet:CA1829 ruleid: dotnet:CA1062
        var right = items.Count;
        return wrong + right;
    }

    public static bool Waiting(ConcurrentQueue<int> queue)
    {
        // ruleid: dotnet:CA1836 ruleid: dotnet:CA1062
        var wrong = queue.Count == 0;
        // ok: dotnet:CA1836
        var right = queue.IsEmpty;
        return wrong && right;
    }

    public static bool Known(Dictionary<string, int> map, string key, int value)
    {
        // ruleid: dotnet:CA1841 ruleid: dotnet:CA1062
        var wrong = map.Keys.Contains(key);
        // ok: dotnet:CA1841
        var right = map.ContainsKey(key) || map.ContainsValue(value);
        return wrong && right;
    }

    public static void Forget(Dictionary<string, int> map, string key)
    {
        // ruleid: dotnet:CA1853 ruleid: dotnet:CA1062
        if (map.ContainsKey(key))
        {
            map.Remove(key);
        }

        // ok: dotnet:CA1853
        map.Remove(key);
    }

    public static int Lookup(Dictionary<string, int> map, string key)
    {
        // ruleid: dotnet:CA1854 ruleid: dotnet:CA1062
        if (map.ContainsKey(key))
        {
            return map[key];
        }

        // ok: dotnet:CA1854
        return map.TryGetValue(key, out var value) ? value : 0;
    }

    public static void Insert(Dictionary<string, int> map, string key)
    {
        // ruleid: dotnet:CA1864 ruleid: dotnet:CA1062
        if (!map.ContainsKey(key))
        {
            map.Add(key, 1);
        }

        // ok: dotnet:CA1864
        map.TryAdd(key, 2);
    }

    public static void Remember(HashSet<string> seen, string name)
    {
        // ruleid: dotnet:CA1868 ruleid: dotnet:CA1062
        if (!seen.Contains(name))
        {
            seen.Add(name);
        }

        // ok: dotnet:CA1868
        seen.Add(name);
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static bool Filled(int[] values, List<int> list)
    {
        // ruleid: dotnet:CA1860 ruleid: dotnet:RCS1080
        var wrong = values.Any();
        // ok: dotnet:CA1860 ruleid: dotnet:CA1062
        var right = values.Length > 0 && list.Count > 0;
        return wrong && right;
    }

    public static void Wipe(Span<byte> buffer)
    {
        // ruleid: dotnet:CA1855
        buffer.Fill(0);
        // ok: dotnet:CA1855
        buffer.Clear();
    }

    private static readonly char[] s_separators = [',', ';'];

    public static string[] Split(string text)
    {
        // ruleid: dotnet:CA1861 ruleid: dotnet:CA1062
        var wrong = text.Split(new[] { ',', ';' });
        // ok: dotnet:CA1861
        var right = text.Split(s_separators);
        return wrong.Length > right.Length ? wrong : right;
    }
}
