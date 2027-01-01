// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: e1514b9f-13e7-45e8-9027-5d94873f6074
// Created: 2027

// COMPONENT: ForePassCorpusMetricsComplexity
// PURPOSE: The cases of the rules for complexity, maintainability, and coupling (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Corpus.Metrics;

// ruleid: dotnet:CA1505, dotnet:CA1506 here-ruleid: dotnet:RCS1181
public static class Complexity
{
    // The default threshold of CA1502 is 25, so this method has more branches than that. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:CA1502
    public static int Branchy(int value)
    {
        switch (value)
        {
            case 1: return 11;
            case 2: return 12;
            case 3: return 13;
            case 4: return 14;
            case 5: return 15;
            case 6: return 16;
            case 7: return 17;
            case 8: return 18;
            case 9: return 19;
            case 10: return 20;
            case 11: return 21;
            case 12: return 22;
            case 13: return 23;
            case 14: return 24;
            case 15: return 25;
            case 16: return 26;
            case 17: return 27;
            case 18: return 28;
            case 19: return 29;
            case 20: return 30;
            case 21: return 31;
            case 22: return 32;
            case 23: return 33;
            case 24: return 34;
            case 25: return 35;
            case 26: return 36;
            default: return 0;
        }
    }

    // ok: dotnet:CA1502, dotnet:CA1505, dotnet:CA1506 here-ruleid: dotnet:RCS1181
    public static int Simple(int value) => value + 1;

    // ruleid: dotnet:CA1505, dotnet:CA1506 here-ruleid: dotnet:RCS1181
    public static string Coupled(string path)
    {
        var builder = new StringBuilder();
        var list = new List<string>();
        var set = new HashSet<string>();
        var queue = new Queue<string>();
        var stack = new Stack<string>();
        var map = new Dictionary<string, int>();
        var info = new FileInfo(path);
        var folder = new DirectoryInfo(path);
        var uri = new Uri("https://example.com/");
        var when = DateTimeOffset.UnixEpoch;
        var span = TimeSpan.FromSeconds(1);
        for (int i = 0; i < 3; i++)
        {
            // ruleid: dotnet:CA1062
            if (i % 2 == 0 && path.Length > i)
            {
                list.Add(path[i..]);
                set.Add(path + i);
            }
            else if (i > 1 || path.Length == 0)
            {
                queue.Enqueue(path);
                stack.Push(path);
            }
            else
            {
                // ruleid: dotnet:RCS1123
                map[path] = i * 2 + path.Length / 3 - 1;
            }
        }

        // ruleid: dotnet:RCS1201
        builder.Append(info.Name).Append(folder.Name).Append(uri.Host).Append(when.Year).Append(span.Seconds);
        builder.Append(list.Count).Append(set.Count).Append(queue.Count).Append(stack.Count);
        return builder.Append(map.Count).ToString();
    }
}
