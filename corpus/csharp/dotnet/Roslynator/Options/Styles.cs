// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 17b11918-d900-4da3-bf03-6415c4ba8e2f
// Created: 2027

// COMPONENT: ForePassCorpusRoslynatorStyles
// PURPOSE: The cases of Roslynator's rules that need a style option, under the options in this folder's .editorconfig
//   (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace Corpus.Roslynator.Options;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Styles
{
    public static int[] Arrays()
    {
        // ruleid: dotnet:RCS1014
        int[] first = new int[] { 1, 2 };
        // ok: dotnet:RCS1014
        int[] second = new[] { 3, 4 };
        return first.Concat(second).ToArray();
    }

    // The rule reports the block, so the block shares the line of its method. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:RCS1016
    public static int Block() { return 1; }

    // ok: dotnet:RCS1016 here-ruleid: dotnet:RCS1181
    public static int Expression() => 2;

    public static string Empty()
    {
        // ruleid: dotnet:RCS1078 ruleid: dotnet:RCS1118
        string first = "";
        // ok: dotnet:RCS1078
        string second = string.Empty;
        return first + second;
    }

    public static async Task Wait()
    {
        // ruleid: dotnet:RCS1090 ruleid: dotnet:CA2007
        await Task.Delay(1);
        // ok: dotnet:RCS1090
        await Task.Delay(1).ConfigureAwait(false);
    }

    public static bool Flags(AttributeTargets targets)
    {
        // ruleid: dotnet:RCS1096
        bool first = targets.HasFlag(AttributeTargets.Class);
        // ok: dotnet:RCS1096
        bool second = (targets & AttributeTargets.Method) != 0;
        return first && second;
    }

    public static int Twice(int value) => value * 2;

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static List<int> Groups(List<int> items)
    {
        // ruleid: dotnet:RCS1207 ruleid: dotnet:RCS1077
        List<int> first = items.Select(item => Twice(item)).ToList();
        // ok: dotnet:RCS1207 ruleid: dotnet:RCS1077
        List<int> second = items.Select(Twice).ToList();
        return first.Concat(second).ToList();
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Modifiers
{
    // ruleid: dotnet:RCS1018 ruleid: dotnet:CS0649, dotnet:RCS1169 here-ruleid: dotnet:RCS1181
    int _count;

    // ok: dotnet:RCS1018 ruleid: dotnet:CS0649, dotnet:RCS1169 here-ruleid: dotnet:RCS1181
    private int _total;

    public int Sum() => _count + _total;
}
