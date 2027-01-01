// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: e220d567-6a6b-437b-a569-ed3331f348cf
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorSimplify
// PURPOSE: The cases of Roslynator's rules that simplify expressions and statements (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;

namespace Corpus.Roslynator;

// ruleid: dotnet:RCS1102 ruleid: dotnet:CA1052, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class OnlyStatic
{
    public static int Value() => 1;
}

// ok: dotnet:RCS1102 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class AlreadyStatic
{
    public static int Value() => 1;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Simplify
{
    public static bool Conditional(bool flag)
    {
        // ruleid: dotnet:RCS1104
        return flag ? true : false;
    }

    public static bool Plain(bool flag)
    {
        // ok: dotnet:RCS1104
        return flag;
    }

    public static char First(string text)
    {
        // ruleid: dotnet:RCS1107 ruleid: dotnet:CA1062
        return text.ToCharArray()[0];
    }

    public static char Index(string text)
    {
        // ok: dotnet:RCS1107 ruleid: dotnet:CA1062
        return text[0];
    }

    public static bool Blank(string text)
    {
        // ruleid: dotnet:RCS1113
        return text == null || text.Length == 0;
    }

    public static bool BlankMethod(string text)
    {
        // ok: dotnet:RCS1113
        return string.IsNullOrEmpty(text);
    }

    public static bool Empty(string text)
    {
        // ruleid: dotnet:RCS1156 ruleid: dotnet:CA1820
        return text == "";
    }

    public static bool EmptyLength(string text)
    {
        // ok: dotnet:RCS1156 ruleid: dotnet:CA1062
        return text.Length == 0;
    }

    public static bool IsText(object item)
    {
        // ruleid: dotnet:RCS1172
        return item as Publisher != null;
    }

    public static bool IsTextPattern(object item)
    {
        // ok: dotnet:RCS1172
        return item is Publisher;
    }

    public static string Joined(string text)
    {
        // ruleid: dotnet:RCS1190
        return text + "a" + "b";
    }

    public static string JoinedOnce(string text)
    {
        // ok: dotnet:RCS1190
        return text + "ab";
    }

    public static string Verbatim()
    {
        // ruleid: dotnet:RCS1192
        return @"plain";
    }

    public static string VerbatimPath()
    {
        // ok: dotnet:RCS1192
        return @"a\b";
    }

    public static string Fallback(string text)
    {
        // ruleid: dotnet:RCS1128
        string result = text;
        if (result == null)
        {
            result = Environment.NewLine;
        }

        return result;
    }

    public static string FallbackCoalesce(string text)
    {
        // ok: dotnet:RCS1128
        return text ?? Environment.NewLine;
    }

    public static string Choose(string first, string second)
    {
        string result;
        // ruleid: dotnet:RCS1173, dotnet:RCS1179
        if (first != null)
        {
            result = first;
        }
        else
        {
            result = second;
        }

        return result;
    }

    public static string ChooseCoalesce(string first, string second)
    {
        // ok: dotnet:RCS1173
        return first ?? second;
    }

    public static int Pick(bool flag, int first, int second)
    {
        int result = first;
        // ruleid: dotnet:RCS1179
        if (flag)
        {
            result = second;
        }
        else
        {
            result = first + second;
        }

        return result;
    }

    public static int PickDirect(bool flag, int first, int second)
    {
        // ok: dotnet:RCS1179
        if (flag)
        {
            return second;
        }

        return first + second;
    }

    public static void Call(Publisher publisher)
    {
        // ruleid: dotnet:RCS1146
        if (publisher != null)
            publisher.Raise();
    }

    public static void CallConditional(Publisher publisher)
    {
        // ok: dotnet:RCS1146
        publisher?.Raise();
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static List<string> Lazy(List<string> items)
    {
        List<string> list = items;
        Console.WriteLine(list);
        // ruleid: dotnet:RCS1180
        if (list == null)
        {
            list = new List<string>();
        }

        list.Add(string.Empty);
        return list;
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static List<string> LazyInline(List<string> items)
    {
        // ok: dotnet:RCS1180
        List<string> list = items ?? new List<string>();
        list.Add(string.Empty);
        return list;
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Publisher
{
    public event EventHandler Changed;

    public void Subscribe()
    {
        // ruleid: dotnet:RCS1114
        Changed += new EventHandler(OnChanged);
        // ok: dotnet:RCS1114
        Changed += OnChanged;
    }

    // ruleid: dotnet:CA1030 here-ruleid: dotnet:RCS1181
    public void Raise() => Changed?.Invoke(this, EventArgs.Empty);

    protected virtual void OnChanged(object sender, EventArgs e)
    {
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Locals
{
    public static string Constant()
    {
        // ruleid: dotnet:RCS1118
        string text = "a";
        return text + Environment.NewLine;
    }

    public static string AlreadyConstant()
    {
        // ok: dotnet:RCS1118
        const string text = "a";
        return text + Environment.NewLine;
    }
}
