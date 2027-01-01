// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: f75d373b-d6f1-41af-abea-e6b9be9d76c7
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorStatements
// PURPOSE: The cases of Roslynator's rules for braces, branches, and statements (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.IO;

namespace Corpus.Roslynator;

public static class Statements
{
    public static int Braces(int value)
    {
        // The rule reports the statement that has no braces.
        if (value > 0)
            // ruleid: dotnet:RCS1001
            return value
                + 1;
        // ok: dotnet:RCS1001
        if (value < 0)
        {
            return value
                - 1;
        }

        return 0;
    }

    public static int BracesElse(int value)
    {
        // ruleid: dotnet:RCS1003
        if (value > 0)
        {
            return 1;
        }
        else
            return value
                - 1;
    }

    public static int BracesBoth(int value)
    {
        // ok: dotnet:RCS1003
        if (value > 0)
        {
            return 1;
        }
        else
        {
            return value
                - 1;
        }
    }

    public static string Nested(string first, string second)
    {
        using (var one = new StringReader(first))
        {
            using (var two = new StringReader(second))
            {
                return one.ReadToEnd() + two.ReadToEnd();
            }
        }
    }

    public static string NotNested(string first, string second)
    {
        using var one = new StringReader(first);
        using var two = new StringReader(second);
        return one.ReadToEnd() + two.ReadToEnd();
    }

    public static int ElseIf(int value)
    {
        if (value > 10)
        {
            return 2;
        }
        else
        {
            if (value > 5)
            {
                return 1;
            }
        }

        return value > 0 ? 1 : 0;
    }

    public static void Name(string text)
    {
        // ruleid: dotnet:RCS1015
        ArgumentException.ThrowIfNullOrEmpty(text, "text");
        // ok: dotnet:RCS1015
        ArgumentException.ThrowIfNullOrEmpty(text, nameof(text));
    }

    public static int Switch(int value)
    {
        switch (value)
        {
            case 1:
            {
                return 1;
            }
            case 2:
                return 2;
            default:
                return 0;
        }
    }

    public static int Parens(int value)
    {
        // ruleid: dotnet:RCS1032
        return (value);
    }

    public static int NoParens(int value)
    {
        // ok: dotnet:RCS1032
        return value;
    }

    public static bool Literal(bool flag)
    {
        // ruleid: dotnet:RCS1033
        var wrong = flag == true;
        // ruleid: dotnet:RCS1049
        var compared = flag == false;
        // ok: dotnet:RCS1033, dotnet:RCS1049
        var right = !flag;
        return wrong || compared || right;
    }

    public static void Rethrow(Action work)
    {
        try
        {
            work();
        }
        catch (InvalidOperationException error)
        {
            Console.WriteLine(error.Message);
            // ruleid: dotnet:RCS1044
            throw error;
        }
    }

    public static void RethrowKept(Action work)
    {
        try
        {
            work();
        }
        catch (InvalidOperationException error)
        {
            Console.WriteLine(error.Message);
            // ok: dotnet:RCS1044
            throw;
        }
    }

    public static int Compound(int value)
    {
        // ruleid: dotnet:RCS1058
        value = value + 2;
        // ok: dotnet:RCS1058
        value += 2;
        // ruleid: dotnet:RCS1089, dotnet:RCS1058
        value = value + 1;
        // ok: dotnet:RCS1089
        value++;
        return value;
    }

    public static int MergeIf(int value, bool flag)
    {
        if (value > 0)
        {
            if (flag)
            {
                return 1;
            }
        }

        if (value < 0 && flag)
        {
            return -1;
        }

        return 0;
    }

    public static bool Negation(int value)
    {
        // ruleid: dotnet:RCS1068
        var wrong = !(value > 0);
        // ok: dotnet:RCS1068
        var right = value <= 0;
        return wrong && right;
    }

    public static string Labels(int value)
    {
        switch (value)
        {
            case 1:
                return "one";
            case 2:
            default:
                return "other";
        }
    }

    public static string DefaultOnly(int value)
    {
        switch (value)
        {
            case 1:
                return "one";
            default:
                break;
        }

        return "other";
    }

    public static bool ToReturn(int value)
    {
        // ruleid: dotnet:RCS1073
        if (value > 0)
        {
            return true;
        }

        return false;
    }

    public static bool Returned(int value)
    {
        // ok: dotnet:RCS1073
        return value > 0;
    }

    public static void Swallow(Action work)
    {
        try
        {
            work();
        }
        // ruleid: dotnet:RCS1075
        catch (Exception)
        {
        }
    }

    public static void Report(Action work)
    {
        try
        {
            work();
        }
        // ok: dotnet:RCS1075
        catch (InvalidOperationException error)
        {
            Console.WriteLine(error.Message);
        }
    }

    public static string Coalesce(string? text)
    {
        // ruleid: dotnet:RCS1084
        var wrong = text != null ? text : "none";
        // ok: dotnet:RCS1084
        var right = text ?? "none";
        return wrong + right;
    }

    public static string Text(string text)
    {
        // ruleid: dotnet:RCS1097
        var wrong = text.ToString();
        // ok: dotnet:RCS1097
        var right = text;
        return wrong + right;
    }

    public static bool Order(int value)
    {
        // ruleid: dotnet:RCS1098
        var wrong = 0 == value;
        // ok: dotnet:RCS1098
        var right = value == 0;
        return wrong && right;
    }

    public static string Last(int value)
    {
        switch (value)
        {
            // ruleid: dotnet:RCS1099
            default:
            case 1:
                return "one";
            case 2:
                return "two";
        }
    }

    public static string LastInPlace(int value)
    {
        switch (value)
        {
            case 1:
                return "one";
            // ok: dotnet:RCS1099
            case 2:
            default:
                return "two";
        }
    }

    public static bool Checked { get; private set; }

    public static void Assign(bool skip)
    {
        // ok: dotnet:RCS1103
        Checked = !skip;
    }
}
