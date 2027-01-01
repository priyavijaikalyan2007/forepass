// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 267fbfb5-cd27-46be-b5c1-0f774ba4c4bd
// Created: 2027

// COMPONENT: ForePassCorpusCleanUsage
// PURPOSE: The clean cases of the .NET rules for usage, globalization, and statements (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Corpus.Clean;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static partial class Usage
{
    private static readonly object s_gate = new();
    private static readonly Regex s_digits = new("[0-9]+", RegexOptions.None, TimeSpan.FromSeconds(1));

    public static int Read(string path)
    {
        try
        {
            return File.ReadAllText(path).Length;
        }
        // ok: dotnet:CA1031
        catch (IOException)
        {
            return 0;
        }
    }

    public static void Rethrow(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            // ok: dotnet:CA2200
            throw;
        }
    }

    public static int Finally(string path)
    {
        try
        {
            // ruleid: dotnet:CA1062
            return path.Length;
        }
        finally
        {
            // ok: dotnet:CA2219
            Console.Out.Flush();
        }
    }

    public static void Write(string text)
    {
        // ok: dotnet:CA1303
        Console.WriteLine(text);
    }

    public static string Format(int value, string text, string other)
    {
        // ok: dotnet:CA1305
        string first = value.ToString(CultureInfo.InvariantCulture);
        // ok: dotnet:CA1307 ruleid: dotnet:CA1062, dotnet:CA1847
        bool found = text.Contains("x", StringComparison.Ordinal);
        // ok: dotnet:CA1308
        string upper = text.ToUpperInvariant();
        // ok: dotnet:CA1310 ruleid: dotnet:RCS1235
        int order = string.Compare(text, other, StringComparison.Ordinal);
        // ok: dotnet:CA1820
        bool empty = text.Length == 0;
        return first + found + upper + order + empty;
    }

    public static void Check(string value)
    {
        // ruleid: dotnet:CA1062
        if (value.Length == 0)
        {
            // ok: dotnet:CA1507
            throw new ArgumentException("Empty.", nameof(value));
        }
    }

    public static int Enumerate(IEnumerable<int> items)
    {
        List<int> list = items.ToList();
        // ok: dotnet:CA1851
        return list.Sum() + list.Count;
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static void Locked(List<int> items)
    {
        // ok: dotnet:CA2002
        lock (s_gate)
        {
            // ruleid: dotnet:CA1062
            items.Add(1);
        }
    }

    // ruleid: dotnet:RCS1174 here-ruleid: dotnet:RCS1181
    public static async Task<int> Wait(Task<int> task)
    {
        // ok: dotnet:CA2007 ruleid: dotnet:CA1062
        return await task.ConfigureAwait(false);
    }

    [SupportedOSPlatform("windows")]
    public static int WindowsOnly() => 1;

    public static int Platform()
    {
        // ok: dotnet:CA1416
        return OperatingSystem.IsWindows() ? WindowsOnly() : 0;
    }

    public static bool Digits(string text)
    {
        // ok: dotnet:RCS1186
        return s_digits.IsMatch(text);
    }

    // ok: dotnet:SYSLIB1045
    [GeneratedRegex("^[a-z]+$")]
    private static partial Regex Letters();

    public static bool Lower(string text) => Letters().IsMatch(text);

    public static string Chain(string first, string second)
    {
        // ok: dotnet:RCS1201
        return new StringBuilder().Append(first).Append(second).ToString();
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static bool Any(List<int> items)
    {
        // ok: dotnet:RCS1080 ruleid: dotnet:CA1062
        return items.Count > 0;
    }

    public static int Local(int value)
    {
        int doubled = value * 2;
        // ok: dotnet:RCS1124
        return doubled + doubled;
    }

    public static int Assign()
    {
        // ruleid: dotnet:RCS1118
        int first = 1;
        // ok: dotnet:RCS1162
        int second = first;
        return first + second;
    }

    public static long Stream(byte[] data)
    {
        // ok: dotnet:RCS1133, dotnet:RCS1005
        using (var stream = new MemoryStream(data))
        {
            return stream.Length;
        }
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static int Statements(List<int> items)
    {
        // ruleid: dotnet:CA1062
        foreach (int item in items)
        {
            // ok: dotnet:RCS1134
            items.Remove(item);
            break;
        }

        return items.Count;
    }

    public static int Branch(int value)
    {
        if (value > 10)
        {
            value--;
        }
        // ok: dotnet:RCS1211, dotnet:RCS1006
        else if (value > 5)
        {
            value++;
        }

        // ok: dotnet:RCS1061
        if (value > 0 && value < 100)
        {
            return value;
        }

        return 0;
    }

    public static int Sections(int value)
    {
        switch (value)
        {
            // ok: dotnet:RCS1031, dotnet:RCS1069
            case 1:
                return 10;
            case 2:
                return 20;
            // ok: dotnet:RCS1070
            default:
                return value;
        }
    }
}

// ok: dotnet:RCS1055 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Tidy
{
    public int Value { get; init; }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal static partial class NativeMethods
{
    // ok: dotnet:CA1060, dotnet:CA1401, dotnet:SYSLIB1054 here-ruleid: dotnet:RCS1181
    [LibraryImport("corpus-native")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int Count();
}
