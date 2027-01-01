// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: a35befe4-9ee7-49cd-ae26-983c45d90376
// Created: 2026

// COMPONENT: ForePassCorpusDotnetText
// PURPOSE: The cases of the .NET rules for strings, spans, formatting, and regular expressions (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Corpus.Performance;

public static class Text
{
    // The rule for a format string reads a field, so the field stays a field. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:RCS1187 ruleid: dotnet:CA1802
    private static readonly string s_template = "{0} items";
    // ok: dotnet:RCS1187 here-ruleid: dotnet:RCS1181
    private static readonly CompositeFormat s_composite = CompositeFormat.Parse("{0} items");
    private static readonly JsonSerializerOptions s_options = new() { WriteIndented = true };
    private static readonly SearchValues<char> s_vowels = SearchValues.Create("aeiouy");

    public static string Build(int number)
    {
        var builder = new StringBuilder();
        // ruleid: dotnet:CA1830 ruleid: dotnet:CA1305
        builder.Append(number.ToString());
        // ok: dotnet:CA1830
        builder.Append(number);
        // ruleid: dotnet:CA1834
        builder.Append(":");
        // ok: dotnet:CA1834
        builder.Append(':');
        return builder.ToString();
    }

    public static int Parts(byte[] bytes)
    {
        // ruleid: dotnet:CA1832 ruleid: dotnet:CA1062
        ReadOnlySpan<byte> wrong = bytes[1..3];
        // ok: dotnet:CA1832
        ReadOnlySpan<byte> right = bytes.AsSpan(1, 2);
        // ruleid: dotnet:CA1833
        Memory<byte> wrongMemory = bytes[1..3];
        // ok: dotnet:CA1833
        Memory<byte> rightMemory = bytes.AsMemory(1, 2);
        return wrong.Length + right.Length + wrongMemory.Length + rightMemory.Length;
    }

    public static string Join(string left, string right)
    {
        // ruleid: dotnet:CA1845 ruleid: dotnet:CA1062
        var wrong = left.Substring(1) + right;
        // ok: dotnet:CA1845
        var fixedText = string.Concat(left.AsSpan(1), right);
        return wrong + fixedText;
    }

    public static int Number(string text)
    {
        // ruleid: dotnet:CA1846 ruleid: dotnet:CA1062
        var wrong = int.Parse(text.Substring(1), CultureInfo.InvariantCulture);
        // ok: dotnet:CA1846
        var right = int.Parse(text.AsSpan(1), CultureInfo.InvariantCulture);
        return wrong + right;
    }

    public static bool Find(string text)
    {
        // ruleid: dotnet:CA1847 ruleid: dotnet:CA1062
        var wrong = text.Contains("a", StringComparison.Ordinal);
        // ok: dotnet:CA1847
        var right = text.Contains('a', StringComparison.Ordinal);
        // ruleid: dotnet:CA1858
        var start = text.IndexOf("ab", StringComparison.Ordinal) == 0;
        // ok: dotnet:CA1858
        var begins = text.StartsWith("ab", StringComparison.Ordinal);
        return wrong && right && start && begins;
    }

    public static bool Chars(string text)
    {
        // ruleid: dotnet:CA1865 ruleid: dotnet:CA1062
        var safe = text.StartsWith("a", StringComparison.Ordinal);
        // ruleid: dotnet:CA1866 ruleid: dotnet:CA1310
        var plain = text.IndexOf("a") > 0;
        // ok: dotnet:CA1865, dotnet:CA1866 ruleid: dotnet:CA1307
        var single = text.StartsWith('a') && text.IndexOf('a') > 0;
        return safe && plain && single;
    }

    public static bool Same(string left, string right)
    {
        // ruleid: dotnet:CA1862, dotnet:RCS1155 ruleid: dotnet:CA1062, dotnet:CA1308
        var wrong = left.ToLowerInvariant() == right.ToLowerInvariant();
        // ok: dotnet:CA1862, dotnet:RCS1155
        var fixedCase = string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
        return wrong && fixedCase;
    }

    public static string Count(int count)
    {
        // ruleid: dotnet:CA1863
        var wrong = string.Format(CultureInfo.InvariantCulture, s_template, count);
        // ok: dotnet:CA1863
        var right = string.Format(CultureInfo.InvariantCulture, s_composite, count);
        return wrong + right;
    }

    public static string Serialize(int[] values)
    {
        // ruleid: dotnet:CA1869
        var wrong = JsonSerializer.Serialize(values, new JsonSerializerOptions { WriteIndented = true });
        // ok: dotnet:CA1869
        var right = JsonSerializer.Serialize(values, s_options);
        return wrong + right;
    }

    public static int Vowel(string text)
    {
        // The rule asks for six values or more.
        // ruleid: dotnet:CA1870
        var wrong = text.AsSpan().IndexOfAny("aeiouy");
        // ok: dotnet:CA1870
        var right = text.AsSpan().IndexOfAny(s_vowels);
        return wrong + right;
    }

    public static string Hex(byte[] bytes)
    {
        // ruleid: dotnet:CA1872
        var wrong = BitConverter.ToString(bytes).Replace("-", "", StringComparison.Ordinal);
        // ok: dotnet:CA1872
        var right = Convert.ToHexString(bytes);
        return wrong + right;
    }

    public static bool Pattern(string text)
    {
        // ruleid: dotnet:CA1874
        var wrong = Regex.Match(text, "^a+$", RegexOptions.None, TimeSpan.FromSeconds(1)).Success;
        // ok: dotnet:CA1874
        var right = Regex.IsMatch(text, "^a+$", RegexOptions.None, TimeSpan.FromSeconds(1));
        // ruleid: dotnet:CA1875
        var many = Regex.Matches(text, "a", RegexOptions.None, TimeSpan.FromSeconds(1)).Count;
        // ok: dotnet:CA1875
        var counted = Regex.Count(text, "a", RegexOptions.None, TimeSpan.FromSeconds(1));
        return wrong && right && many == counted;
    }
}
