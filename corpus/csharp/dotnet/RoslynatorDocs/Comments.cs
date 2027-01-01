// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: e53c0196-dfb8-4c8d-87c2-a1c9b9abadf7
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorComments
// PURPOSE: The cases of Roslynator's rules for documentation comments (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.RoslynatorDocs;

// A line comment inside a documentation comment splits it, so a case inside one has its annotation at the end of
// its own line.

// ruleid: dotnet:RCS1139
/// <typeparam name="T">The item.</typeparam>
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public class NoSummary<T>
{
    /// <summary>The item.</summary>
    public T Item { get; set; }
}

// ok: dotnet:RCS1139
/// <summary>A box.</summary>
/// <typeparam name="T">The item.</typeparam>
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public class WithSummary<T>
{
    /// <summary>The item.</summary>
    public T Item { get; set; }
}

/// <summary>Documentation cases.</summary>
// ruleid: dotnet:RCS1060
public static class Comments
{
    // ruleid: dotnet:RCS1138
    /// <summary></summary>
    /// <returns>One.</returns>
    public static int Empty() => 1;

    // ok: dotnet:RCS1138
    /// <summary>Returns one.</summary>
    /// <returns>One.</returns>
    public static int Full() => 1;

    /// <summary>
    /// The first part. here-ruleid: dotnet:RCS1226
    ///
    /// The second part.
    /// </summary>
    /// <returns>Two.</returns>
    public static int Parts() => 2;

    /// <summary>
    /// <para>The first part.</para> here-ok: dotnet:RCS1226
    /// <para>The second part.</para>
    /// </summary>
    /// <returns>Two.</returns>
    public static int Paragraphs() => 2;

    /// <summary>Joins two values.</summary>
    /// <param name="second">The second value.</param> here-ruleid: dotnet:RCS1232
    /// <param name="first">The first value.</param>
    /// <returns>The sum.</returns>
    public static int Join(int first, int second) => first + second;

    /// <summary>Joins two values.</summary>
    /// <param name="first">The first value.</param> here-ok: dotnet:RCS1232
    /// <param name="second">The second value.</param>
    /// <returns>The sum.</returns>
    public static int JoinInOrder(int first, int second) => first + second;

    /// <summary>
    /// Returns the the value. here-ruleid: dotnet:RCS1243
    /// </summary>
    /// <returns>Three.</returns>
    public static int Doubled() => 3;

    /// <summary>
    /// Returns the value. here-ok: dotnet:RCS1243
    /// </summary>
    /// <returns>Three.</returns>
    public static int Single() => 3;

    /// <summary>
    /// <c> here-ruleid: dotnet:RCS1247
    /// int x = 1;
    /// </c>
    /// </summary>
    /// <returns>Four.</returns>
    public static int Code() => 4;

    /// <summary>
    /// <code> here-ok: dotnet:RCS1247
    /// int x = 1;
    /// </code>
    /// </summary>
    /// <returns>Four.</returns>
    public static int CodeBlock() => 4;

    /// <summary>Returns a value.</summary> here-ruleid: dotnet:RCS1141
    /// <param name="missing">No such parameter.</param> here-ruleid: dotnet:RCS1263 here-ruleid: dotnet:CS1572
    /// <returns>The value.</returns>
    // ruleid: dotnet:CS1573
    public static int Wrong(int value) => value;

    /// <summary>Returns a value.</summary>
    /// <param name="value">The value.</param> here-ok: dotnet:RCS1263
    /// <returns>The value.</returns>
    public static int Right(int value) => value;
}
