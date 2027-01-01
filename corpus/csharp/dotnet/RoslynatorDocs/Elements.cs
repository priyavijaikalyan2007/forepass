// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: b3d135ed-ce04-4af5-88a1-b2e7e0236f5a
// Created: 2027

// COMPONENT: ForePassCorpusRoslynatorDocsElements
// PURPOSE: The cases of Roslynator's rules for the elements of documentation comments that every rule now runs for
//   (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;

namespace Corpus.RoslynatorDocs;

/// <summary>Members whose documentation comments lack an element or hold one too many.</summary>
public static class Elements
{
    /// <summary>Throws for a negative value.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The value.</returns>
    // ruleid: dotnet:RCS1140
    public static int Check(int value) => value < 0 ? throw new ArgumentOutOfRangeException(nameof(value)) : value;

    /// <summary>Throws for a negative value.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The value.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The value is negative.</exception>
    // ok: dotnet:RCS1140, dotnet:RCS1141
    public static int Verify(int value) => value < 0 ? throw new ArgumentOutOfRangeException(nameof(value)) : value;

    /// <summary>Returns the default of a type.</summary> here-ruleid: dotnet:RCS1142
    /// <returns>The default.</returns>
    public static T Default<T>() => default!;

    /// <summary>Returns the default of a type.</summary> here-ok: dotnet:RCS1142
    /// <typeparam name="T">The type.</typeparam>
    /// <returns>The default.</returns>
    public static T Empty<T>() => default!;

    /// <summary>Returns zero.</summary>
    /// <remarks></remarks> here-ruleid: dotnet:RCS1228
    /// <returns>Zero.</returns>
    public static int Zero() => 0;

    /// <summary>Returns one.</summary>
    /// <remarks>The value never changes.</remarks> here-ok: dotnet:RCS1228
    /// <returns>One.</returns>
    public static int One() => 1;
}
