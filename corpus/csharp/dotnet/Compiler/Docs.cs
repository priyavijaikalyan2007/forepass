// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: e541bcf9-20c4-4d30-b0f0-f653a88b8314
// Created: 2027

// COMPONENT: ForePassCorpusCompilerDocs
// PURPOSE: The cases of the compiler's warnings for documentation comments, row T06-17 (#546). A line
//   comment inside a documentation comment splits it, so each case puts here-ruleid at the end of its line.
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.Compiler;

/// <summary>Members whose documentation comments the compiler warns about, beside sound ones.</summary>
// ruleid: dotnet:RCS1060
public static class Docs
{
    /// <summary>Text with a wrong end tag.</sumary> here-ruleid: dotnet:CS1570
    public static int Malformed() => 1;

    /// <summary>Text with a matching end tag.</summary> here-ok: dotnet:CS1570
    public static int Formed() => 1;

    /// <summary>Names a parameter twice.</summary>
    /// <param name="value">The value.</param>
    /// <param name="value">The value again.</param> here-ruleid: dotnet:CS1571
    /// <returns>The value.</returns>
    public static int Twice(int value) => value;

    /// <summary>Names a parameter that does not exist.</summary>
    /// <param name="missing">Nothing.</param> here-ruleid: dotnet:CS1572 here-ruleid: dotnet:RCS1263
    /// <returns>One.</returns>
    public static int Stranger() => 1;

    /// <summary>Names each parameter once.</summary>
    /// <param name="value">The value.</param> here-ok: dotnet:CS1571, dotnet:CS1572
    /// <param name="other">The other value.</param>
    /// <returns>The sum.</returns>
    // ok: dotnet:CS1573
    public static int Once(int value, int other) => value + other;

    /// <summary>Names one parameter of two.</summary> here-ruleid: dotnet:RCS1141
    /// <param name="value">The value.</param>
    /// <returns>The sum.</returns>
    public static int Half(int value, int other) => value + other; // here-ruleid: dotnet:CS1573

    /// <summary>Refers to <see cref="Missing"/>.</summary> here-ruleid: dotnet:CS1574
    public static int Unknown() => 1;

    /// <summary>Refers to <see cref="T:System.String"/> with a prefix.</summary> here-ruleid: dotnet:CA1200
    public static int Prefixed() => 1;

    /// <summary>Refers to <see cref="string"/> with no prefix.</summary> here-ok: dotnet:CA1200
    public static int Unprefixed() => 1;

    /// <summary>Refers to <see cref="Formed"/>.</summary> here-ok: dotnet:CS1574, dotnet:CS0419
    public static int Known() => 1;

    /// <summary>Refers to <see cref="Overloaded"/>, which has overloads.</summary> here-ruleid: dotnet:CS0419
    public static int Ambiguous() => 1;

    /// <summary>One overload.</summary>
    public static int Overloaded() => 1;

    /// <summary>Another overload.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The value.</returns>
    public static int Overloaded(int value) => value;

    /// <summary>Refers to <see cref="Overloaded(Absent)"/>.</summary> here-ruleid: dotnet:CS1580, dotnet:CS1574
    public static int BadParameter() => 1;

    /// <summary>Refers to <see cref="Overloaded(int)"/>.</summary> here-ok: dotnet:CS1580
    public static int GoodParameter() => 1;

    /// <summary>Refers to <see cref="Money.explicit operator decimal(Money)"/>.</summary> here-ok: dotnet:CS1581
    public static int GoodReturn() => 1;

    /// <summary>Refers to <see cref="Overloaded(int"/>.</summary> here-ruleid: dotnet:CS1584, dotnet:CS1658
    public static int BadSyntax() => 1;

    /// <summary>Refers to <see cref="Overloaded()"/>.</summary> here-ok: dotnet:CS1584
    public static int GoodSyntax() => 1;

    /// <summary>A documentation comment on a statement.</summary>
    /// <returns>One.</returns>
    public static int Stray()
    {
        /// <summary>A statement takes no documentation.</summary> here-ruleid: dotnet:CS1587
        // ruleid: dotnet:RCS1118
        int value = 1;
        // ok: dotnet:CS1587 ruleid: dotnet:RCS1118
        int other = 1;
        return value + other;
    }

    /// <include file='Absent.xml' path='doc/member[@name="x"]'/> here-ruleid: dotnet:CS1589
    public static int LostInclude() => 1;

    /// <include file='Bad.xml'/> here-ruleid: dotnet:CS1590
    public static int HalfInclude() => 1;

    /// <include file='Bad.xml' path='doc/member[@name="x"]'/>
    public static int BrokenInclude() => 1;

    /// <include file='Good.xml' path='doc/member[@name="x"]/*'/> here-ok: dotnet:CS1589, dotnet:CS1590
    public static int Included() => 1;

    /// <summary>Names a type parameter twice.</summary>
    /// <typeparam name="T">The type.</typeparam>
    /// <typeparam name="T">The type again.</typeparam> here-ruleid: dotnet:CS1710
    /// <returns>The default.</returns>
    public static T? TwiceTyped<T>() => default;

    /// <summary>Names a type parameter that does not exist.</summary>
    /// <typeparam name="U">Nothing.</typeparam> here-ruleid: dotnet:CS1711 here-ruleid: dotnet:RCS1263
    /// <returns>One.</returns>
    public static int StrangerTyped() => 1;

    /// <summary>Names one type parameter of two.</summary> here-ruleid: dotnet:RCS1142
    /// <typeparam name="T">The type.</typeparam>
    /// <returns>The default.</returns>
    // ruleid: dotnet:RCS1164
    public static T? HalfTyped<T, U>() => default; // here-ruleid: dotnet:CS1712

    /// <summary>Names each type parameter once.</summary>
    /// <typeparam name="T">The type.</typeparam> here-ok: dotnet:CS1710, dotnet:CS1711
    /// <typeparam name="U">The other type.</typeparam>
    /// <returns>The default.</returns>
    // ruleid: dotnet:RCS1164
    public static T? WholeTyped<T, U>() => default; // here-ok: dotnet:CS1712

    /// <summary>Refers to its type parameter <typeparamref name="T"/>.</summary> here-ok: dotnet:CS1723, dotnet:CS1735
    /// <typeparam name="T">The type.</typeparam>
    /// <returns>The default.</returns>
    public static T? ByName<T>() => default;

    /// <summary>Refers to <paramref name="missing"/>.</summary> here-ruleid: dotnet:CS1734
    /// <param name="value">The value.</param>
    /// <returns>The value.</returns>
    public static int StrangerRef(int value) => value;

    /// <summary>Refers to <paramref name="value"/>.</summary> here-ok: dotnet:CS1734
    /// <param name="value">The value.</param>
    /// <returns>The value.</returns>
    public static int KnownRef(int value) => value;

    /// <summary>Refers to <typeparamref name="U"/>.</summary> here-ruleid: dotnet:CS1735
    /// <typeparam name="T">The type.</typeparam>
    /// <returns>The default.</returns>
    public static T? StrangerTypeRef<T>() => default;

    /// <summary>Refers to <see cref="Box{T}.Lid"/>.</summary> here-ok: dotnet:CS8018
    public static int Qualified() => 1;
}

/// <summary>A generic type. It refers to its type parameter <see cref="T"/>.</summary> here-ruleid: dotnet:CS1723
/// <typeparam name="T">The type.</typeparam>
// ruleid: dotnet:RCS1060
public static class Box<T>
{
    /// <summary>A nested type.</summary>
    // ruleid: dotnet:CA1034, dotnet:RCS1223
    public sealed class Lid
    {
        /// <summary>The default of the type.</summary>
        public T? Value { get; init; }
    }

    /// <summary>Refers to <see cref="Box{Q}.Open(Lid)"/>.</summary> here-ruleid: dotnet:CS8018, dotnet:CS1574
    /// <returns>One.</returns>
    // ruleid: dotnet:CA1000
    public static int Open() => 1;

    /// <summary>Opens a lid.</summary>
    /// <param name="lid">The lid.</param>
    /// <returns>Two.</returns>
    // ruleid: dotnet:CA1000
    public static int Open(Lid lid) => lid is null ? 0 : 2;
}

/// <summary>Money. See <see cref="explicit operator Absent"/>.</summary> here-ruleid: dotnet:CS1581, dotnet:CS1574
// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223
public readonly struct Money
{
    /// <summary>The amount.</summary>
    public decimal Amount { get; init; }

    /// <summary>Converts an amount to a number.</summary>
    /// <param name="money">The amount.</param>
    // ruleid: dotnet:CA2225, dotnet:RCS1231
    public static explicit operator decimal(Money money) => money.Amount;
}

// ruleid: dotnet:CS1591 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Undocumented
{
    /// <summary>A documented member.</summary>
    public static int Value => 1;
}

/// <summary>A documented type.</summary>
// ok: dotnet:CS1591 ruleid: dotnet:RCS1060
public static class Documented
{
    /// <summary>A documented member.</summary>
    public static int Value => 1;
}
