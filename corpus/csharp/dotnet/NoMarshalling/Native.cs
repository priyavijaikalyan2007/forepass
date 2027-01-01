// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 4ff1c0b8-e3ff-488a-a7bd-dda529d26d59
// Created: 2027

// COMPONENT: ForePassCorpusNoMarshallingNative
// PURPOSE: The cases of CA1420 and CA1421, under the assembly attribute that disables the runtime's marshalling
//   (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

[assembly: DisableRuntimeMarshalling]

namespace Corpus.NoMarshalling;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal static class NativeMethods
{
    // ruleid: dotnet:CA2101 here-ruleid: dotnet:RCS1181
    [DllImport("corpus-native")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ruleid: dotnet:CA1420 ruleid: dotnet:SYSLIB1054
    internal static extern void Write(string text);

    [DllImport("corpus-native")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ok: dotnet:CA1420 ruleid: dotnet:SYSLIB1054
    internal static extern void Put(int value);
}

// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public struct Pair
{
    // ruleid: dotnet:CA1051 here-ruleid: dotnet:RCS1181
    public int First;
    // ruleid: dotnet:CA1051 here-ruleid: dotnet:RCS1181
    public int Second;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Sizes
{
    public static int Measure()
    {
        // ruleid: dotnet:CA1421
        int first = Marshal.SizeOf<Pair>();
        // ok: dotnet:CA1421
        int second = Unsafe.SizeOf<Pair>();
        return first + second;
    }
}
