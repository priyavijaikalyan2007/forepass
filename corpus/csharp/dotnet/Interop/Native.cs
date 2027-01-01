// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: d1cf5e5d-6b32-458a-a4fa-7d679b96e71e
// Created: 2027

// COMPONENT: ForePassCorpusInteropNative
// PURPOSE: The cases of the .NET rules for platform invoke and platforms (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Corpus.Interop;

// ruleid: dotnet:RCS1043, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal static partial class NativeMethods
{
    [DllImport("corpus-native", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ruleid: dotnet:CA1417 ruleid: dotnet:SYSLIB1054
    internal static extern void Fill([Out] string buffer);

    [DllImport("corpus-native", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ok: dotnet:CA1417 ruleid: dotnet:SYSLIB1054
    internal static extern void Read(string buffer);

    // CA2101 reports the DllImport attribute. here-ruleid: dotnet:RCS1181
    // ruleid: dotnet:CA2101
    [DllImport("corpus-native", CharSet = CharSet.Ansi)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ruleid: dotnet:SYSLIB1054
    internal static extern void Write(string text);

    // ok: dotnet:CA2101 here-ruleid: dotnet:RCS1181
    [DllImport("corpus-native", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ruleid: dotnet:SYSLIB1054
    internal static extern void Print(string text);
}

// The rule reads a parameterless constructor that is less visible than its type. here-ruleid: dotnet:RCS1181
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class LooseHandle : SafeHandle
{
    // ruleid: dotnet:CA1419 here-ruleid: dotnet:RCS1181
    private LooseHandle() : base(IntPtr.Zero, true)
    {
    }

    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public LooseHandle(IntPtr handle) : base(handle, true)
    {
    }

    public override bool IsInvalid => handle == IntPtr.Zero;

    protected override bool ReleaseHandle() => true;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class FitHandle : SafeHandle
{
    // ok: dotnet:CA1419 here-ruleid: dotnet:RCS1181
    public FitHandle() : base(IntPtr.Zero, true)
    {
    }

    public override bool IsInvalid => handle == IntPtr.Zero;

    protected override bool ReleaseHandle() => true;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Platforms
{
    // ruleid: dotnet:CA1418 here-ruleid: dotnet:RCS1181
    [SupportedOSPlatform("corpusos")]
    public static int Strange() => 1;

    // ok: dotnet:CA1418 here-ruleid: dotnet:RCS1181
    [SupportedOSPlatform("linux")]
    public static int Known() => 2;

    [ObsoletedOSPlatform("linux1.0")]
    public static int Retired() => 3;

    public static int Call()
    {
        // ruleid: dotnet:CA1422
        int first = Retired();
        // ok: dotnet:CA1422
        int second = OperatingSystem.IsLinux() ? 0 : Retired();
        return first + second;
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Startup
{
    // ruleid: dotnet:CA2255 here-ruleid: dotnet:RCS1181
    [ModuleInitializer]
    internal static void Prepare() => AppContext.SetSwitch("Corpus.Ready", true);

    // ok: dotnet:CA2255 here-ruleid: dotnet:RCS1181
    internal static void Later() => AppContext.SetSwitch("Corpus.Later", true);
}
