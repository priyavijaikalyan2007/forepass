// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 844da361-fd1b-4d28-9b9a-e1364e02c2f7
// Created: 2027

// COMPONENT: ForePassCorpusReliabilityDisposal
// PURPOSE: The cases of the .NET rules for the dispose pattern (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Runtime.InteropServices;

namespace Corpus.Reliability;

// ruleid: dotnet:CA1063 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Leaky : IDisposable
{
    // ruleid: dotnet:CA1816 ruleid: dotnet:CA1063 here-ruleid: dotnet:RCS1181
    public void Dispose()
    {
        // ruleid: dotnet:CA1303
        Console.WriteLine("Disposed.");
    }
}

// ok: dotnet:CA1063 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Tidy : IDisposable
{
    private bool _disposed;

    // ok: dotnet:CA1816 here-ruleid: dotnet:RCS1181
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        _disposed = true;
    }

    public bool Disposed => _disposed;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Careless : Tidy
{
    // ruleid: dotnet:CA2215 here-ruleid: dotnet:RCS1181
    protected override void Dispose(bool disposing)
    {
        Console.WriteLine(disposing);
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Careful : Tidy
{
    // ok: dotnet:CA2215 here-ruleid: dotnet:RCS1181
    protected override void Dispose(bool disposing)
    {
        Console.WriteLine(disposing);
        base.Dispose(disposing);
    }
}

// The rule reads a field of a native handle that a P/Invoke call fills. here-ruleid: dotnet:RCS1181
// ruleid: dotnet:CA2216 ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Native : IDisposable
{
    private IntPtr _handle;

    public Native()
    {
        _handle = NativeMethods.Open();
    }

    public void Dispose() => _handle = IntPtr.Zero;

    public IntPtr Handle => _handle;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal static class NativeMethods
{
    [DllImport("corpus-native")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ruleid: dotnet:SYSLIB1054
    internal static extern IntPtr Open();
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Closed : IDisposable
{
    private bool _closed;

    // ok: dotnet:CA2216 here-ruleid: dotnet:RCS1181
    public void Dispose() => _closed = true;

    public bool IsClosed => _closed;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Builder
{
    public Builder()
    {
        // ruleid: dotnet:CA2214
        Configure();
    }

    protected virtual void Configure()
    {
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class SealedBuilder
{
    public SealedBuilder()
    {
        // ok: dotnet:CA2214
        Configure();
    }

    private static void Configure()
    {
    }
}
