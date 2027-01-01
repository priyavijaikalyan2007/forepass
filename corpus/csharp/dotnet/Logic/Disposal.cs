// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 3f56516b-1476-4f8a-a8c9-1689a758e22b
// Created: 2026

// COMPONENT: ForePassCorpusDotnetDisposal
// PURPOSE: The cases of the .NET rules for objects that are never disposed (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.IO;

namespace Corpus.Logic;

// ruleid: dotnet:CA1001 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Holder
{
    private readonly FileStream _file = new("holder.bin", FileMode.Open);

    public long Size() => _file.Length;
}

// ok: dotnet:CA1001 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Owner : IDisposable
{
    private readonly FileStream _file = new("owner.bin", FileMode.Open);

    public long Size() => _file.Length;

    public void Dispose() => _file.Dispose();
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Forgetful : IDisposable
{
    // ruleid: dotnet:CA2213 here-ruleid: dotnet:RCS1181
    private readonly FileStream _file = new("forgetful.bin", FileMode.Open);

    public long Size() => _file.Length;

    public void Dispose()
    {
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Careful : IDisposable
{
    // ok: dotnet:CA2213 here-ruleid: dotnet:RCS1181
    private readonly FileStream _file = new("careful.bin", FileMode.Open);

    public long Size() => _file.Length;

    public void Dispose() => _file.Dispose();
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Readers
{
    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static string? First(string path)
    {
        // ruleid: dotnet:CA2000
        var reader = new StreamReader(path);
        return reader.ReadLine();
    }

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static string? FirstDisposed(string path)
    {
        // ok: dotnet:CA2000
        using var reader = new StreamReader(path);
        return reader.ReadLine();
    }
}
