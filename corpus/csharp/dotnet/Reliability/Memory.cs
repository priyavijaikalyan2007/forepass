// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 92be8d8c-e709-424f-8647-197987e44926
// Created: 2027

// COMPONENT: ForePassCorpusReliabilityMemory
// PURPOSE: The cases of the .NET rules for memory managers and overflow (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Buffers;

namespace Corpus.Reliability;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Pool : MemoryManager<byte>
{
    private readonly byte[] _data = new byte[4];

    // ruleid: dotnet:CA2015 here-ruleid: dotnet:RCS1181
    ~Pool()
    {
        Dispose(false);
    }

    public override Span<byte> GetSpan() => _data;

    public override MemoryHandle Pin(int elementIndex = 0) => default;

    public override void Unpin()
    {
    }

    protected override void Dispose(bool disposing)
    {
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Plain : MemoryManager<byte>
{
    private readonly byte[] _data = new byte[4];

    // ok: dotnet:CA2015 here-ruleid: dotnet:RCS1181
    public override Span<byte> GetSpan() => _data;

    public override MemoryHandle Pin(int elementIndex = 0) => default;

    public override void Unpin()
    {
    }

    protected override void Dispose(bool disposing)
    {
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Overflow
{
    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static IntPtr Add(IntPtr pointer, int offset)
    {
        checked
        {
            // ruleid: dotnet:CA2020
            return pointer + offset;
        }
    }

    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static nint Sum(nint pointer, int offset)
    {
        // ok: dotnet:CA2020
        return pointer + offset;
    }
}
