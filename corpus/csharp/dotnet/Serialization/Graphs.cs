// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: b8dac5f0-d685-4c96-91dd-c8747bb5ec29
// Created: 2026

// COMPONENT: ForePassCorpusDotnetGraphs
// PURPOSE: The cases of the .NET rules for a serializable type: its callbacks, cycles, and pointers (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.IO;
using System.Runtime.Serialization;

namespace Corpus.Serialization;

[Serializable]
public sealed class Cleanup
{
    public string Path { get; set; } = "";

    [OnDeserialized]
    // ruleid: dotnet:CA5360
    private void Deleted(StreamingContext context) => File.Delete(Path);
}

[Serializable]
public sealed class Checked
{
    public string Path { get; set; } = "";

    [OnDeserialized]
    // ok: dotnet:CA5360
    private void Trimmed(StreamingContext context) => Path = Path.Trim();
}

[Serializable]
public sealed class Node
{
    // ruleid: dotnet:CA5362
    public Node? Next { get; set; }
}

[Serializable]
public sealed class Leaf
{
    // ok: dotnet:CA5362
    public string? Name { get; set; }
}

[Serializable]
public unsafe struct Buffer
{
    // ruleid: dotnet:CA5367
    public int* Start;
}

[Serializable]
public struct Handle
{
    // ok: dotnet:CA5367
    public IntPtr Start;
}
