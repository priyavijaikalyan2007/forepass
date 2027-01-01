// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 5fd4b9b7-c589-4658-99e6-5f14dd657ab9
// Created: 2026

// COMPONENT: ForePassCorpusDotnetMembers
// PURPOSE: The cases of the .NET rules for fields, finalizers, types, processes, streams, and logging (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Corpus.Performance;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Tally
{
    // ruleid: dotnet:CA1805 ruleid: dotnet:RCS1129 here-ruleid: dotnet:RCS1181
    private int _wrong = 0;

    // ok: dotnet:CA1805 here-ruleid: dotnet:RCS1181
    private int _right;

    public int Add(int value)
    {
        _wrong += value;
        _right += value;
        return _wrong + _right;
    }

    // ok: dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public int Current() => _right;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Finalized
{
    // ruleid: dotnet:CA1821, dotnet:RCS1259 here-ruleid: dotnet:RCS1181
    ~Finalized()
    {
    }
}

// ruleid: dotnet:CA1852 ruleid: dotnet:CA1812, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal class Helper
{
    private readonly int _factor = 2;

    public int Twice(int value) => value * _factor;
}

// ok: dotnet:CA1852 ruleid: dotnet:CA1812, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal sealed class SealedHelper
{
    private readonly int _factor = 2;

    public int Twice(int value) => value * _factor;
}

// ruleid: dotnet:CA1060, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static partial class Members
{
    public static void Ignored(string text)
    {
        // ruleid: dotnet:CA1806 ruleid: dotnet:CA1062
        text.ToUpperInvariant();
        // ok: dotnet:CA1806
        Console.WriteLine(text.ToUpperInvariant());
    }

    public static int Process()
    {
        // ruleid: dotnet:CA1837
        var wrong = System.Diagnostics.Process.GetCurrentProcess().Id;
        // ok: dotnet:CA1837
        var right = Environment.ProcessId;
        return wrong + right;
    }

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static string? Path()
    {
        // ruleid: dotnet:CA1839
        var wrong = System.Diagnostics.Process.GetCurrentProcess().MainModule!.FileName;
        // ok: dotnet:CA1839
        var right = Environment.ProcessPath;
        return wrong ?? right;
    }

    public static int Thread()
    {
        // ruleid: dotnet:CA1840
        var wrong = System.Threading.Thread.CurrentThread.ManagedThreadId;
        // ok: dotnet:CA1840
        var right = Environment.CurrentManagedThreadId;
        return wrong + right;
    }

    [DllImport("libcorpus", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ruleid: dotnet:CA1838
    private static extern int Describe(StringBuilder text, int size);

    [DllImport("libcorpus", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ok: dotnet:CA1838 ruleid: dotnet:SYSLIB1054
    private static extern int Measure(char[] text, int size);

    public static int Call()
    {
        var builder = new StringBuilder(16);
        return Describe(builder, builder.Capacity) + Measure(new char[16], 16);
    }

    public static async Task<int> Fill(Stream stream, byte[] buffer)
    {
        // ruleid: dotnet:CA1835 ruleid: dotnet:CA1062
        var wrong = await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
        // ok: dotnet:CA1835
        var right = await stream.ReadAsync(buffer.AsMemory()).ConfigureAwait(false);
        return wrong + right;
    }

    // ruleid: dotnet:CA1856 here-ruleid: dotnet:RCS1181
    public static int Pick([ConstantExpected(Min = 5, Max = 1)] int choice) => choice;

    // ok: dotnet:CA1856 here-ruleid: dotnet:RCS1181
    public static int PickInRange([ConstantExpected(Min = 1, Max = 5)] int choice) => choice;

    public static void Check(int? count)
    {
        // ruleid: dotnet:CA1871
        ArgumentNullException.ThrowIfNull(count);
        // ok: dotnet:CA1871
        ArgumentNullException.ThrowIfNull(count.HasValue ? (object)count.Value : null);
    }

    public static int Sum(IList<int> values)
    {
        var total = 0;
        // ruleid: dotnet:CA1062
        foreach (var value in values)
        {
            total += value;
        }

        return total;
    }

    public static int Concrete()
    {
        // ruleid: dotnet:CA1859
        IList<int> numbers = new List<int> { 1, 2 };
        return numbers.Count;
    }

    public static int ConcreteList()
    {
        // ok: dotnet:CA1859
        List<int> numbers = new List<int> { 1, 2 };
        return numbers.Count;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "{Name} signed in")]
    // ok: dotnet:CA1848, dotnet:CA1873
    public static partial void SignedIn(ILogger logger, string name);
}

// ruleid: dotnet:CA1844 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class OldStream : Stream
{
    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => 0;

    public override long Position { get => 0; set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => 0;

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        Task.FromResult(0);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

// ok: dotnet:CA1844 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class NewStream : Stream
{
    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => 0;

    public override long Position { get => 0; set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => 0;

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        Task.FromResult(0);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(0);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
