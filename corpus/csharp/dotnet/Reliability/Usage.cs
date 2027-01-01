// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: f942d714-4a8d-4a45-b92a-2b56e868d29b
// Created: 2027

// COMPONENT: ForePassCorpusReliabilityUsage
// PURPOSE: The cases of the .NET rules for the use of the base library (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Immutable;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Corpus.Reliability;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Usage
{
    // ruleid: dotnet:CA1030 here-ruleid: dotnet:RCS1181
    public static void Raise(int value)
    {
        if (value < -10)
        {
            // ruleid: dotnet:CA2201
            throw new Exception("Too small.");
        }

        if (value > 10)
        {
            // ok: dotnet:CA2201
            throw new InvalidOperationException("Too large.");
        }
    }

    public static void Check(string name)
    {
        // ruleid: dotnet:CA1062
        if (name.Length == 0)
        {
            // ruleid: dotnet:CA2208
            throw new ArgumentNullException("label");
        }

        if (name.Length > 10)
        {
            // ok: dotnet:CA2208
            throw new ArgumentException("Too long.", nameof(name));
        }
    }

    public static int Finally(string path)
    {
        try
        {
            // ruleid: dotnet:CA1062
            return path.Length;
        }
        finally
        {
            if (path.Length > 5)
            {
                // ruleid: dotnet:CA2219
                throw new InvalidOperationException("No.");
            }
        }
    }

    public static void Helpers(string text, int count, bool disposed)
    {
        // Each rule skips a throw with a message, and it reports the condition.
        // ruleid: dotnet:CA1511
        if (string.IsNullOrEmpty(text))
        {
            throw new ArgumentException(null, nameof(text));
        }

        // ruleid: dotnet:CA1512
        if (count < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(count));
        }

        // ruleid: dotnet:CA1513
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(Usage));
        }

        // ok: dotnet:CA1511, dotnet:CA1512
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        // ok: dotnet:CA1513
        ObjectDisposedException.ThrowIf(disposed, typeof(Usage));
    }

    public static string Slice(string text)
    {
        // ruleid: dotnet:CA1514 ruleid: dotnet:CA1062
        string tail = text.Substring(1, text.Length - 1);
        // ok: dotnet:CA1514
        string rest = text.Substring(1);
        // ruleid: dotnet:CA1831
        ReadOnlySpan<char> head = text[..2];
        // ok: dotnet:CA1831
        ReadOnlySpan<char> start = text.AsSpan(0, 2);
        return tail + rest + head.ToString() + start.ToString();
    }

    public static bool Search(string text)
    {
        // ruleid: dotnet:CA2249 ruleid: dotnet:CA1062, dotnet:CA1865
        bool first = text.IndexOf("x", StringComparison.Ordinal) >= 0;
        // ok: dotnet:CA2249 ruleid: dotnet:CA1847
        bool second = text.Contains("x", StringComparison.Ordinal);
        // ruleid: dotnet:CA2251 ruleid: dotnet:RCS1235
        bool third = string.Compare(text, "x", StringComparison.Ordinal) == 0;
        // ok: dotnet:CA2251
        bool fourth = string.Equals(text, "x", StringComparison.Ordinal);
        return first && second && third && fourth;
    }

    public static string Culture(string text)
    {
        // ruleid: dotnet:CA1304, dotnet:CA1311 ruleid: dotnet:CA1062
        string lower = text.ToLower();
        // ok: dotnet:CA1304, dotnet:CA1311
        string upper = text.ToUpperInvariant();
        // ruleid: dotnet:CA1309
        bool same = string.Equals(text, "x", StringComparison.InvariantCulture);
        // ok: dotnet:CA1309
        bool exact = string.Equals(text, "x", StringComparison.Ordinal);
        return lower + upper + same + exact;
    }

    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static ImmutableArray<int> Immutable(ImmutableArray<int> items)
    {
        // ruleid: dotnet:CA2009
        ImmutableArray<int> copy = items.ToImmutableArray();
        // ok: dotnet:CA2009
        ImmutableArray<int> same = items;
        return copy.AddRange(same);
    }

    public static Task Start()
    {
        // ruleid: dotnet:CA2008
        Task first = Task.Factory.StartNew(() => Console.WriteLine("One."));
        // ok: dotnet:CA2008
        Task second = Task.Factory.StartNew(() => Console.WriteLine("Two."), CancellationToken.None,
            TaskCreationOptions.None, TaskScheduler.Default);
        return Task.WhenAll(first, second);
    }

    public static async Task<int> Forward(Stream stream, CancellationToken token)
    {
        var buffer = new byte[4];
        // ruleid: dotnet:CA2016 ruleid: dotnet:CA1062, dotnet:CA2007
        int first = await stream.ReadAsync(buffer.AsMemory());
        // ok: dotnet:CA2016 ruleid: dotnet:CA2007
        int second = await stream.ReadAsync(buffer.AsMemory(), token);
        return first + second;
    }

    public static async Task<int> Blocking(string path, Stream stream)
    {
        var buffer = new byte[4];
        // ruleid: dotnet:CA1849 ruleid: dotnet:CA1062
        int first = stream.Read(buffer, 0, 4);
        // ok: dotnet:CA1849 ruleid: dotnet:CA2007
        int second = await stream.ReadAsync(buffer.AsMemory(0, 4));
        // ruleid: dotnet:CA1062
        return first + second + path.Length;
    }

    public static async Task<string> EndOfStream(StreamReader reader)
    {
        // ruleid: dotnet:CA2024 ruleid: dotnet:CA1062
        while (!reader.EndOfStream)
        {
            await Task.Yield();
            // ruleid: dotnet:CA2007
            return await reader.ReadLineAsync() ?? "";
        }

        // ok: dotnet:CA2024 ruleid: dotnet:CA2007
        return await reader.ReadLineAsync() ?? "";
    }

    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static void Cancel(CancellationToken token)
    {
        // ruleid: dotnet:CA2250
        if (token.IsCancellationRequested)
        {
            throw new OperationCanceledException();
        }

        // ok: dotnet:CA2250
        token.ThrowIfCancellationRequested();
    }

    public static async Task<int> ValueTasks(Func<ValueTask<int>> read)
    {
        // ruleid: dotnet:CA2012 ruleid: dotnet:CA1062
        ValueTask<int> pending = read();
        // ruleid: dotnet:CA2007
        int first = await pending;
        // ruleid: dotnet:CA2007
        int second = await pending;
        // ok: dotnet:CA2012 ruleid: dotnet:CA2007
        int third = await read();
        return first + second + third;
    }

    public static unsafe int Stack(int count)
    {
        int total = 0;
        for (int i = 0; i < count; i++)
        {
            // ruleid: dotnet:CA2014
            int* buffer = stackalloc int[4];
            total += buffer[0];
        }

        // ok: dotnet:CA2014
        int* once = stackalloc int[4];
        return total + once[0];
    }

    public static void Log(ILogger logger, string name)
    {
        // ruleid: dotnet:CA2253 ruleid: dotnet:CA1848, dotnet:CA1873
        logger.LogInformation("User {0} signed in.", name);
        // ruleid: dotnet:CA2254 ruleid: dotnet:CA1848, dotnet:CA1873
        logger.LogInformation($"User {name} signed in.");
        // ok: dotnet:CA2253, dotnet:CA2254 ruleid: dotnet:CA1848, dotnet:CA1873
        logger.LogInformation("User {Name} signed in.", name);
    }

    public static async Task<string> Web(HttpClient client)
    {
        // ruleid: dotnet:CA2234 ruleid: dotnet:CA1062, dotnet:CA2007
        string first = await client.GetStringAsync("https://example.com/");
        // ok: dotnet:CA2234 ruleid: dotnet:CA2007
        string second = await client.GetStringAsync(new Uri("https://example.com/"));
        return first + second;
    }

    public static HttpClientHandler Handler()
    {
        // ruleid: dotnet:CA2262
        var first = new HttpClientHandler { MaxResponseHeadersLength = 131072 };
        // ok: dotnet:CA2262
        var second = new HttpClientHandler { MaxResponseHeadersLength = 64 };
        first.Dispose();
        return second;
    }

    public static Array Generic()
    {
        // ruleid: dotnet:CA2263
        Array first = Enum.GetValues(typeof(DayOfWeek));
        // ok: dotnet:CA2263
        DayOfWeek[] second = Enum.GetValues<DayOfWeek>();
        return first.Length > second.Length ? first : second;
    }

    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static Task<int> ReadAsync(Stream stream) => Task.FromResult(stream.ReadByte());

    public static void Unawaited(string path)
    {
        using var stream = File.OpenRead(path);
        // ruleid: dotnet:CA2025
        _ = ReadAsync(stream);
    }

    public static async Task Awaited(string path)
    {
        // ruleid: dotnet:RCS1261
        using var stream = File.OpenRead(path);
        // ok: dotnet:CA2025 ruleid: dotnet:CA2007
        await ReadAsync(stream);
    }
}

// ruleid: dotnet:CA1815, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public struct Counter
{
    private static readonly int s_start;

    // ruleid: dotnet:CA2207 here-ruleid: dotnet:RCS1181
    static Counter()
    {
        s_start = Environment.ProcessorCount;
    }

    // ruleid: dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public int Start => s_start;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Registry
{
    private static readonly string s_name;

    // ruleid: dotnet:CA1810 here-ruleid: dotnet:RCS1181
    static Registry()
    {
        s_name = Environment.MachineName;
    }

    // ruleid: dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public string Name => s_name;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Catalog
{
    // ok: dotnet:CA1810, dotnet:CA2207 here-ruleid: dotnet:RCS1181
    private static readonly string s_name = Environment.MachineName;

    // ruleid: dotnet:CA1822 here-ruleid: dotnet:RCS1181
    public string Name => s_name;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Stranger
{
    public int Value { get; init; }
}

// ruleid: dotnet:CA2237 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Record : ISerializable
{
    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public void GetObjectData(SerializationInfo info, StreamingContext context) => info.AddValue("x", 1);
}

[Serializable]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Envelope
{
    // ruleid: dotnet:CA2235 here-ruleid: dotnet:RCS1181
    private readonly Stranger _stranger = new();

    // ok: dotnet:CA2235 here-ruleid: dotnet:RCS1181
    private readonly int _size = 1;

    public int Total => _stranger.Value + _size;
}

[AttributeUsage(AttributeTargets.Class)]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class IdentityAttribute : Attribute
{
    public IdentityAttribute(string guid)
    {
        Guid = guid;
    }

    public string Guid { get; }
}

// The rule reads a parameter whose name holds guid, url, uri, or urn. here-ruleid: dotnet:RCS1181
// ruleid: dotnet:CA2243
[Identity("not a guid")]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Broken
// ruleid: dotnet:RCS1251
{
}

// ok: dotnet:CA2243 here-ruleid: dotnet:RCS1181
[Identity("6f1c2b0e-3d4a-4f5b-9c8d-7e6f5a4b3c2d")]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Whole
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Constants
{
    public static int Pick([System.Diagnostics.CodeAnalysis.ConstantExpected] int mode) => mode;

    public static int Call(int mode)
    {
        // ruleid: dotnet:CA1857
        int first = Pick(mode);
        // ok: dotnet:CA1857
        int second = Pick(2);
        return first + second;
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Chars
{
    public static string[] Split(string text)
    {
        // ruleid: dotnet:CA1867 ruleid: dotnet:CA1062
        bool first = text.StartsWith("x", StringComparison.CurrentCulture);
        // ok: dotnet:CA1867
        bool second = text.StartsWith('x');
        return first && second ? [text] : [];
    }
}
