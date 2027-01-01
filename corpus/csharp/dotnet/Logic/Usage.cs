// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: da8cddb4-e8cf-4940-93ef-47fbea04c49c
// Created: 2026

// COMPONENT: ForePassCorpusDotnetUsage
// PURPOSE: The cases of the .NET rules for calls and expressions that cannot do what they seem to do (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Corpus.Logic;

[Flags]
// ruleid: dotnet:RCS1060
public enum Access
{
    None = 0,
    Read = 1,
    Write = 2,
}

[Flags]
// ruleid: dotnet:RCS1060
public enum Color
{
    None = 0,
    Red = 1,
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Node
{
    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public Node? Next { get; set; }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Usage
{
    public static int Fixed(int value)
    {
        value = 1;
        // ruleid: dotnet:CA1508
        return value == 1 ? 1 : 0;
    }

    public static int Given(int value)
    {
        // ok: dotnet:CA1508
        return value == 1 ? 1 : 0;
    }

    public static bool Same(int left)
    {
        // ruleid: dotnet:CA2013
        return ReferenceEquals(left, left);
    }

    public static bool SameObject(object left, object right)
    {
        // ok: dotnet:CA2013
        return ReferenceEquals(left, right);
    }

    // Each call of a logger extension also sets off the two logging cost rules. here-ruleid: dotnet:RCS1181
    public static void Log(ILogger logger, string name)
    {
        // ruleid: dotnet:CA2017, dotnet:CA1848, dotnet:CA1873
        logger.LogInformation("{Name} signed in at {Time}", name);
        // ruleid: dotnet:CA1848, dotnet:CA1873
        // ok: dotnet:CA2017, dotnet:CA2023
        logger.LogInformation("{Name} signed in", name);
        // ruleid: dotnet:CA2023, dotnet:CA1848, dotnet:CA1873
        logger.LogInformation("{Name signed in", name);
    }

    public static void Copy(int[] source, int[] target)
    {
        // ruleid: dotnet:CA2018 ruleid: dotnet:CA1062
        Buffer.BlockCopy(source, 0, target, 0, source.Length);
        // ok: dotnet:CA2018
        Buffer.BlockCopy(source, 0, target, 0, source.Length * sizeof(int));
    }

    public static IEnumerable<string> Texts(IEnumerable<int> numbers, IEnumerable<object> items)
    {
        // ruleid: dotnet:CA2021
        var wrong = numbers.Cast<string>();
        // ok: dotnet:CA2021
        var right = items.Cast<string>();
        return wrong.Concat(right);
    }

    public static byte[] Read(Stream stream)
    {
        var buffer = new byte[16];
        // ruleid: dotnet:CA2022 ruleid: dotnet:CA1062
        stream.Read(buffer, 0, buffer.Length);
        // ok: dotnet:CA2022
        stream.ReadExactly(buffer);
        return buffer;
    }

    public static string Format(string name)
    {
        // ruleid: dotnet:CA2241
        var wrong = string.Format(CultureInfo.InvariantCulture, "{0} {1}", name);
        // ok: dotnet:CA2241
        var right = string.Format(CultureInfo.InvariantCulture, "{0}", name);
        return wrong + right;
    }

    public static bool Missing(double value)
    {
        // ruleid: dotnet:CA2242, dotnet:RCS1215
        var wrong = value == double.NaN;
        // ok: dotnet:CA2242, dotnet:RCS1215
        var right = double.IsNaN(value);
        return wrong || right;
    }

    public static Dictionary<int, string> Names()
    {
        return new Dictionary<int, string>
        {
            // ruleid: dotnet:CA2244
            [1] = "one",
            [1] = "uno",
            // ok: dotnet:CA2244
            [2] = "two",
        };
    }

    public static Node Link(Node head, Node tail)
    {
        var node = head;
        // ruleid: dotnet:CA2246 ruleid: dotnet:CA1062, dotnet:RCS1162
        node.Next = node = tail;
        // ok: dotnet:CA2246 ruleid: dotnet:CA1062
        tail.Next = node;
        return node;
    }

    public static Task<int> Pending()
    {
        // ruleid: dotnet:CA2247
        var wrong = new TaskCompletionSource<int>(TaskContinuationOptions.RunContinuationsAsynchronously);
        // ok: dotnet:CA2247
        var right = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        return wrong.Task.IsCompleted ? wrong.Task : right.Task;
    }

    public static bool Flags(Access access)
    {
        // ruleid: dotnet:CA2248
        var wrong = access.HasFlag(Color.Red);
        // ok: dotnet:CA2248
        var right = access.HasFlag(Access.Read);
        return wrong || right;
    }

    public static async Task Quiet(Task<int> work, Task other)
    {
        // ruleid: dotnet:CA2261 ruleid: dotnet:CA1062
        await work.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        // ok: dotnet:CA2261 ruleid: dotnet:CA1062
        await other.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    public static void Check(int count, object owner)
    {
        // ruleid: dotnet:CA2264
        ArgumentNullException.ThrowIfNull(count);
        // ok: dotnet:CA2264
        ArgumentNullException.ThrowIfNull(owner);
    }

    public static bool Empty(Span<byte> span)
    {
        // ruleid: dotnet:CA2265, dotnet:RCS1166
        var wrong = span == null;
        // ok: dotnet:CA2265, dotnet:RCS1166
        var right = span.IsEmpty;
        return wrong || right;
    }

    public static bool Compiler(int value, int other)
    {
        // ruleid: dotnet:CS0472, dotnet:RCS1166
        var never = value == null;
        // ok: dotnet:CS0472
        var maybe = value == other;
        // ruleid: dotnet:CS1718
        var always = other == other;
        // ok: dotnet:CS1718
        var compared = other == value;
        // ruleid: dotnet:CS1717
        value = value;
        // ok: dotnet:CS1717
        value = other;
        return never || maybe || always || compared || value > 0;
    }
}
