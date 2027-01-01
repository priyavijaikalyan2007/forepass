// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 4dfcb5c8-6b57-42cd-9745-e5dfa7c0d8d1
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorTypes
// PURPOSE: The cases of Roslynator's rules for types, enums, events, and members (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace Corpus.Roslynator;

[Flags]
// ruleid: dotnet:RCS1135 ruleid: dotnet:RCS1060
public enum NoZero
{
    Read = 1,
    Write = 2,
}

[Flags]
// ok: dotnet:RCS1135 ruleid: dotnet:RCS1060
public enum WithZero
{
    None = 0,
    Read = 1,
    Write = 2,
}

// ruleid: dotnet:RCS1154 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Unsorted
{
    Second = 1,
    First = 0,
    Third = 2,
}

// ok: dotnet:RCS1154 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public enum Sorted
{
    First = 0,
    Second = 1,
    Third = 2,
}

[Flags]
// ruleid: dotnet:CA2217, dotnet:RCS1060
public enum Undefined
{
    None = 0,
    Read = 1,
    Write = 2,
    // ok: dotnet:RCS1157 here-ruleid: dotnet:RCS1181
    Both = Read | Write,
    // ruleid: dotnet:RCS1157 here-ruleid: dotnet:RCS1181
    Strange = 17,
}

[Flags]
// ruleid: dotnet:RCS1060
public enum Combined
{
    None = 0,
    Read = 1,
    Write = 2,
    // ruleid: dotnet:RCS1191 here-ruleid: dotnet:RCS1181
    Pair = 3,
    Run = 4,
    // ok: dotnet:RCS1191 here-ruleid: dotnet:RCS1181
    Every = Read | Write | Run,
}

// ruleid: dotnet:CA1003, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public delegate void ChangeHandler(object sender, ChangeArgs args);

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class ChangeArgs : EventArgs
// ruleid: dotnet:RCS1251
{
}

// ok: dotnet:RCS1251 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class OtherArgs : EventArgs;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Events
{
    // ruleid: dotnet:RCS1159 here-ruleid: dotnet:RCS1181
    public event ChangeHandler Custom;

    // ok: dotnet:RCS1159 here-ruleid: dotnet:RCS1181
    public event EventHandler<ChangeArgs> Generic;

    // ruleid: dotnet:CA1030 here-ruleid: dotnet:RCS1181
    public void Raise()
    {
        Custom?.Invoke(this, new ChangeArgs());
        Generic?.Invoke(this, new ChangeArgs());
    }

    public static EventArgs Empty()
    {
        // ruleid: dotnet:RCS1204
        return new EventArgs();
    }

    public static EventArgs Shared()
    {
        // ok: dotnet:RCS1204
        return EventArgs.Empty;
    }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Settings
{
    public Settings(string name, string title)
    {
        Name = name;
        Title = title;
    }

    // ruleid: dotnet:RCS1170 here-ruleid: dotnet:RCS1181
    public string Name { get; private set; }

    // ok: dotnet:RCS1170 here-ruleid: dotnet:RCS1181
    public string Title { get; }
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Cache
{
    private object _value;

    public object Value()
    {
        // ruleid: dotnet:RCS1171
        if (_value == null)
        {
            _value = Create();
        }

        return _value;
    }

    public object Shared()
    {
        // ok: dotnet:RCS1171
        return _value ??= Create();
    }

    public static object Create() => new object();
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class ParamsBase
{
    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public virtual int Count(params object[] items) => items.Length;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class ParamsDerived : ParamsBase
{
    // ruleid: dotnet:RCS1193 ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public override int Count(object[] items) => items.Length + 1;
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class ParamsKept : ParamsBase
{
    // ok: dotnet:RCS1193 ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public override int Count(params object[] items) => items.Length + 2;
}

// ruleid: dotnet:RCS1194 ruleid: dotnet:CA1032, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class BareException : Exception
{
    public int Code { get; set; }
}

// ok: dotnet:RCS1194 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class FullException : Exception
{
    public FullException()
    {
    }

    public FullException(string message)
        : base(message)
    {
    }

    public FullException(string message, Exception inner)
        : base(message, inner)
    {
    }
}

// ruleid: dotnet:RCS1203 ruleid: dotnet:CA1018, dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class MarkAttribute : Attribute
{
    public int Order { get; set; }
}

// ok: dotnet:RCS1203 here-ruleid: dotnet:RCS1181
[AttributeUsage(AttributeTargets.Class)]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class TagAttribute : Attribute
{
    public int Order { get; set; }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Calls
{
    public static bool Mixed(bool first, bool second, bool third)
    {
        // ruleid: dotnet:RCS1123
        return first || second && third;
    }

    public static bool Grouped(bool first, bool second, bool third)
    {
        // ok: dotnet:RCS1123
        return first || (second && third);
    }

    public static int Used(int value) => Helper(value, 1);

    // ruleid: dotnet:RCS1163 here-ruleid: dotnet:RCS1181
    private static int Helper(int value, int unused) => value;

    // ok: dotnet:RCS1163 here-ruleid: dotnet:RCS1181
    public static int Twice(int value) => value * 2;

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static IEnumerable<string> Static(List<int> items)
    {
        // ok: dotnet:RCS1196 ruleid: dotnet:CA1305
        return Enumerable.Select(items, item => item.ToString());
    }

    // ruleid: dotnet:CA1002 here-ruleid: dotnet:RCS1181
    public static IEnumerable<string> Instance(List<int> items)
    {
        // ok: dotnet:RCS1196 ruleid: dotnet:CA1305
        return items.Select(item => item.ToString());
    }

    public static string Append(StringBuilder builder, string text)
    {
        // ruleid: dotnet:RCS1197, dotnet:CA1846 ruleid: dotnet:CA1062
        builder.Append(text.Substring(0, 2));
        // ok: dotnet:RCS1197
        builder.Append(text, 0, 2);
        return builder.ToString();
    }

    public static bool Flag(bool? value)
    {
        // ruleid: dotnet:RCS1199
        return value.HasValue && value.Value;
    }

    public static bool FlagDirect(bool? value)
    {
        // ok: dotnet:RCS1199
        return value == true;
    }
}
