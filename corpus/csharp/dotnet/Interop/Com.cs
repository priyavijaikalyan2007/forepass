// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 24280fc9-0b30-44e4-b0e1-3c7f5d26e6fb
// Created: 2027

// COMPONENT: ForePassCorpusInteropCom
// PURPOSE: The cases of the runtime's analyzers for source-generated COM, and of the rules for dynamic casting
//   and intrinsics (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Corpus.Interop;

[ComImport]
[Guid("0b4c2e5a-7d1f-4e3a-9b6c-1a2b3c4d5e6f")]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
// ruleid: dotnet:SYSLIB1096 ruleid: dotnet:RCS1060
public interface IOldCounter
{
    int Next();
}

[GeneratedComInterface]
[Guid("1c5d3f6b-8e2a-4f4b-8c7d-2b3c4d5e6f70")]
// ok: dotnet:SYSLIB1096 ruleid: dotnet:RCS1060
public partial interface ICounter
{
    // ruleid: dotnet:SYSLIB1092 here-ruleid: dotnet:RCS1181
    int Next();
}

// ruleid: dotnet:SYSLIB1097 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class PlainCounter : ICounter
{
    private int _value;

    public int Next() => ++_value;
}

// ok: dotnet:SYSLIB1097 here-ruleid: dotnet:RCS1181
[GeneratedComClass]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed partial class ComCounter : ICounter
{
    private int _value;

    public int Next() => ++_value;
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class ComCalls
{
    public static IntPtr Pointer(ComCounter counter, object other)
    {
        // ruleid: dotnet:SYSLIB1099 ruleid: dotnet:CA1416
        IntPtr first = Marshal.GetIUnknownForObject(counter);
        // ok: dotnet:SYSLIB1099 ruleid: dotnet:CA1416
        IntPtr second = Marshal.GetIUnknownForObject(other);
        return first + second;
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public interface IShape
{
    int Area();
}

[DynamicInterfaceCastableImplementation]
// ruleid: dotnet:CA2256 ruleid: dotnet:RCS1060
public interface IHollowShape : IShape
// ruleid: dotnet:RCS1251
{
}

[DynamicInterfaceCastableImplementation]
// ok: dotnet:CA2256 ruleid: dotnet:RCS1060
public interface ISolidShape : IShape
{
    // ok: dotnet:CA2257 ruleid: dotnet:CA1033 here-ruleid: dotnet:RCS1181
    int IShape.Area() => 1;
}

[DynamicInterfaceCastableImplementation]
// ruleid: dotnet:RCS1060
public interface IExtraShape : IShape
{
    // ruleid: dotnet:CA1033 here-ruleid: dotnet:RCS1181
    int IShape.Area() => 2;

    // ruleid: dotnet:CA2257 here-ruleid: dotnet:RCS1181
    int Perimeter();
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Intrinsics
{
    // ruleid: dotnet:RCS1231 here-ruleid: dotnet:RCS1181
    public static Vector128<float> Add(Vector128<float> left, Vector128<float> right)
    {
        // ruleid: dotnet:CA1516
        Vector128<float> first = Sse.Add(left, right);
        // ok: dotnet:CA1516
        Vector128<float> second = left + right;
        return first + second;
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Patterns
{
    public static bool Match(string text)
    {
        // ruleid: dotnet:SYSLIB1045 ruleid: dotnet:RCS1186
        return System.Text.RegularExpressions.Regex.IsMatch(text, "^a+$");
    }
}
