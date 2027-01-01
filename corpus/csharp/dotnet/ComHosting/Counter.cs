// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 7dd0c929-d00a-4f58-8823-6dd512edb134
// Created: 2027

// COMPONENT: ForePassCorpusComHostingCounter
// PURPOSE: The cases of SYSLIB1098: COM hosting supports only the runtime's built-in COM (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Corpus.ComHosting;

[GeneratedComInterface]
[Guid("4f806c9e-b15d-4c7e-9fa0-5e6f708192a3")]
// ruleid: dotnet:RCS1060
public partial interface ICounter
{
    // ruleid: dotnet:SYSLIB1092 here-ruleid: dotnet:RCS1181
    int Next();
}

[ComVisible(true)]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
[Guid("5a917daf-c26e-4d8f-8ab1-6f708192a3b4")]
// ruleid: dotnet:RCS1060
public interface IBuiltInCounter
{
    int Next();
}

// The rule reports a class that COM can see and that implements a generated COM interface. here-ruleid: dotnet:RCS1181
[ComVisible(true)]
[GeneratedComClass]
// ruleid: dotnet:SYSLIB1098 ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed partial class Counter : ICounter
{
    private int _value;

    public int Next() => ++_value;
}

[ComVisible(true)]
// ok: dotnet:SYSLIB1098 ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class BuiltInCounter : IBuiltInCounter
{
    private int _value;

    public int Next() => ++_value;
}
