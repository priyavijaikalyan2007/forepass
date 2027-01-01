// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 9b192fc0-35eb-4ab6-9f08-1f3036205297
// Created: 2027

// COMPONENT: ForePassCorpusInteropErrorsErrors
// PURPOSE: The cases of other .NET rules that are errors by default (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Runtime.Versioning;

namespace Corpus.InteropErrors;

[GeneratedComInterface]
[Guid("2d6e4a7c-9f3b-4a5c-9d8e-3c4d5e6f7081")]
// ruleid: dotnet:SYSLIB1090
[InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
// ruleid: dotnet:RCS1060
public partial interface IDispatchCounter
{
    // ruleid: dotnet:SYSLIB1092 here-ruleid: dotnet:RCS1181
    int Next();
}

[GeneratedComInterface]
[Guid("3e7f5b8d-a04c-4b6d-8e9f-4d5e6f708192")]
// ok: dotnet:SYSLIB1090
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
// ruleid: dotnet:RCS1060
public partial interface IUnknownCounter
{
    // ruleid: dotnet:SYSLIB1092 here-ruleid: dotnet:RCS1181
    int Next();
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Preview
{
    [RequiresPreviewFeatures]
    public static int Experimental() => 1;

    // ruleid: dotnet:CA2252 here-ruleid: dotnet:RCS1181
    public static int Call() => Experimental();

    // ok: dotnet:CA2252 here-ruleid: dotnet:RCS1181
    public static int Stable() => 2;
}
