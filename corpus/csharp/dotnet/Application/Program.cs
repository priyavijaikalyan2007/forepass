// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 1096b44b-73a7-43c1-a491-cc717d65af28
// Created: 2027

// COMPONENT: ForePassCorpusApplicationProgram
// PURPOSE: The cases of CA1515: an application has no callers outside it, so its public types can be internal (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.Application;

// ruleid: dotnet:CA1515 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Greeter
{
    public static string Greet(string name) => "Hello, " + name;
}

// ok: dotnet:CA1515 ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal static class Program
{
    private static int Main(string[] args) => Greeter.Greet(args.Length > 0 ? args[0] : "you").Length;
}
