// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 431f8732-33a9-4795-a7b4-65c213fe5b0f
// Created: 2027

// COMPONENT: ForePassCorpusAssemblyInfoHolder
// PURPOSE: The code of the project that writes its own assembly attributes (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.AssemblyInfo;

// A type for the project to build. here-ruleid: dotnet:RCS1181
public static class Holder
{
    public static int Value => 1;
}
