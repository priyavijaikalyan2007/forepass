// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 85da09fe-b771-4f41-b642-94b25d012916
// Created: 2027

// COMPONENT: ForePassCorpusCleanSingle
// PURPOSE: A file with one type, the clean case of RCS1060 (#546).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System; // here-ok: dotnet:RCS1056, dotnet:RCS1094
using System.Runtime.InteropServices;

[assembly: CLSCompliant(true)]
[assembly: ComVisible(false)]

namespace Corpus.Clean;

/// <summary>The only type of its file.</summary> here-ok: dotnet:RCS1060, dotnet:RCS1181
public static class Single
{
    public static int Value => 1;
}
