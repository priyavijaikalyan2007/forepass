#!/usr/bin/env dotnet
// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: e3192299-8d5d-4569-9270-9f393875204f
// Created: 2027

// COMPONENT: ForePassCorpusFileBasedShebangApp
// PURPOSE: The clean case of CA2266: a file-based program that includes a file after its #! line (#546).
// RELATES: [[ForePassFixtureCorpus]]
// file-ruleid: dotnet:CA1014

// A planted defect for the fixture corpus. ForePass never runs this code.

// ok: dotnet:CA2266
#:include Helper.cs
System.Console.WriteLine(Corpus.FileBasedShebang.Helper.Name);
