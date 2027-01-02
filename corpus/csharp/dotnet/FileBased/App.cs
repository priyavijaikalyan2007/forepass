// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: a75adf01-f804-4c0d-b7f4-b9cccbdc1c8f
// Created: 2027

// COMPONENT: ForePassCorpusFileBasedApp
// PURPOSE: The defective case of CA2266: a file-based program that includes a file and has no #! line (#546).
// RELATES: [[ForePassFixtureCorpus]]
// file-ruleid: dotnet:CA1014

// A planted defect for the fixture corpus. ForePass never runs this code.

// ruleid: dotnet:CA2266
#:include Helper.cs
System.Console.WriteLine(Corpus.FileBased.Helper.Name);
