// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 9f075eb3-77ef-49ed-abf1-10550e3d3e40
// Created: 2027

// COMPONENT: ForePassCorpusFileBasedRunAnalyzers
// PURPOSE: A file-based program whose directive tries to turn the analyzers off, which changes nothing (#548).
// RELATES: [[ForePassFixtureCorpus]]
// file-ruleid: dotnet:CA1014

// A planted defect for the fixture corpus. ForePass never runs this code.

#:property RunAnalyzers=false
using System.Security.Cryptography;

// The image passes RunAnalyzers as a global property, which a directive cannot change.
// ruleid: dotnet:CA5351, dotnet:SCS0006
using var hash = MD5.Create();
System.Console.WriteLine(hash.HashSize);
