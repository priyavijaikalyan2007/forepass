// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: f989407d-e24d-426a-b716-bec3649e7d6e
// Created: 2027

// COMPONENT: ForePassCorpusFileBasedNoWarn
// PURPOSE: A file-based program whose directive hides CA2000, which gets a note (#548).
// RELATES: [[ForePassFixtureCorpus]]
// file-ruleid: dotnet:CA1014, dotnet:dotnet.analyzer-disabled

// A planted defect for the fixture corpus. ForePass never runs this code.

#:property NoWarn=CA2000
using System.IO;

// The directive hides this finding, so no CA2000 result reaches the report.
var reader = new StreamReader("settings.txt");
System.Console.WriteLine(reader.ReadLine());
