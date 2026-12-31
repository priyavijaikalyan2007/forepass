// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: fb7f10ae-2a30-415a-9be8-77be2a669b87
// Created: 2026

// COMPONENT: ForePassCorpusDotnetNeutralAssembly
// PURPOSE: The clean case of CA1824: a neutral language with a name (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Resources;

// ok: dotnet:CA1824
[assembly: NeutralResourcesLanguage("en")]
