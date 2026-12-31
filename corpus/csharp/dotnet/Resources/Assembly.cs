// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: bcb453df-e7af-46b2-b3d2-932a21194de1
// Created: 2026

// COMPONENT: ForePassCorpusDotnetResourcesAssembly
// PURPOSE: The defective case of CA1824: a neutral language with no name (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Resources;

// ruleid: dotnet:CA1824
[assembly: NeutralResourcesLanguage("")]
