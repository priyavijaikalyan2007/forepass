// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 98efea87-9c5a-4488-b917-30b9696c5ac4
// Created: 2026

// COMPONENT: ForePassCorpusDotnetNeutralDesigner
// PURPOSE: A strongly typed resource class, as the resource builder writes one (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.CodeDom.Compiler;
using System.Globalization;
using System.Resources;

namespace Corpus.ResourcesNeutral;

// The resource builder marks its class as generated, which Security Code Scan and Roslynator skip (#541).
// ruleid: dotnet:dotnet.generated-code
[GeneratedCodeAttribute("System.Resources.Tools.StronglyTypedResourceBuilder", "17.0.0.0")]
internal static class Strings
{
    private static readonly ResourceManager s_manager =
        new("Corpus.ResourcesNeutral.Strings", typeof(Strings).Assembly);

    // ruleid: dotnet:CS8632
    internal static string? Greeting => s_manager.GetString("Greeting", CultureInfo.CurrentUICulture);
}
