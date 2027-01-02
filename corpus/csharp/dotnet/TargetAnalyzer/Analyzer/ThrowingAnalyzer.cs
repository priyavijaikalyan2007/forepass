// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 501a1762-a7ed-40ad-85b0-48b369bad7f3
// Created: 2027

// COMPONENT: ForePassCorpusTargetAnalyzer
// PURPOSE: An analyzer of the target that throws on each compile, so the compiler logs AD0001 with its rule FPX0001
//   (#550).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. The compiler runs this analyzer when the corpus builds the App project.

using System;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace Corpus.TargetAnalyzer;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
// ruleid: dotnet:RCS1223
public sealed class ThrowingAnalyzer : DiagnosticAnalyzer
{
    private static readonly DiagnosticDescriptor Rule = new(
        "FPX0001", "Corpus rule", "Corpus rule", "Corpus", DiagnosticSeverity.Warning, isEnabledByDefault: true);

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        // ruleid: dotnet:CA1062
        context.EnableConcurrentExecution();
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.RegisterCompilationAction(_ => throw new InvalidOperationException("The corpus analyzer throws."));
    }
}
