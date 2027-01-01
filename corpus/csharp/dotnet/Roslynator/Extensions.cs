// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: db2df674-a906-4f9a-b6ab-e62999bd6e47
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorExtensions
// PURPOSE: The case of Roslynator's rule RCS1224, which reads only a class in a namespace block (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// RCS1224 skips a class in a file-scoped namespace, so this file uses a namespace block.
namespace Corpus.Roslynator.Blocks
{
    // ok: dotnet:RCS1110 here-ruleid: dotnet:RCS1181
    public static class TextExtensions
    {
        // ruleid: dotnet:RCS1224 ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
        public static string Trimmed(string text) => text.Trim();

        // ok: dotnet:RCS1224 ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
        public static string Padded(this string text) => text.PadLeft(1);

        // ruleid: dotnet:RCS1175 here-ruleid: dotnet:RCS1181
        public static int Constant(this string text) => 1;

        // ok: dotnet:RCS1175 ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
        public static int Size(this string text) => text.Length;
    }
}
