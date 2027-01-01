// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 7c30f7e7-f6c7-4ed9-938f-97e4355b4a7b
// Created: 2027

// COMPONENT: ForePassCorpusRoslynatorAliases
// PURPOSE: The cases of Roslynator's rules for using directives (#546). A using directive of a block namespace applies
//   to the whole file, so these cases have a file of their own.
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// ruleid: dotnet:RCS1056
using Builder = System.Text.StringBuilder;

namespace Corpus.Roslynator.Aliases
{
    // ruleid: dotnet:RCS1094
    using System.Globalization;

    public static class Aliases
    {
        public static string Build() => new Builder().Append(1.ToString(CultureInfo.InvariantCulture)).ToString();
    }
}
