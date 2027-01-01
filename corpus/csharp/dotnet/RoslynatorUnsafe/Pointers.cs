// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: f4d85d1b-cd7b-47e9-b0ab-a6cb7cfc7b5a
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorPointers
// PURPOSE: The case of Roslynator's rule RCS1216, an unsafe block inside unsafe code (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

namespace Corpus.RoslynatorUnsafe;

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static unsafe class Pointers
{
    public static int Nested(int value)
    {
        // ruleid: dotnet:RCS1216
        unsafe
        {
            int* pointer = &value;
            return *pointer;
        }
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class SafePointers
{
    public static int Needed(int value)
    {
        // ok: dotnet:RCS1216
        unsafe
        {
            int* pointer = &value;
            return *pointer;
        }
    }
}
