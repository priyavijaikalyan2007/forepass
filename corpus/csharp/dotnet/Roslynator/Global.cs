// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 454e5de2-951f-486a-814a-7b4003545f95
// Created: 2026

// COMPONENT: ForePassCorpusRoslynatorGlobal
// PURPOSE: The case of Roslynator's rule RCS1110, a type outside each namespace (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// ruleid: dotnet:RCS1110 ruleid: dotnet:CA1050 here-ruleid: dotnet:RCS1181
public static class GlobalThing
{
    public static int Value() => 1;
}
