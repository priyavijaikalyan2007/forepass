// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: b9d7e307-70b0-441b-b140-bc5aa6fa44d9
// Created: 2026

// COMPONENT: ForePassCorpusDotnetInjectionStandIns
// PURPOSE: Stand-ins for web, directory, and XAML types that .NET 10 lacks, under their real names (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// The analyzers find a type by its full name. A project that uses the real package resolves to the same names.
// Each member has no body, so no input flows through a stand-in.

namespace System.Web
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class HttpResponse
    {
        public abstract void Write(string s);

        // ruleid: dotnet:CA1054 here-ruleid: dotnet:RCS1181
        public abstract void Redirect(string url);
    }
}

namespace System.DirectoryServices
{
    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class DirectorySearcher
    {
        // ruleid: dotnet:CS0824 here-ruleid: dotnet:RCS1181
        public extern DirectorySearcher(string filter);
    }

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class DirectoryEntry
    {
        // ruleid: dotnet:CS0824 here-ruleid: dotnet:RCS1181
        public extern DirectoryEntry(string path);
    }
}

namespace System.Windows.Markup
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public static class XamlReader
    {
        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public static extern object Load(string xaml);
    }
}
