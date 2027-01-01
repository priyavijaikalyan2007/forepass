// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: eaafe447-3286-4893-8fef-4d0bb629e7e4
// Created: 2026

// COMPONENT: ForePassCorpusDotnetPerformanceStandIns
// PURPOSE: A stand-in for Entity Framework Core's query methods, under their real names (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// The analyzers find a type by its full name. A project that uses the real package resolves to the same names.

using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Microsoft.EntityFrameworkCore
{
    public static class EntityFrameworkQueryableExtensions
    {
        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public static extern Task<int> CountAsync<TSource>(
            this IQueryable<TSource> source, CancellationToken cancellationToken = default);

        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public static extern Task<bool> AnyAsync<TSource>(
            this IQueryable<TSource> source, CancellationToken cancellationToken = default);
    }
}
