// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: db792137-5a47-4535-85ba-74c489174acd
// Created: 2027

// COMPONENT: ForePassCorpusAnalyzerFailureControllers
// PURPOSE: Stand-ins for ASP.NET MVC that lack ChildActionOnlyAttribute and RequireHttpsAttribute, so Security Code
//   Scan throws (#549).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;

namespace System.Web.Mvc
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class Controller
    // ruleid: dotnet:RCS1251
    {
    }

    // ruleid: dotnet:CA1040, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public interface IAuthorizationFilter
    // ruleid: dotnet:RCS1251
    {
    }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public sealed class AuthorizeAttribute : Attribute, IAuthorizationFilter
    // ruleid: dotnet:RCS1251
    {
    }
}

namespace Corpus.AnalyzerFailure
{
    [System.Web.Mvc.Authorize]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public class ReportsController : System.Web.Mvc.Controller
    {
        // ruleid: dotnet:CA1822 here-ruleid: dotnet:RCS1181
        public string Summary() => "None.";
    }
}
