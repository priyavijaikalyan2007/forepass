// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 41bc4426-6893-48d4-90a4-3141fb33dd5b
// Created: 2026

// COMPONENT: ForePassCorpusDotnetLegacyWeb
// PURPOSE: The cases of the .NET rules for ASP.NET MVC 5 and Web Forms (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Web.Mvc;
using System.Web.UI;

namespace Corpus.Web.Legacy;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class InvoicesController : Controller
{
    private readonly int _shortest = 1;

    // ruleid: dotnet:CA3147 ruleid: dotnet:CA1062, dotnet:CS8632, dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public ActionResult? Pay(string invoice) => Page(invoice);

    [HttpPost]
    [ValidateAntiForgeryToken]
    // ok: dotnet:CA3147 ruleid: dotnet:CA1062, dotnet:CS8632, dotnet:SCS0012
    public ActionResult? Refund(string invoice) => Page(invoice);

    [HttpGet]
    // ruleid: dotnet:SCS0017
    [ValidateInput(false)]
    // ruleid: dotnet:CA5363 ruleid: dotnet:CA1062, dotnet:CS8632, dotnet:SCS0012
    public ActionResult? Comment(string text) => Page(text);

    [HttpGet]
    // ok: dotnet:SCS0017
    [ValidateInput(true)]
    // ok: dotnet:CA5363 ruleid: dotnet:CA1062, dotnet:CS8632, dotnet:SCS0012
    public ActionResult? Review(string text) => Page(text);

    [HttpGet]
    [Authorize]
    [OutputCache(Duration = 60)]
    // ruleid: dotnet:SCS0019 ruleid: dotnet:CA1062, dotnet:CS8632, dotnet:SCS0012
    public ActionResult? Statement(string invoice) => Page(invoice);

    [HttpGet]
    [Authorize]
    // ok: dotnet:SCS0019 ruleid: dotnet:CA1062, dotnet:CS8632, dotnet:SCS0012
    public ActionResult? Balance(string invoice) => Page(invoice);

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    private ActionResult? Page(string text) => text.Length > _shortest ? null : null;
}

// ruleid: dotnet:CA5368 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class AccountPage : Page;

// ok: dotnet:CA5368 ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class ProfilePage : Page
{
    protected override void OnInit(EventArgs e)
    {
        ViewStateUserKey = "session";
        base.OnInit(e);
    }
}
