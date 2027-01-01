// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 938125ef-39a8-4a8d-87d2-3fdc154ae29a
// Created: 2026

// COMPONENT: ForePassCorpusDotnetControllers
// PURPOSE: The cases of the .NET rules for controller actions: forgery tokens and verbs (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using Microsoft.AspNetCore.Mvc;

namespace Corpus.Web;

// ruleid: dotnet:RCS1223 here-ruleid: dotnet:RCS1181 ruleid: dotnet:RCS1060
public class OrdersController : Controller
{
    [HttpPost]
    // ruleid: dotnet:CA5391, dotnet:SCS0016 ruleid: dotnet:SCS0012
    public IActionResult Create(string item) => Ok(item);

    [HttpPost]
    [ValidateAntiForgeryToken]
    // ok: dotnet:CA5391, dotnet:SCS0016 ruleid: dotnet:SCS0012
    public IActionResult Update(string item) => Ok(item);

    // ruleid: dotnet:CA5395 ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Remove(string item) => Ok(item);

    [HttpGet]
    // ok: dotnet:CA5395 ruleid: dotnet:SCS0012
    public IActionResult Show(string item) => Ok(item);
}

// An ASP.NET Core authorization attribute on the class covers each action. here-ruleid: dotnet:RCS1181
[Microsoft.AspNetCore.Authorization.Authorize]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public class AccountsController : ControllerBase
{
    [HttpGet]
    // ok: dotnet:SCS0012
    public IActionResult Balance() => Ok(0);
}
