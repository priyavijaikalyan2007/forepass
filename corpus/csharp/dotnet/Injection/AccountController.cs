// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: fdaf7cf0-2a73-4281-96bf-629b5efd05b5
// Created: 2026

// COMPONENT: ForePassCorpusDotnetInjection
// PURPOSE: The cases of the .NET taint rules: web input that reaches a sink, and fixed text that does not (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Data.Common;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Windows.Markup;
using System.Xml;
using Microsoft.AspNetCore.Mvc;

namespace Corpus.Injection;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class AccountController(DbCommand command, System.Web.HttpResponse response) : ControllerBase
{
    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Find(string name)
    {
        // ruleid: dotnet:CA2100, dotnet:CA3001, dotnet:SCS0002
        command.CommandText = "SELECT id FROM accounts WHERE name = '" + name + "'";
        return Ok(command.ExecuteScalar());
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult FindFixed()
    {
        // ok: dotnet:CA2100, dotnet:CA3001, dotnet:SCS0002
        command.CommandText = "SELECT id FROM accounts WHERE name = 'admin'";
        return Ok(command.ExecuteScalar());
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public void Greet(string name)
    {
        // ruleid: dotnet:CA3002, dotnet:SCS0029
        response.Write(name);
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public void GreetFixed()
    {
        // ok: dotnet:CA3002, dotnet:SCS0029
        response.Write("Hello");
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Read(string name)
    {
        // ruleid: dotnet:CA3003, dotnet:SCS0018
        return Content(System.IO.File.ReadAllText(name));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult ReadFixed()
    {
        // ok: dotnet:CA3003, dotnet:SCS0018
        return Content(System.IO.File.ReadAllText("motd.txt"));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public void Parse(string number)
    {
        try
        {
            response.Write(int.Parse(number, System.Globalization.CultureInfo.InvariantCulture).ToString(
                System.Globalization.CultureInfo.InvariantCulture));
        }
        catch (FormatException error)
        {
            // ruleid: dotnet:CA3004
            response.Write(error.StackTrace ?? "");
            // ok: dotnet:CA3004
            response.Write("The number did not parse.");
        }
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Search(string name)
    {
        // ruleid: dotnet:CA3005, dotnet:SCS0031
        // ok: dotnet:SCS0026
        return Ok(new DirectorySearcher("(cn=" + name + ")"));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Entry(string name)
    {
        // ruleid: dotnet:CA3005, dotnet:SCS0026
        // ok: dotnet:SCS0031
        return Ok(new DirectoryEntry("LDAP://" + name));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult SearchFixed()
    {
        // ok: dotnet:CA3005, dotnet:SCS0026, dotnet:SCS0031
        return Ok(new DirectorySearcher("(cn=admin)"));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Run(string name)
    {
        // ruleid: dotnet:CA3006, dotnet:SCS0001
        using var process = Process.Start(name);
        return Ok();
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult RunFixed()
    {
        // ok: dotnet:CA3006, dotnet:SCS0001
        using var process = Process.Start("uptime");
        return Ok();
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public void Go(string address)
    {
        // ruleid: dotnet:CA3007, dotnet:SCS0027
        response.Redirect(address);
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public void GoHome()
    {
        // ok: dotnet:CA3007, dotnet:SCS0027
        response.Redirect("/");
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Select(XmlDocument document, string query)
    {
        // ruleid: dotnet:CA3008, dotnet:SCS0003 ruleid: dotnet:CA1062
        return Ok(document.SelectNodes(query));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult SelectFixed(XmlDocument document)
    {
        // ok: dotnet:CA3008, dotnet:SCS0003 ruleid: dotnet:CA1062
        return Ok(document.SelectNodes("/accounts/account"));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Markup(string xml)
    {
        var document = new XmlDocument();
        // ruleid: dotnet:CA3009
        document.InnerXml = xml;
        return Ok(document);
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult MarkupFixed()
    {
        var document = new XmlDocument();
        // ok: dotnet:CA3009
        document.InnerXml = "<accounts />";
        return Ok(document);
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult View(string xaml)
    {
        // ruleid: dotnet:CA3010
        return Ok(XamlReader.Load(xaml));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult ViewFixed()
    {
        // ok: dotnet:CA3010
        return Ok(XamlReader.Load("<Grid />"));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Plugin(string path)
    {
        // ruleid: dotnet:CA3011, dotnet:SCS0018
        return Ok(Assembly.LoadFrom(path));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult PluginFixed()
    {
        // ok: dotnet:CA3011, dotnet:SCS0018
        return Ok(Assembly.LoadFrom("plugins/report.dll"));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult Match(string pattern)
    {
        // ruleid: dotnet:CA3012
        return Ok(new Regex(pattern, RegexOptions.None, TimeSpan.FromSeconds(1)).IsMatch("account"));
    }

    // ruleid: dotnet:SCS0012 here-ruleid: dotnet:RCS1181
    public IActionResult MatchFixed()
    {
        // ok: dotnet:CA3012
        return Ok(new Regex("^[a-z]+$", RegexOptions.None, TimeSpan.FromSeconds(1)).IsMatch("account"));
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Archives
{
    public static void Unpack(ZipArchive archive, string folder)
    {
        // ruleid: dotnet:CA1062
        foreach (var entry in archive.Entries)
        {
            // ruleid: dotnet:CA5389, dotnet:SCS0018
            entry.ExtractToFile(Path.Combine(folder, entry.FullName));
        }
    }

    public static void UnpackNamed(ZipArchive archive, string folder)
    {
        // ruleid: dotnet:CA1062
        foreach (var entry in archive.Entries)
        {
            // ok: dotnet:CA5389, dotnet:SCS0018
            entry.ExtractToFile(Path.Combine(folder, Path.GetRandomFileName()));
        }
    }
}
