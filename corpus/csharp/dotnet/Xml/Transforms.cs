// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 8ee9c77a-492f-4230-9701-dfda14862500
// Created: 2026

// COMPONENT: ForePassCorpusDotnetXslt
// PURPOSE: The cases of the .NET rules for XSLT (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Xml;
using System.Xml.Xsl;

namespace Corpus.Xml;

public static class Transforms
{
    public static XslCompiledTransform Trusted(XmlReader stylesheet)
    {
        var transform = new XslCompiledTransform();
        // ruleid: dotnet:CA3076, dotnet:SCS0011
        transform.Load(stylesheet, XsltSettings.TrustedXslt, new XmlUrlResolver());
        return transform;
    }

    public static XslCompiledTransform Plain(XmlReader stylesheet)
    {
        var transform = new XslCompiledTransform();
        // ok: dotnet:CA3076, dotnet:SCS0011
        transform.Load(stylesheet, XsltSettings.Default, null);
        return transform;
    }
}
