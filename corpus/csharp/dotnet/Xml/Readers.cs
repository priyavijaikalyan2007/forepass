// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: af10c135-d027-4fab-b98e-24ff6dd64754
// Created: 2026

// COMPONENT: ForePassCorpusDotnetXmlReaders
// PURPOSE: The cases of the .NET rules for XML readers, documents, and schemas (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.IO;
using System.Xml;
using System.Xml.Schema;
using System.Xml.Serialization;
using System.Xml.XPath;

namespace Corpus.Xml;

public static class Readers
{
    public static XmlReader Dtd(Stream stream)
    {
        // ruleid: dotnet:SCS0007
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Parse,
            XmlResolver = new XmlUrlResolver(),
        };
        return XmlReader.Create(stream, settings);
    }

    public static XmlReader NoDtd(Stream stream)
    {
        // ok: dotnet:SCS0007
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
        return XmlReader.Create(stream, settings);
    }

    // ruleid: dotnet:CS0618 here-ruleid: dotnet:RCS1181
    public static XmlSchemaCollection SchemaByUrl()
    {
        // ruleid: dotnet:CS0618
        var schemas = new XmlSchemaCollection();
        // ruleid: dotnet:CA3061
        schemas.Add("urn:corpus", "https://schemas.example.com/corpus.xsd");
        return schemas;
    }

    // ruleid: dotnet:CS0618 here-ruleid: dotnet:RCS1181
    public static XmlSchemaCollection SchemaByReader(XmlReader reader)
    {
        // ruleid: dotnet:CS0618
        var schemas = new XmlSchemaCollection();
        // ok: dotnet:CA3061
        schemas.Add("urn:corpus", reader);
        return schemas;
    }

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static object? FromStream(Stream stream)
    {
        var serializer = new XmlSerializer(typeof(string));
        // ruleid: dotnet:CA5369
        return serializer.Deserialize(stream);
    }

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static object? FromReader(XmlReader reader)
    {
        var serializer = new XmlSerializer(typeof(string));
        // ok: dotnet:CA5369
        return serializer.Deserialize(reader);
    }

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static XmlSchema? SchemaFromStream(Stream stream)
    {
        // ruleid: dotnet:CA5371
        return XmlSchema.Read(stream, null);
    }

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    public static XmlSchema? SchemaFromReader(XmlReader reader)
    {
        // ok: dotnet:CA5371
        return XmlSchema.Read(reader, null);
    }

    public static XPathDocument PathFromStream(Stream stream)
    {
        // ruleid: dotnet:CA5372
        return new XPathDocument(stream);
    }

    public static XPathDocument PathFromReader(XmlReader reader)
    {
        // ok: dotnet:CA5372
        return new XPathDocument(reader);
    }

    public static XmlReader Validating(Stream stream)
    {
        // ruleid: dotnet:CA5370 ruleid: dotnet:CS0618
        return new XmlValidatingReader(stream, XmlNodeType.Element, null);
    }

    public static XmlReader ValidatingReader(XmlReader reader)
    {
        // ok: dotnet:CA5370 ruleid: dotnet:CS0618
        return new XmlValidatingReader(reader);
    }
}
