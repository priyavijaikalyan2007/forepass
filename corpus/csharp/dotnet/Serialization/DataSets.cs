// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 8cbc7f00-37a9-4654-b9d5-373c38207415
// Created: 2026

// COMPONENT: ForePassCorpusDotnetDataSets
// PURPOSE: The cases of the .NET rules for a DataSet or a DataTable that a deserializer reads (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.ComponentModel;
using System.Data;
using System.Diagnostics;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Web.Services;
using System.Xml;
using System.Xml.Serialization;

namespace Corpus.Serialization;

[Serializable]
public sealed class Report
{
    // ruleid: dotnet:CA2352
    public DataSet? Rows { get; set; }
}

[Serializable]
public sealed class Summary
{
    // ok: dotnet:CA2352
    public string? Rows { get; set; }
}

[Serializable]
[DesignerCategory("code")]
public sealed class DesignedReport
{
    // ruleid: dotnet:CA2362
    public DataTable? Rows { get; set; }

    // ok: dotnet:CA2362
    public string? Title { get; set; }
}

[XmlRoot("report")]
public sealed class XmlReport
{
    // ruleid: dotnet:CA2353
    public DataTable? Rows { get; set; }
}

[XmlRoot("summary")]
public sealed class XmlSummary
{
    // ok: dotnet:CA2353
    public string? Rows { get; set; }
}

public static class DataSets
{
    public static DataTable Table(Stream stream)
    {
        var table = new DataTable();
        // ruleid: dotnet:CA2350
        table.ReadXml(stream);
        return table;
    }

    public static DataSet Set(Stream stream)
    {
        var set = new DataSet();
        // ruleid: dotnet:CA2351, dotnet:CA5366
        set.ReadXml(stream);
        return set;
    }

    public static DataSet SetFromReader(XmlReader reader)
    {
        var set = new DataSet();
        // ruleid: dotnet:CA2351
        // ok: dotnet:CA5366
        set.ReadXml(reader);
        return set;
    }

    public static void Write(DataSet set, Stream stream)
    {
        // ok: dotnet:CA2350, dotnet:CA2351
        set.WriteXml(stream);
    }

    public static Report Graph(Stream stream)
    {
        var formatter = new BinaryFormatter();
        // ruleid: dotnet:CA2300, dotnet:CA2301, dotnet:CA2354
        return (Report)formatter.Deserialize(stream);
    }

    public static void Store(Stream stream, Report report)
    {
        var formatter = new BinaryFormatter();
        // ok: dotnet:CA2300, dotnet:CA2301
        formatter.Serialize(stream, report);
    }

    public static Summary PlainGraph(Stream stream)
    {
        var formatter = new BinaryFormatter();
        // ruleid: dotnet:CA2300, dotnet:CA2301
        // ok: dotnet:CA2354
        return (Summary)formatter.Deserialize(stream);
    }

    public static XmlSerializer XmlGraph()
    {
        // ruleid: dotnet:CA2355
        return new XmlSerializer(typeof(XmlReport));
    }

    public static XmlSerializer PlainXmlGraph()
    {
        // ok: dotnet:CA2355
        return new XmlSerializer(typeof(XmlSummary));
    }
}

public sealed class ReportService
{
    // A web method is an instance method, though it uses no state of its object.
    [WebMethod]
    // ruleid: dotnet:CA2356, dotnet:CA1822
    public string Accept(DataSet rows) => rows.DataSetName;

    [WebMethod]
    // ruleid: dotnet:CA1822
    // ok: dotnet:CA2356
    public string Name(string rows) => rows;
}

[DesignerCategory("code")]
public sealed class GeneratedRows : DataSet
{
    [DebuggerNonUserCode]
    protected override void ReadXmlSerializable(XmlReader reader)
    {
        // ruleid: dotnet:CA2361
        // ok: dotnet:CA2351
        ReadXml(reader);
    }

    [DebuggerNonUserCode]
    public void Save(XmlWriter writer)
    {
        // ok: dotnet:CA2361
        WriteXml(writer);
    }
}
