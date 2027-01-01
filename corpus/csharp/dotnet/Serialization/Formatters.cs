// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 3866abb8-f3d2-445c-9ba4-b311a59def85
// Created: 2026

// COMPONENT: ForePassCorpusDotnetFormatters
// PURPOSE: The cases of the .NET rules for formatters and serializers that can build any type (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using System.Web.Script.Serialization;
using System.Web.UI;
using Newtonsoft.Json;
using Newtonsoft.Json.Serialization;

namespace Corpus.Serialization;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Message
{
    public string Text { get; set; } = "";
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class KnownTypes : SerializationBinder, ISerializationBinder
{
    public override Type BindToType(string assemblyName, string typeName) => typeof(Message);

    // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
    Type ISerializationBinder.BindToType(string? assemblyName, string typeName) => typeof(Message);
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Formatters
{
    public static object Binary(Stream stream)
    {
        // ruleid: dotnet:SYSLIB0011
        var formatter = new BinaryFormatter();
        // ruleid: dotnet:CA2300, dotnet:CA2301
        return formatter.Deserialize(stream);
    }

    public static object MaybeBound(Stream stream, bool bind)
    {
        // ruleid: dotnet:SYSLIB0011
        var formatter = new BinaryFormatter();
        if (bind)
        {
            formatter.Binder = new KnownTypes();
        }

        // ruleid: dotnet:CA2300, dotnet:CA2302
        return formatter.Deserialize(stream);
    }

    public static object Bound(Stream stream)
    {
        // ruleid: dotnet:SYSLIB0011
        var formatter = new BinaryFormatter { Binder = new KnownTypes() };
        // The rule for BinaryFormatter reports each call, and the rules for its binder see this one bound.
        // ruleid: dotnet:CA2300
        // ok: dotnet:CA2301, dotnet:CA2302
        return formatter.Deserialize(stream);
    }

    public static object Los(LosFormatter formatter, string text)
    {
        // ruleid: dotnet:CA2305 ruleid: dotnet:CA1062
        return formatter.Deserialize(text);
    }

    // Each deserializer rule reports only Deserialize, so writing data is clean. here-ruleid: dotnet:RCS1181
    public static void LosWrite(LosFormatter formatter, Stream stream, object value)
    {
        // ok: dotnet:CA2305 ruleid: dotnet:CA1062
        formatter.Serialize(stream, value);
    }

    public static object State(ObjectStateFormatter formatter, string text)
    {
        // ruleid: dotnet:CA2315 ruleid: dotnet:CA1062
        return formatter.Deserialize(text);
    }

    public static string StateWrite(ObjectStateFormatter formatter, object value)
    {
        // ok: dotnet:CA2315 ruleid: dotnet:CA1062
        return formatter.Serialize(value);
    }

    public static object NetDataContract(Stream stream)
    {
        var serializer = new NetDataContractSerializer();
        // ruleid: dotnet:CA2310, dotnet:CA2311
        return serializer.Deserialize(stream);
    }

    public static void NetDataContractWrite(Stream stream, object value)
    {
        var serializer = new NetDataContractSerializer();
        // ok: dotnet:CA2310, dotnet:CA2311 ruleid: dotnet:CS1061
        serializer.Serialize(stream, value);
    }

    public static object MaybeNetDataContract(Stream stream, bool bind)
    {
        var serializer = new NetDataContractSerializer();
        if (bind)
        {
            serializer.Binder = new KnownTypes();
        }

        // ruleid: dotnet:CA2310, dotnet:CA2312
        return serializer.Deserialize(stream);
    }

    public static object BoundNetDataContract(Stream stream)
    {
        var serializer = new NetDataContractSerializer { Binder = new KnownTypes() };
        // ruleid: dotnet:CA2310
        // ok: dotnet:CA2311, dotnet:CA2312
        return serializer.Deserialize(stream);
    }

    public static Message Resolver(string text)
    {
        // ruleid: dotnet:SCS0028
        var serializer = new JavaScriptSerializer(new SimpleTypeResolver());
        // ruleid: dotnet:CA2321
        return serializer.Deserialize<Message>(text);
    }

    public static Message MaybeResolver(string text, JavaScriptTypeResolver resolver)
    {
        // ruleid: dotnet:SCS0028
        var serializer = new JavaScriptSerializer(resolver);
        // ruleid: dotnet:CA2322
        return serializer.Deserialize<Message>(text);
    }

    public static Message NoResolver(string text)
    {
        // ok: dotnet:SCS0028
        var serializer = new JavaScriptSerializer();
        // ok: dotnet:CA2321, dotnet:CA2322
        return serializer.Deserialize<Message>(text);
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class JsonNet
{
    public static Message Settings(string text)
    {
        // ruleid: dotnet:CA2326, dotnet:SCS0028
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        // ruleid: dotnet:CA2327
        return JsonConvert.DeserializeObject<Message>(text, settings);
    }

    public static Message MaybeSettings(string text, bool bind)
    {
        // ruleid: dotnet:CA2326, dotnet:SCS0028
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto };
        if (bind)
        {
            settings.SerializationBinder = new KnownTypes();
        }

        // ruleid: dotnet:CA2328
        return JsonConvert.DeserializeObject<Message>(text, settings);
    }

    public static Message SafeSettings(string text)
    {
        // ok: dotnet:CA2326, dotnet:SCS0028
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        // ok: dotnet:CA2327, dotnet:CA2328
        return JsonConvert.DeserializeObject<Message>(text, settings);
    }

    public static Message Serializer(JsonReader reader)
    {
        // ruleid: dotnet:CA2326
        var serializer = new JsonSerializer { TypeNameHandling = TypeNameHandling.Objects };
        // ruleid: dotnet:CA2329
        return serializer.Deserialize<Message>(reader);
    }

    public static Message MaybeSerializer(JsonReader reader, bool bind)
    {
        // ruleid: dotnet:CA2326
        var serializer = new JsonSerializer { TypeNameHandling = TypeNameHandling.Arrays };
        if (bind)
        {
            serializer.SerializationBinder = new KnownTypes();
        }

        // ruleid: dotnet:CA2330
        return serializer.Deserialize<Message>(reader);
    }

    public static Message SafeSerializer(JsonReader reader)
    {
        var serializer = new JsonSerializer();
        // ok: dotnet:CA2329, dotnet:CA2330
        return serializer.Deserialize<Message>(reader);
    }
}
