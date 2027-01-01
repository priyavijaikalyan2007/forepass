// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: db895d64-c65a-42db-be66-d55de814152e
// Created: 2026

// COMPONENT: ForePassCorpusDotnetSerializationStandIns
// PURPOSE: Stand-ins for types that .NET 10 lacks, under their real names, so the analyzers know each call (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// The analyzers find a type by its full name. A project that uses the real package resolves to the same names.

using System.IO;

namespace System.Web.UI
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class LosFormatter
    {
        public abstract object Deserialize(string input);

        public abstract void Serialize(Stream stream, object value);
    }

    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class ObjectStateFormatter
    {
        public abstract object Deserialize(string inputString);

        public abstract string Serialize(object stateGraph);
    }
}

namespace System.Runtime.Serialization
{
    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class NetDataContractSerializer
    {
        // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
        public SerializationBinder? Binder { get; set; }

        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public extern object Deserialize(Stream stream);

        // A clean case writes data, so the stand-in needs the method (#546). here-ruleid: dotnet:RCS1181
        // ruleid: dotnet:CS0626
        public extern void Serialize(Stream stream, object graph);
    }
}

namespace System.Web.Script.Serialization
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class JavaScriptTypeResolver;

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class SimpleTypeResolver : JavaScriptTypeResolver;

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class JavaScriptSerializer
    {
        public JavaScriptSerializer()
        {
        }

        public JavaScriptSerializer(JavaScriptTypeResolver resolver)
        {
            Resolver = resolver;
        }

        // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
        public JavaScriptTypeResolver? Resolver { get; }

        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public extern T Deserialize<T>(string input);
    }
}

namespace System.Web.Services
{
    [AttributeUsage(AttributeTargets.Method)]
    // ruleid: dotnet:RCS1060, dotnet:RCS1223
    public sealed class WebMethodAttribute : Attribute;
}

namespace Newtonsoft.Json.Serialization
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public interface ISerializationBinder
    {
        // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
        System.Type BindToType(string? assemblyName, string typeName);
    }
}

namespace Newtonsoft.Json
{
    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public enum TypeNameHandling
    {
        None = 0,
        Objects = 1,
        Arrays = 2,
        All = 3,
        Auto = 4,
    }

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class JsonSerializerSettings
    {
        public TypeNameHandling TypeNameHandling { get; set; }

        // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
        public Serialization.ISerializationBinder? SerializationBinder { get; set; }
    }

    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public abstract class JsonReader;

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class JsonSerializer
    {
        public TypeNameHandling TypeNameHandling { get; set; }

        // ruleid: dotnet:CS8632 here-ruleid: dotnet:RCS1181
        public Serialization.ISerializationBinder? SerializationBinder { get; set; }

        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public extern T Deserialize<T>(JsonReader reader);
    }

    // ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public static class JsonConvert
    {
        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public static extern T DeserializeObject<T>(string value, JsonSerializerSettings settings);
    }
}
