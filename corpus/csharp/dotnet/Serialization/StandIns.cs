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
    public abstract class LosFormatter
    {
        public abstract object Deserialize(string input);
    }

    public abstract class ObjectStateFormatter
    {
        public abstract object Deserialize(string inputString);
    }
}

namespace System.Runtime.Serialization
{
    public sealed class NetDataContractSerializer
    {
        public SerializationBinder? Binder { get; set; }

        public extern object Deserialize(Stream stream);
    }
}

namespace System.Web.Script.Serialization
{
    public abstract class JavaScriptTypeResolver;

    public sealed class SimpleTypeResolver : JavaScriptTypeResolver;

    public sealed class JavaScriptSerializer
    {
        public JavaScriptSerializer()
        {
        }

        public JavaScriptSerializer(JavaScriptTypeResolver resolver)
        {
            Resolver = resolver;
        }

        public JavaScriptTypeResolver? Resolver { get; }

        public extern T Deserialize<T>(string input);
    }
}

namespace System.Web.Services
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class WebMethodAttribute : Attribute;
}

namespace Newtonsoft.Json.Serialization
{
    public interface ISerializationBinder
    {
        System.Type BindToType(string? assemblyName, string typeName);
    }
}

namespace Newtonsoft.Json
{
    public enum TypeNameHandling
    {
        None = 0,
        Objects = 1,
        Arrays = 2,
        All = 3,
        Auto = 4,
    }

    public sealed class JsonSerializerSettings
    {
        public TypeNameHandling TypeNameHandling { get; set; }

        public Serialization.ISerializationBinder? SerializationBinder { get; set; }
    }

    public abstract class JsonReader;

    public sealed class JsonSerializer
    {
        public TypeNameHandling TypeNameHandling { get; set; }

        public Serialization.ISerializationBinder? SerializationBinder { get; set; }

        public extern T Deserialize<T>(JsonReader reader);
    }

    public static class JsonConvert
    {
        public static extern T DeserializeObject<T>(string value, JsonSerializerSettings settings);
    }
}
