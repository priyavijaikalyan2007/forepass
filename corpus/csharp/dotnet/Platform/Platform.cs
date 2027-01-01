// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 3c987541-39c2-4948-adf5-add22914fe90
// Created: 2026

// COMPONENT: ForePassCorpusDotnetPlatform
// PURPOSE: The cases of the .NET rules for native code, cloud storage, hard-coded passwords, and type design (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Net;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Xml.Xsl;
using Microsoft.WindowsAzure.Storage;
using Microsoft.WindowsAzure.Storage.Blob;

namespace Corpus.Platform;

// ruleid: dotnet:CA1060, dotnet:RCS1043, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static partial class Native
{
    [DllImport("libcorpus")]
    // ruleid: dotnet:CA5392 ruleid: dotnet:CA1401, dotnet:SYSLIB1054
    public static extern int Unguarded(int value);

    [DllImport("libcorpus")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    // ok: dotnet:CA5392, dotnet:CA5393 ruleid: dotnet:CA1401, dotnet:SYSLIB1054
    public static extern int Guarded(int value);

    [DllImport("libcorpus")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
    // ruleid: dotnet:CA5393 ruleid: dotnet:CA1401, dotnet:SYSLIB1054
    public static extern int Nearby(int value);
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Storage
{
    public static string Account(CloudStorageAccount account, SharedAccessAccountPolicy policy)
    {
        // ruleid: dotnet:CA5375 ruleid: dotnet:CA1062
        return account.GetSharedAccessSignature(policy);
    }

    public static string Blob(CloudBlob blob, SharedAccessBlobPolicy policy)
    {
        // ruleid: dotnet:CA5376, dotnet:CA5377 ruleid: dotnet:CA1062
        return blob.GetSharedAccessSignature(policy, null, SharedAccessProtocol.HttpsOrHttp);
    }

    public static string BlobWithPolicy(CloudBlob blob, SharedAccessBlobPolicy policy)
    {
        // ok: dotnet:CA5375, dotnet:CA5376, dotnet:CA5377 ruleid: dotnet:CA1062
        return blob.GetSharedAccessSignature(policy, "readers", SharedAccessProtocol.HttpsOnly);
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Secrets
{
    public static NetworkCredential Fixed()
    {
        // ruleid: dotnet:SCS0015
        return new NetworkCredential("service", "Winter2026");
    }

    public static NetworkCredential Given(string password)
    {
        // ok: dotnet:SCS0015
        return new NetworkCredential("service", password);
    }

    public static object Transform()
    {
        // ruleid: dotnet:CA5374 ruleid: dotnet:CS0436
        return new XslTransform();
    }

    public static object CompiledTransform()
    {
        // ok: dotnet:CA5374
        return new XslCompiledTransform();
    }
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
internal interface IAudit
{
    void Record();
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public class Auditor : IAudit
{
    // ruleid: dotnet:CA2119 ruleid: dotnet:CA1303 here-ruleid: dotnet:RCS1181
    public virtual void Record() => Console.WriteLine("audit");
}

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class SealedAuditor : IAudit
{
    // ok: dotnet:CA2119 ruleid: dotnet:CA1303 here-ruleid: dotnet:RCS1181
    public void Record() => Console.WriteLine("audit");
}

// ruleid: dotnet:RCS1060 here-ruleid: dotnet:RCS1181
public static class Crashes
{
    // ruleid: dotnet:SYSLIB0032 here-ruleid: dotnet:RCS1181
    [HandleProcessCorruptedStateExceptions]
    public static int Survive(Func<int> work)
    {
        try
        {
            // ruleid: dotnet:CA1062
            return work();
        }
        // ruleid: dotnet:CA2153 ruleid: dotnet:CA1031
        catch (Exception)
        {
            return 0;
        }
    }

    public static int Handle(Func<int> work)
    {
        try
        {
            // ruleid: dotnet:CA1062
            return work();
        }
        // ok: dotnet:CA2153
        catch (InvalidOperationException)
        {
            return 0;
        }
    }
}
