// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: f9d0dd84-0184-4588-a12b-3c1eef851bfa
// Created: 2026

// COMPONENT: ForePassCorpusDotnetPlatformStandIns
// PURPOSE: Stand-ins for Azure Storage and XSLT types that .NET 10 lacks, under their real names (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

// The analyzers find a type by its full name. A project that uses the real package resolves to the same names.

namespace Microsoft.WindowsAzure.Storage
{
    // ruleid: dotnet:CA1008, dotnet:RCS1060 here-ruleid: dotnet:RCS1181
    public enum SharedAccessProtocol
    {
        HttpsOnly = 1,
        HttpsOrHttp = 2,
    }

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class SharedAccessAccountPolicy;

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class CloudStorageAccount
    {
        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public extern string GetSharedAccessSignature(SharedAccessAccountPolicy policy);
    }
}

namespace Microsoft.WindowsAzure.Storage.Blob
{
    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class SharedAccessBlobPolicy;

    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class CloudBlob
    {
        // ruleid: dotnet:CS0626 here-ruleid: dotnet:RCS1181
        public extern string GetSharedAccessSignature(
            // ruleid: dotnet:CS8632
            SharedAccessBlobPolicy policy, string? groupPolicyIdentifier, SharedAccessProtocol? protocols);
    }
}

namespace System.Xml.Xsl
{
    // ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
    public sealed class XslTransform
    {
        // ruleid: dotnet:CS0824 here-ruleid: dotnet:RCS1181
        public extern XslTransform();
    }
}
