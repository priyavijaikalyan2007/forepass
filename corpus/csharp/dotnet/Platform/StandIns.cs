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
    public enum SharedAccessProtocol
    {
        HttpsOnly = 1,
        HttpsOrHttp = 2,
    }

    public sealed class SharedAccessAccountPolicy;

    public sealed class CloudStorageAccount
    {
        public extern string GetSharedAccessSignature(SharedAccessAccountPolicy policy);
    }
}

namespace Microsoft.WindowsAzure.Storage.Blob
{
    public sealed class SharedAccessBlobPolicy;

    public sealed class CloudBlob
    {
        public extern string GetSharedAccessSignature(
            SharedAccessBlobPolicy policy, string? groupPolicyIdentifier, SharedAccessProtocol? protocols);
    }
}

namespace System.Xml.Xsl
{
    public sealed class XslTransform
    {
        public extern XslTransform();
    }
}
