// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 900014f3-6a3e-4e81-b497-0384994083f1
// Created: 2026

// COMPONENT: ForePassCorpusDotnetTransport
// PURPOSE: The cases of the .NET rules for certificates and transport security (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace Corpus.Crypto;

public static class Transport
{
    public static void TrustAll(HttpClientHandler handler)
    {
        // ruleid: dotnet:SCS0004 ruleid: dotnet:CA1062
        handler.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;
        // ruleid: dotnet:CA5359, dotnet:SCS0004 ruleid: dotnet:SYSLIB0014
        ServicePointManager.ServerCertificateValidationCallback = (_, _, _, _) => true;
    }

    public static void TrustValid(HttpClientHandler handler)
    {
        // ok: dotnet:SCS0004 ruleid: dotnet:CA1062
        handler.ServerCertificateCustomValidationCallback = (_, _, _, errors) => errors == SslPolicyErrors.None;
        // ok: dotnet:CA5359, dotnet:SCS0004 ruleid: dotnet:SYSLIB0014
        ServicePointManager.ServerCertificateValidationCallback = (_, _, _, errors) => errors == SslPolicyErrors.None;
    }

    public static void OldProtocol()
    {
        // ruleid: dotnet:CA5364 ruleid: dotnet:SYSLIB0014
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
        // ruleid: dotnet:CA5386 ruleid: dotnet:SYSLIB0014
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        // ok: dotnet:CA5364, dotnet:CA5386 ruleid: dotnet:SYSLIB0014
        ServicePointManager.SecurityProtocol = SecurityProtocolType.SystemDefault;
    }

    public static SslProtocols[] SslChoices()
    {
        return
        [
            // ruleid: dotnet:CA5397 ruleid: dotnet:SYSLIB0039
            SslProtocols.Tls11,
            // ruleid: dotnet:CA5398
            SslProtocols.Tls12,
            // ok: dotnet:CA5397, dotnet:CA5398
            SslProtocols.None,
        ];
    }

    public static void Switches()
    {
        // ruleid: dotnet:CA5361
        AppContext.SetSwitch("Switch.System.Net.DontEnableSchUseStrongCrypto", true);
        // ok: dotnet:CA5361
        AppContext.SetSwitch("Switch.System.Net.DontEnableSchUseStrongCrypto", false);
        // ruleid: dotnet:CA5378
        AppContext.SetSwitch("Switch.System.ServiceModel.DisableUsingServicePointManagerSecurityProtocols", true);
        // ok: dotnet:CA5378
        AppContext.SetSwitch("Switch.System.ServiceModel.DisableUsingServicePointManagerSecurityProtocols", false);
    }

    public static async Task<string> NoRevocation(Uri address)
    {
        using var handler = new HttpClientHandler { CheckCertificateRevocationList = false };
        // ruleid: dotnet:CA5399
        using var client = new HttpClient(handler);
        return await client.GetStringAsync(address).ConfigureAwait(false);
    }

    public static async Task<string> MaybeRevocation(Uri address, bool skip)
    {
        using var handler = new HttpClientHandler();
        // Roslynator reads the two branches as one assignment.
        // ruleid: dotnet:RCS1103
        if (skip)
        {
            handler.CheckCertificateRevocationList = false;
        }
        else
        {
            handler.CheckCertificateRevocationList = true;
        }

        // ruleid: dotnet:CA5400
        using var client = new HttpClient(handler);
        return await client.GetStringAsync(address).ConfigureAwait(false);
    }

    public static async Task<string> Revocation(Uri address)
    {
        using var handler = new HttpClientHandler { CheckCertificateRevocationList = true };
        // ok: dotnet:CA5399, dotnet:CA5400
        using var client = new HttpClient(handler);
        return await client.GetStringAsync(address).ConfigureAwait(false);
    }

    public static void TrustRoot(X509Certificate2 certificate)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        // ruleid: dotnet:CA5380
        store.Add(certificate);
    }

    public static void TrustSomewhere(X509Certificate2 certificate, bool root)
    {
        using var store = new X509Store(root ? StoreName.Root : StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        // ruleid: dotnet:CA5381
        store.Add(certificate);
    }

    public static void TrustMine(X509Certificate2 certificate)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        // ok: dotnet:CA5380, dotnet:CA5381
        store.Add(certificate);
    }

    public static X509Certificate2 Embedded()
    {
        // ruleid: dotnet:CA5403 ruleid: dotnet:SYSLIB0057
        return new X509Certificate2(Convert.FromBase64String("MIIBszCCAVmgAwIBAgIUQ29ycHVz"));
    }

    public static X509Certificate2 FromFile(string path)
    {
        // ok: dotnet:CA5403
        return X509CertificateLoader.LoadCertificateFromFile(path);
    }
}
