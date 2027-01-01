// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 0a83e380-3a0e-4c31-b53e-0cea9a873d0a
// Created: 2026

// COMPONENT: ForePassCorpusDotnetDerivation
// PURPOSE: The cases of the .NET rules for key derivation (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Security.Cryptography;

namespace Corpus.Crypto;

public static class Derivation
{
    public static byte[] Obsolete(string password, byte[] salt)
    {
        using var derive = new PasswordDeriveBytes(password, salt);
        // ruleid: dotnet:CA5373 ruleid: dotnet:CA1416
        return derive.CryptDeriveKey("TripleDES", "SHA1", 192, new byte[8]);
    }

    public static byte[] WeakHash(string password, byte[] salt)
    {
        // ruleid: dotnet:CA5379 ruleid: dotnet:SYSLIB0060
        using var derive = new Rfc2898DeriveBytes(password, salt, 600_000, HashAlgorithmName.SHA1);
        return derive.GetBytes(32);
    }

    public static byte[] FewRounds(string password, byte[] salt)
    {
        // ruleid: dotnet:SYSLIB0060
        using var derive = new Rfc2898DeriveBytes(password, salt, 1_000, HashAlgorithmName.SHA256);
        // ruleid: dotnet:CA5387
        return derive.GetBytes(32);
    }

    public static byte[] SomeRounds(string password, byte[] salt, bool quick)
    {
        // ruleid: dotnet:SYSLIB0060
        using var derive = new Rfc2898DeriveBytes(password, salt, quick ? 1_000 : 600_000, HashAlgorithmName.SHA256);
        // ruleid: dotnet:CA5388
        return derive.GetBytes(32);
    }

    public static byte[] Strong(string password, byte[] salt)
    {
        // ok: dotnet:CA5379 ruleid: dotnet:SYSLIB0060
        using var derive = new Rfc2898DeriveBytes(password, salt, 600_000, HashAlgorithmName.SHA256);
        // ok: dotnet:CA5373, dotnet:CA5387, dotnet:CA5388
        return derive.GetBytes(32);
    }
}
