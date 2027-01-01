// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 37466908-a48e-413c-b399-0534f0d3d3a0
// Created: 2026

// COMPONENT: ForePassCorpusDotnetHashing
// PURPOSE: The cases of the .NET rules for hashing, ciphers, keys, and random numbers (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Security.Cryptography;

namespace Corpus.Crypto;

public static class Hashing
{
    public static byte[] Broken(byte[] data)
    {
        // ruleid: dotnet:CA5351, dotnet:SCS0006
        using var md5 = MD5.Create();
        // ruleid: dotnet:CA1850
        return md5.ComputeHash(data);
    }

    public static byte[] Weak(byte[] data)
    {
        // ruleid: dotnet:CA5350, dotnet:SCS0006
        using var sha1 = SHA1.Create();
        // ruleid: dotnet:CA1850
        return sha1.ComputeHash(data);
    }

    public static byte[] Strong(byte[] data)
    {
        // ok: dotnet:CA5350, dotnet:CA5351, dotnet:SCS0006, dotnet:CA1850
        return SHA256.HashData(data);
    }

    public static int Pick(int limit)
    {
        // ruleid: dotnet:CA5394, dotnet:SCS0005
        return new Random().Next(limit);
    }

    public static int PickSafely(int limit)
    {
        // ok: dotnet:CA5394, dotnet:SCS0005
        return RandomNumberGenerator.GetInt32(limit);
    }

    public static ICryptoTransform OldCipher()
    {
        // ruleid: dotnet:CA5351, dotnet:SCS0010
        using var des = DES.Create();
        return des.CreateEncryptor();
    }

    public static ICryptoTransform Ecb(Aes aes)
    {
        // ruleid: dotnet:CA5358, dotnet:SCS0013 ruleid: dotnet:CA1062
        aes.Mode = CipherMode.ECB;
        return aes.CreateEncryptor();
    }

    public static AesGcm Gcm(byte[] key)
    {
        // ok: dotnet:CA5358, dotnet:SCS0013, dotnet:SCS0010
        return new AesGcm(key, 16);
    }

    public static ICryptoTransform DefaultIv(Aes aes)
    {
        // ok: dotnet:CA5401, dotnet:CA5402 ruleid: dotnet:CA1062
        return aes.CreateEncryptor();
    }

    public static ICryptoTransform FixedKey(Aes aes)
    {
        byte[] key = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        // ruleid: dotnet:CA5390, dotnet:CA5401 ruleid: dotnet:CA1062
        return aes.CreateEncryptor(key, new byte[16]);
    }

    public static ICryptoTransform MaybeGivenIv(byte[] iv, bool given)
    {
        // The analysis knows the IV of an object that a constructor made, so an IV set in one branch may be set.
        // ruleid: dotnet:CA1416
        using var aes = new AesCng();
        if (given)
        {
            aes.IV = iv;
        }

        // ruleid: dotnet:CA5402
        return aes.CreateEncryptor();
    }

    public static ICryptoTransform RandomKey(Aes aes)
    {
        // ok: dotnet:CA5390 ruleid: dotnet:CA1062
        aes.Key = RandomNumberGenerator.GetBytes(32);
        return aes.CreateEncryptor();
    }

    public static DSA Signer()
    {
        // ruleid: dotnet:CA5384
        return DSA.Create();
    }

    public static ECDsa CurveSigner()
    {
        // ok: dotnet:CA5384
        return ECDsa.Create();
    }

    public static RSACryptoServiceProvider ShortKey()
    {
        // ruleid: dotnet:CA5385
        return new RSACryptoServiceProvider(1024);
    }

    public static RSACryptoServiceProvider LongKey()
    {
        // ok: dotnet:CA5385
        return new RSACryptoServiceProvider(3072);
    }
}
