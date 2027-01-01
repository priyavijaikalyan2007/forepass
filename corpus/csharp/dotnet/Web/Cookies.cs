// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: f09abcc3-e693-4d26-ae4b-089a475a2938
// Created: 2026

// COMPONENT: ForePassCorpusDotnetCookies
// PURPOSE: The cases of the .NET rules for cookies, request validation, view state, and tokens (#298).
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System;
using System.Web;
using System.Web.Configuration;
using Microsoft.AspNet.Identity;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Internal;
using Microsoft.IdentityModel.Tokens;

namespace Corpus.Web;

public static class Cookies
{
    public static void Insecure(ResponseCookies cookies)
    {
        var options = new CookieOptions { Secure = false, HttpOnly = true };
        // ruleid: dotnet:CA5382 ruleid: dotnet:CA1062
        cookies.Append("session", "value", options);
    }

    public static void MaybeSecure(ResponseCookies cookies, bool secure)
    {
        var options = new CookieOptions { HttpOnly = true };
        if (secure)
        {
            options.Secure = true;
        }

        // ruleid: dotnet:CA5383 ruleid: dotnet:CA1062
        cookies.Append("session", "value", options);
    }

    public static void Secure(ResponseCookies cookies)
    {
        var options = new CookieOptions { Secure = true, HttpOnly = true };
        // ok: dotnet:CA5382, dotnet:CA5383 ruleid: dotnet:CA1062
        cookies.Append("session", "value", options);
    }

    public static void NotSecure(IResponseCookies cookies)
    {
        // ruleid: dotnet:SCS0008
        // ok: dotnet:SCS0009 ruleid: dotnet:CA1062
        cookies.Append("session", "value", new CookieOptions { Secure = false, HttpOnly = true });
    }

    public static void NotHttpOnly(IResponseCookies cookies)
    {
        // ruleid: dotnet:SCS0009
        // ok: dotnet:SCS0008 ruleid: dotnet:CA1062
        cookies.Append("session", "value", new CookieOptions { Secure = true, HttpOnly = false });
    }

    public static void Flagged(IResponseCookies cookies)
    {
        // ok: dotnet:SCS0008, dotnet:SCS0009 ruleid: dotnet:CA1062
        cookies.Append("session", "value", new CookieOptions { Secure = true, HttpOnly = true });
    }

    public static HttpCookie Legacy()
    {
        // ruleid: dotnet:CA5396
        return new HttpCookie("session") { HttpOnly = false, Secure = true };
    }

    public static HttpCookie LegacyHttpOnly()
    {
        // ok: dotnet:CA5396
        return new HttpCookie("session") { HttpOnly = true, Secure = true };
    }

    public static void Headers(HttpRuntimeSection section)
    {
        // ruleid: dotnet:CA5365 ruleid: dotnet:CA1062
        section.EnableHeaderChecking = false;
        // ok: dotnet:CA5365
        section.EnableHeaderChecking = true;
    }

    public static PasswordValidator ShortPasswords()
    {
        // ruleid: dotnet:SCS0032, dotnet:SCS0033
        return new PasswordValidator { RequiredLength = 6 };
    }

    public static PasswordValidator NoLength()
    {
        // With no length set, the length is 0, which is too short too.
        // ruleid: dotnet:SCS0034, dotnet:SCS0032
        return new PasswordValidator { RequireDigit = true, RequireLowercase = true, RequireUppercase = true };
    }

    public static PasswordValidator StrongPasswords()
    {
        // ok: dotnet:SCS0032, dotnet:SCS0033, dotnet:SCS0034
        return new PasswordValidator
        {
            RequiredLength = 12,
            RequireNonLetterOrDigit = true,
            RequireDigit = true,
            RequireLowercase = true,
            RequireUppercase = true,
        };
    }

    public static TokenValidationParameters LooseTokens()
    {
        return new TokenValidationParameters
        {
            // ruleid: dotnet:CA5404
            ValidateIssuer = false,
            // ok: dotnet:CA5404
            ValidateAudience = true,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            // ruleid: dotnet:CA5405
            AudienceValidator = (_, _, _) => true,
        };
    }

    public static TokenValidationParameters CheckedTokens()
    {
        return new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            // ok: dotnet:CA5405
            AudienceValidator = (audiences, _, _) => audiences is not null,
        };
    }
}
